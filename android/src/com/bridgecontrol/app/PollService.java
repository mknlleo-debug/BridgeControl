package com.bridgecontrol.app;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;

import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Foreground command service. Two independent, explicitly enabled
 * channels may run here:
 *
 *  - Telegram long polling (1.74): the phone polls api.telegram.org,
 *    authorizes one chat id, and forwards commands to the paired PC
 *    over the existing private Bridge link. The PC never polls Telegram.
 *  - Board (optional/advanced): signed commands from a user-configured
 *    board. It stays disabled unless the user explicitly turns it on.
 *
 * Trust model: the board key only lets you read and write the page. A command
 * runs only if it carries a signature made with that sender's own secret, so
 * one leaked key never opens another identity, and nobody can type someone
 * else's name and have it accepted.
 *
 * Every answer is signed with the PC's own secret, so an answer on the board
 * cannot be faked by whoever else can write there.
 */
public class PollService extends Service {

    static final String CHANNEL = "poller";
    static final int NOTIF_ID = 4101;
    static volatile boolean RUNNING = false;

    static final long SIGN_WINDOW = 300;          // five minutes of clock skew
    static final int MAX_OUTPUT = 300;            // what goes back to the board
    static final int MAX_PER_POLL = 3;
    static final int MAX_PER_MINUTE = 6;
    static final long FIRST_WAIT_MS = 10 * 60 * 1000;

    volatile boolean alive = true;
    Thread worker;
    Thread telegramWorker;
    /**
     * Bumped whenever Telegram listening is stopped or its config
     * changes under the polling thread. The thread captures the
     * generation before a long poll / command and abandons the
     * result if it moved: a stop must take effect at once, not after
     * the current 25-second poll or 5-minute job wait finishes.
     */
    volatile int telegramGen = 0;
    static volatile PollService instance;
    final TelegramLogic.RateLimiter telegramRate =
            new TelegramLogic.RateLimiter();
    ExecutorService queue;
    /** PLAIN/SCREEN work runs here so getUpdates stays responsive
     *  and /stop + /status are handled immediately on the poll thread. */
    final ExecutorService telegramCmd =
            Executors.newSingleThreadExecutor(r -> {
                Thread th = new Thread(r, "telegram-cmd");
                th.setDaemon(true);
                return th;
            });
    /** Every queued/running Telegram command, so /stop cancels them
     *  all — not only the most recently submitted one. */
    final java.util.Set<java.util.concurrent.Future<?>> telegramCmdFutures =
            Collections.newSetFromMap(
                    new java.util.concurrent.ConcurrentHashMap<>());

    void submitTelegramCmd(Runnable task) {
        final java.util.concurrent.atomic.AtomicReference<
                java.util.concurrent.Future<?>> self =
                new java.util.concurrent.atomic.AtomicReference<>();
        java.util.concurrent.Future<?> f = telegramCmd.submit(() -> {
            try {
                task.run();
            } finally {
                java.util.concurrent.Future<?> me = self.get();
                if (me != null) telegramCmdFutures.remove(me);
            }
        });
        self.set(f);
        telegramCmdFutures.add(f);
        if (f.isDone()) telegramCmdFutures.remove(f);
    }

    void cancelTelegramCmds() {
        for (java.util.concurrent.Future<?> f
                : new ArrayList<>(telegramCmdFutures))
            f.cancel(true);
        telegramCmdFutures.clear();
    }
    final java.util.concurrent.atomic.AtomicBoolean approvedQueued =
            new java.util.concurrent.atomic.AtomicBoolean(false);
    final java.util.Map<String, Long> boardBackoffUntil =
            new java.util.concurrent.ConcurrentHashMap<>();
    final ArrayDeque<Long> recent = new ArrayDeque<>();

    @Override
    public void onCreate() {
        super.onCreate();
        instance = this;
        queue = Executors.newSingleThreadExecutor();
        ensurePcKey();
        startForegroundNow();
        if (boardEnabled())
            new Thread(this::recoverInterrupted, "recover").start();
        ensureWorkers();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        ensureWorkers();
        startForegroundNow();
        if (!boardEnabled() && !Store.telegramListening(this)) stopSelf();
        return START_STICKY;
    }

    synchronized void ensureWorkers() {
        if (worker == null || !worker.isAlive()) {
            worker = new Thread(this::loop, "board-poll");
            worker.setDaemon(true);
            worker.start();
        }
        if (telegramWorker == null || !telegramWorker.isAlive()) {
            telegramWorker = new Thread(this::telegramLoop, "telegram-poll");
            telegramWorker.setDaemon(true);
            telegramWorker.start();
        }
    }

    boolean boardEnabled() {
        return "1".equals(Store.get(this, "board_on", "0"));
    }

    /**
     * Stop/change Telegram work NOW: invalidate the current
     * generation and disconnect the in-flight long poll so the
     * polling thread wakes immediately and discards its result.
     * Safe to call when the service is not running.
     */
    static void pokeTelegram() {
        PollService svc = instance;
        if (svc != null) {
            svc.telegramGen++;
            svc.cancelTelegramCmds();
        }
        TelegramClient.cancelActive();
    }

    boolean telegramStill(int gen, String stamp) {
        return alive && gen == telegramGen
                && stamp.equals(telegramConfigStamp())
                && Store.telegramEligible(this);
    }

    /** Sleep in slices so a stop/config change is noticed promptly. */
    boolean sleepTelegram(long ms, int gen) throws InterruptedException {
        long deadline = System.currentTimeMillis() + ms;
        while (true) {
            if (gen != telegramGen || !alive) return false;
            long left = deadline - System.currentTimeMillis();
            if (left <= 0) return true;
            Thread.sleep(Math.min(250, left));
        }
    }

    @Override
    public void onDestroy() {
        alive = false;
        telegramGen++;
        TelegramClient.cancelActive();
        if (instance == this) instance = null;
        RUNNING = false;
        // Do not clear board_on / telegram_listening here: explicit UI
        // toggles own those prefs, and START_STICKY/boot restart must be
        // able to resume an explicitly enabled channel after process death.
        Store.setTelegramStatus(this, "Stopped", "");
        if (worker != null) worker.interrupt();
        if (telegramWorker != null) telegramWorker.interrupt();
        cancelTelegramCmds();
        try { queue.shutdownNow(); } catch (Throwable ignored) { }
        try { telegramCmd.shutdownNow(); } catch (Throwable ignored) { }
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) { return null; }

    // ------------------------------------------------------------------

    void startForegroundNow() {
        RUNNING = true;
        // Telegram-only use must never enable the optional Board.
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationChannel ch = new NotificationChannel(CHANNEL, "Bridge Control commands",
                    NotificationManager.IMPORTANCE_LOW);
            ch.setShowBadge(false);
            nm.createNotificationChannel(ch);
        }
        PendingIntent pi = PendingIntent.getActivity(this, 0,
                new Intent(this, MainActivity.class),
                Build.VERSION.SDK_INT >= 23 ? PendingIntent.FLAG_IMMUTABLE : 0);
        Notification.Builder b = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(this, CHANNEL)
                : new Notification.Builder(this);
        b.setSmallIcon(android.R.drawable.stat_notify_sync)
                .setContentTitle("Bridge Control شغال")
                .setContentText(Store.telegramListening(this) && boardEnabled()
                        ? "Telegram polling + Board (optional) شغالين"
                        : Store.telegramListening(this)
                        ? "Telegram polling شغال من الموبايل"
                        : "Board (optional) مستني أوامر موقّعة")
                .setContentIntent(pi)
                .setOngoing(true);
        if (Build.VERSION.SDK_INT >= 29) {
            startForeground(NOTIF_ID, b.build(), ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
        } else {
            startForeground(NOTIF_ID, b.build());
        }
    }

    void loop() {
        while (alive) {
            if (boardEnabled()) {
                try {
                    step();
                } catch (Throwable t) {
                    note("خطأ: " + t.getClass().getSimpleName());
                    Store.set(this, "board_lasterr",
                            t.getClass().getSimpleName());
                }
            }
            try { Thread.sleep(boardEnabled() ? 6000 : 1000); }
            catch (InterruptedException e) { return; }
        }
    }

    /** One round over every board: each identity has its own. */
    void step() {
        List<Boards.B> list = Boards.load(this);
        if (list.isEmpty()) {
            note("مفيش لوحات متظبطة — افتح التطبيق وضيف لوحة لكل واحد");
            return;
        }
        for (Boards.B b : list) {
            try {
                stepOne(b);
            } catch (Throwable t) {
                note(b.name + ": خطأ " + t.getClass().getSimpleName());
            }
        }
        // One approval sweep at a time: enqueueing one every round while a
        // job runs for minutes would pile up duplicate confirm posts.
        if (approvedQueued.compareAndSet(false, true)) {
            try {
                queue.execute(() -> {
                    try { checkApproved(); }
                    finally { approvedQueued.set(false); }
                });
            } catch (Throwable t) {
                approvedQueued.set(false);
                note("الطابور مقفول");
            }
        }
    }

    void stepOne(Boards.B b) {
        if (b.url.length() == 0 || b.key.length() == 0) return;
        if (!safeBoardUrl(b.url)) {
            note(b.name + ": عنوان اللوحة لازم يبدأ بـ https");
            return;
        }
        Long until = boardBackoffUntil.get(b.name);
        if (until != null && System.currentTimeMillis() < until) return;
        Api.R pr = Board.pollR(b.url, b.board, b.key, b.cursor);
        if (!pr.ok()) {
            if (pr.code == 429 || pr.code >= 500 || pr.code < 0)
                boardBackoffUntil.put(b.name, System.currentTimeMillis() + 45000);
            Store.set(this, "board_key_" + b.name, MainActivity.boardWhy(pr.code, pr.body));
            note(b.name + ": " + MainActivity.boardWhy(pr.code, pr.body));
            return;
        }
        boardBackoffUntil.remove(b.name);
        Store.set(this, "board_key_" + b.name, "موثوق ✓ — المفتاح شغال");
        List<Board.Msg> msgs = Board.parse(pr.body);
        if (msgs.isEmpty()) {
            note(b.name + ": مفيش جديد " + clock());
            return;
        }
        // Board order is cursor order; sorting by ts would move the cursor
        // past messages that were never handled.
        if (b.since == 0) b.since = System.currentTimeMillis();

        int queued = 0;
        boolean pendingSet = false;
        boolean pubSet = false;
        for (Board.Msg m : msgs) {
            String prevCursor = b.cursor;
            // Eligible command beyond this round's cap: stop here WITHOUT
            // advancing the cursor past it, so the next round picks it up.
            if (queued >= MAX_PER_POLL
                    && "pc".equalsIgnoreCase(m.to.trim())
                    && !(m.ts > 0 && m.ts < b.since - FIRST_WAIT_MS)
                    && !seen(m.id)
                    && !m.text.trim().startsWith("PUBKEY|")) break;
            if (m.key.length() > 0) b.cursor = m.key;
            if (!"pc".equalsIgnoreCase(m.to.trim())) continue;
            if (m.ts > 0 && m.ts < b.since - FIRST_WAIT_MS) continue;
            // with a shipped peer key the signature is the identity, so the label does not
            // have to match the card name; without one, only the card's own name is read.
            if (MainActivity.PINNED_PEER_PUB.length() == 0
                    && !m.from.equalsIgnoreCase(b.name)) continue;
            String body = m.text == null ? "" : m.text.trim();
            if (body.startsWith("PUBKEY|")) {
                String[] kv = body.split("\\|");
                if (kv.length < 2 || Crypto.pubFrom(kv[1]) == null) continue;
                if (kv[1].equals(b.pub)) continue;                    // already trusted
                if (MainActivity.PINNED_PEER_PUB.length() > 0) {
                    // a shipped key would be matched or dropped, with no button.
                    if (kv[1].equals(MainActivity.PINNED_PEER_PUB)) {
                        b.pub = kv[1];
                        b.pending = "";
                        pubSet = true;
                        Store.set(this, "pk_" + b.name, String.valueOf(System.currentTimeMillis()));
                        reply(b, m.from, "وصل مفتاحك، وهو مطابق للمفتاح المتسجل في التطبيق.", true);
                        note(b.name + ": المفتاح مطابق للمتسجل");
                    } else {
                        note(b.name + ": مفتاح مش مطابق للمتسجل — اترفض");
                    }
                    continue;
                }
                if (b.pending != null && b.pending.length() > 0) continue;  // the user decides first
                long last = 0;
                try { last = Long.parseLong(Store.get(this, "pk_" + b.name, "0")); } catch (Exception e) { }
                if (System.currentTimeMillis() - last < 60000) {
                    reply(b, m.from, "⏳ مفتاح جديد وصل قبل كده بدقيقة — استنى شوية.", true);
                    continue;
                }
                Store.set(this, "pk_" + b.name, String.valueOf(System.currentTimeMillis()));
                {
                    b.pending = kv[1];
                    pendingSet = true;
                    reply(b, m.from, "وصل مفتاحك. لازم صاحبه يوافق عليه في التطبيق قبل ما أي أمر يتنفذ.", true);
                    note(b.name + ": مفتاح جديد مستني الموافقة");
                }
                continue;
            }
            if (seen(m.id)) continue;
            final Boards.B bb = b;
            final Board.Msg mm = m;
            try {
                queue.execute(() -> runOne(bb, mm));
            } catch (Throwable t) {
                note("الطابور مقفول");
                b.cursor = prevCursor;  // not seen, not queued: retry next round
                break;
            }
            markSeen(m.id);
            queued++;
        }
        // write back only this board's own fields, so an approval made on the
        // screen while this round was running is never rolled back
        synchronized (Boards.LOCK) {
            List<Boards.B> cur = Boards.load0(this);
            Boards.B c = Boards.find(cur, b.name);
            if (c != null) {
                c.cursor = b.cursor;
                c.since = b.since;
                if (pendingSet) c.pending = b.pending;
                if (pubSet) c.pub = b.pub;
                Boards.save0(this, cur);
            }
        }
        note(b.name + ": " + msgs.size() + " رسالة " + clock());
    }

    static boolean safeBoardUrl(String url) {
        String u = url.toLowerCase(Locale.US);
        if (u.startsWith("https://")) return true;
        return false;
    }

    static boolean safeBoardUrlUnused(String url) {
        String u = url.toLowerCase(Locale.US);
        // plain http is only allowed for a machine on the local network
        if (!u.startsWith("http://")) return false;
        String host = u.substring(7);
        int slash = host.indexOf('/');
        if (slash >= 0) host = host.substring(0, slash);
        int colon = host.indexOf(':');
        if (colon >= 0) host = host.substring(0, colon);
        return host.startsWith("10.") || host.startsWith("192.168.")
                || host.startsWith("127.") || host.startsWith("172.16.")
                || host.startsWith("172.17.") || host.startsWith("172.18.")
                || host.startsWith("172.19.") || host.startsWith("172.2")
                || host.startsWith("172.30.") || host.startsWith("172.31.");
    }

    static boolean allowedFrom(String allow, String from) {
        if (allow.trim().length() == 0) return false;
        for (String part : allow.split(",")) {
            String one = part.trim();
            if (one.length() > 0 && one.equalsIgnoreCase(from.trim())) return true;
        }
        return false;
    }


    // ------------------------------------------------------------- running

    /** Every waiting card of one board, so two asks never share a slot. */
    List<String> askIds(Boards.B b) {
        List<String> out = new ArrayList<>();
        String idx = Store.get(this, "ask_idx_" + b.name, "");
        for (String x : idx.split(",")) {
            if (x.trim().length() > 0) out.add(x.trim());
        }
        return out;
    }

    void askDrop(Boards.B b, String req) {
        Store.setSync(this, "ask_" + b.name + "_" + req, "");
        StringBuilder sb = new StringBuilder();
        for (String x : askIds(b)) {
            if (x.equals(req)) continue;
            if (sb.length() > 0) sb.append(',');
            sb.append(x);
        }
        Store.setSync(this, "ask_idx_" + b.name, sb.toString());
    }

    /** An agreed request runs once; the answer is signed, numbered and carries the output. */
    void checkApproved() {
        for (Boards.B b : Boards.load(this)) {
            for (String req : askIds(b)) {
                String raw = Store.get(this, "ask_" + b.name + "_" + req, "");
                if (raw.length() == 0) { askDrop(b, req); continue; }
                String[] f = raw.split("\u0001", -1);
                if (f.length < 8) { askDrop(b, req); continue; }
                long until;
                try { until = Long.parseLong(f[6]); } catch (NumberFormatException e) { until = 0; }
                String nonce = f[7];
                Api.R r = Api.post(Store.base(this), "/api/exec", Store.token(this),
                        Store.device(this),
                        "{\"cmd\":\"" + MainActivity.esc(f[5]) + "\",\"confirm\":\"" + req
                                + "\",\"via\":\"" + MainActivity.esc(b.name + " / " + f[4]) + "\"}",
                        "board");
                if (r.code < 0) {                 // no answer: keep the card, try next poll
                    if (until < System.currentTimeMillis() / 1000) {
                        askDrop(b, req);
                        reply(b, f[4], "\u231B مقدرتش أوصل للكمبيوتر، والموافقة خلص وقتها: "
                                + f[5], true, nonce);
                    }
                    continue;
                }
                if (r.code == 409) {
                    String left = Api.s(r.body, "left");
                    long leftSecs = -1;
                    try { leftSecs = Long.parseLong(left); } catch (Exception ignored) { }
                    if (Api.truthy(r.body, "expired") || leftSecs == 0
                            || (leftSecs < 0 && until < System.currentTimeMillis() / 1000)) {
                        askDrop(b, req);          // the PC closed it; stop asking
                        reply(b, f[4], "\u231B الموافقة على الأمر ده خلص وقتها: " + f[5]
                                + "\nلو كان اتنفذ، نتيجته في آخر الأوامر على الكمبيوتر.", true, nonce);
                        continue;
                    }
                    try {                          // follow the PC's clock, not ours
                        long secs = leftSecs;
                        if (secs > 0) {
                            f[6] = String.valueOf(System.currentTimeMillis() / 1000 + secs);
                            StringBuilder back = new StringBuilder();
                            for (int i = 0; i < f.length; i++) {
                                if (i > 0) back.append('\u0001');
                                back.append(f[i]);
                            }
                            Store.setSync(this, "ask_" + b.name + "_" + req, back.toString());
                        }
                    } catch (NumberFormatException e) { }
                    continue;
                }
                askDrop(b, req);
                if (r.code == 403) {
                    reply(b, f[4], "\u26D4 صاحب الكمبيوتر رفض: " + f[5], true, nonce);
                    Store.addLog(this, "مرفوض من الكمبيوتر: " + f[5]);
                    continue;
                }
                if (!r.ok()) {
                    reply(b, f[4], "\u26A0\uFE0F فشل التنفيذ: " + Api.s(r.body, "error"), true, nonce);
                    continue;
                }
                String id = Api.s(r.body, "id");
                if (id.length() == 0) {
                    reply(b, f[4], "\u26A0\uFE0F الكمبيوتر وافق بس ما بدأش الأمر: " + f[5],
                            true, nonce);
                    continue;
                }
                String out = "", status = "running", ex = "";
                int errors = 0;
                long end = System.currentTimeMillis() + 5 * 60 * 1000;
                while (System.currentTimeMillis() < end) {
                    try { Thread.sleep(700); } catch (InterruptedException e) { status = "lost"; break; }
                    Api.R j = Api.get(Store.base(this), "/api/job/" + id, Store.token(this),
                            Store.device(this));
                    if (!j.ok() || Api.s(j.body, "status").length() == 0) {
                        if (j.code == 401 || j.code == 404 || ++errors >= 10) { status = "lost"; break; }
                        continue;
                    }
                    errors = 0;
                    out = Api.s(j.body, "output");
                    status = Api.s(j.body, "status");
                    ex = Api.s(j.body, "exit");
                    if (!"running".equals(status) && !"pending".equals(status)
                            && !"queued".equals(status)) break;
                }
                String shown = out.length() > 3000 ? out.substring(out.length() - 3000) : out;
                String head = "lost".equals(status)
                        ? "\u26A0\uFE0F انقطعت متابعة الأمر بعد الموافقة (#" + id + ")"
                        : ("running".equals(status) || "pending".equals(status) || "queued".equals(status))
                        ? "\u23F3 الأمر لسه شغال بعد الموافقة (#" + id + ")"
                        : ("0".equals(ex) ? "\u2705" : "\u26A0\uFE0F")
                                + " اتنفذ بعد موافقة الكمبيوتر (#" + id + ")";
                reply(b, f[4], head + "\n$ " + f[5]
                        + "\n\n" + shown + "\n[exit " + (ex.length() == 0 ? "?" : ex)
                        + " \u00B7 " + status + "]", true, nonce);
                Store.addLog(this, "اتنفذ بعد الموافقة (#" + id + "): " + f[5]);
                tell("أمر خلص", "افتح التطبيق تشوف النتيجة", 22);
            }
        }
    }

    void runOne(final Boards.B b, final Board.Msg m) {
        String cmd = m.text == null ? "" : m.text.trim();
        if (cmd.length() == 0) return;
        java.security.PublicKey key = b.pub == null || b.pub.length() == 0
                ? null : Crypto.pubFrom(b.pub);
        if (key == null) {
            reply(b, m.from, "⚠️ مفيش مفتاح موثوق لـ «" + b.name + "». ابعت مفتاحك ووافق عليه في التطبيق الأول.", true);
            Store.addLog(this, "مرفوض (مفيش مفتاح): " + b.name);
            return;
        }
        Crypto.Signed s = Crypto.verify(cmd, key,
                System.currentTimeMillis() / 1000, SIGN_WINDOW);
        if (s.ok && nonceSeen(b.name, s.nonce)) {
            s.ok = false;
            s.reason = "الأمر ده اتنفذ قبل كده";
        }
        if (s.ok) markNonce(b.name, s.nonce);
        if (s.ok && rateLimited()) {
            reply(b, m.from, "⚠️ أوامر كتير في وقت قصير — استنى شوية وجرب تاني.", true, s.nonce);
            return;
        }
        if (!s.ok) {
            reply(b, m.from, "⛔ الأمر مرفوض: " + s.reason + ". الأوامر لازم تكون موقّعة.", true,
                    s.nonce);
            Store.addLog(this, "مرفوض (توقيع): " + s.reason);
            return;
        }
        String real = s.cmd.trim();
        if (real.length() == 0) return;

        String confirm = "";

        Store.addLog(this, "من اللوحة (" + m.from + "): " + real);
        Store.setSync(this, "board_pending", b.name + "\u0001" + m.id + "\u0001" + m.from + "\u0001" + real);

        String answer;
        String lan = Store.base(this);
        if (lan.length() == 0) {
            answer = "⚠️ التطبيق مش عارف عنوان الكمبيوتر. اربط الجهاز الأول.";
        } else if (!Store.paired(this)) {
            answer = "⚠️ التطبيق مش مربوط بالكمبيوتر. اعمل ربط الأول.";
        } else {
            Api.R r = Api.post(lan, "/api/exec", Store.token(this), Store.device(this),
                    "{\"cmd\":\"" + MainActivity.esc(real) + "\""
                            + ",\"via\":\"" + MainActivity.esc(b.name + " / " + m.from) + "\""
                            + (confirm.length() == 0 ? "" : ",\"confirm\":\"" + confirm + "\"") + "}",
                    "board");
            if (!r.ok()) {
                String why = Api.s(r.body, "error");
                if (r.code == 409 && Api.truthy(r.body, "needs_confirm")
                        && Api.s(r.body, "request").length() > 0) {
                    String req = Api.s(r.body, "request");
                    Store.setSync(this, "ask_" + b.name + "_" + req,
                            req + "\u0001" + b.url + "\u0001" + b.board
                            + "\u0001" + b.key + "\u0001" + m.from + "\u0001" + real
                            + "\u0001" + (System.currentTimeMillis() / 1000 + 180)
                            + "\u0001" + (s.nonce == null ? "" : s.nonce));
                    String idx = Store.get(this, "ask_idx_" + b.name, "");
                    if (!("," + idx + ",").contains("," + req + ",")) {
                        Store.setSync(this, "ask_idx_" + b.name,
                                idx.length() == 0 ? req : idx + "," + req);
                    }
                    Store.setSync(this, "board_pending", "");
                    reply(b, m.from, "🛑 الأمر ده خطير، ومحتاج موافقة صاحب الكمبيوتر نفسه.\n$ " + real
                            + "\nفاتح الصفحة على الكمبيوتر؟ اضغط «موافق» في كارت «أوامر مستنية».", true, s.nonce);
                    Store.addLog(this, "مستني موافقة من الكمبيوتر: " + real);
                    tell("أمر مستني موافقة", "افتح التطبيق تشوف الأمر", 21);
                    return;
                }
                if (r.code == 403 && Api.truthy(r.body, "refused")) {
                    answer = "⛔ صاحب الكمبيوتر رفض الأمر ده.\n$ " + real;
                } else if (r.code == 409) {
                    answer = "🛑 الأمر محتاج موافقة صاحب الكمبيوتر من صفحته.\n$ " + real;
                } else if (r.code == 401) {
                    answer = "⚠️ الكمبيوتر مش قبل مفتاح التطبيق. اربط من جديد.";
                } else if (r.code == 403) {
                    answer = "⚠️ الكمبيوتر رفض الأمر: " + why;
                } else {
                    answer = "⚠️ الأمر ما اتنفذش" + (why.length() > 0 ? ": " + why : "");
                }
            } else {
                String id = Api.s(r.body, "id");
                String out = "", status = id.length() == 0 ? "lost" : "running", ex = "";
                long until = System.currentTimeMillis() + 10 * 60 * 1000;
                boolean said = false;
                int errors = 0;
                while (id.length() > 0 && System.currentTimeMillis() < until) {
                    try { Thread.sleep(700); } catch (InterruptedException e) { status = "lost"; break; }
                    Api.R j = Api.get(lan, "/api/job/" + id, Store.token(this), Store.device(this));
                    if (!j.ok() || Api.s(j.body, "status").length() == 0) {
                        if (j.code == 401 || j.code == 404 || ++errors >= 10) {
                            status = "lost";
                            break;
                        }
                        continue;
                    }
                    errors = 0;
                    out = Api.s(j.body, "output");
                    status = Api.s(j.body, "status");
                    ex = Api.s(j.body, "exit");
                    if (!"running".equals(status) && !"pending".equals(status)
                            && !"queued".equals(status)) break;
                    if (!said && System.currentTimeMillis() > until - 9 * 60 * 1000) {
                        reply(b, m.from, "⏳ لسه شغال: " + real + "\nهبعتلك النتيجة أول ما تخلص.", true, s.nonce);
                        said = true;
                    }
                }
                if ("lost".equals(status)) {
                    answer = "⚠️ اتقطعت متابعة الأمر على الكمبيوتر. شوف التطبيق.";
                } else if ("running".equals(status) || "pending".equals(status)
                        || "queued".equals(status)) {
                    answer = "⏳ الأمر لسه شغال على الكمبيوتر بعد ١٠ دقايق: " + real
                            + "\nشوفه من التطبيق.";
                } else {
                    String body = out.length() > MAX_OUTPUT
                            ? out.substring(0, MAX_OUTPUT) + "\n… (اتقص)" : out;
                    if (body.trim().length() == 0) body = "(مفيش مخرجات)";
                    String verdict = ex.equals("0") ? "تم"
                            : (ex.length() == 0 ? "خلص" : "فشل");
                    answer = verdict + " · exit " + (ex.length() == 0 ? "?" : ex)
                            + "\n$ " + real + "\n\n" + body;
                }
            }
        }
        if (reply(b, m.from, answer, true, s.nonce))
            Store.setSync(this, "board_pending", "");
    }

    synchronized boolean rateLimited() {
        long now = System.currentTimeMillis();
        while (!recent.isEmpty() && now - recent.peekFirst() > 60000) recent.pollFirst();
        if (recent.size() >= MAX_PER_MINUTE) return true;
        recent.addLast(now);
        return false;
    }

    static final String[] DANGER = {
            "del ", "del/", "del*", "erase", "rmdir", "rd /", "rd/s", "rd \\", "format ",
            "diskpart", "reg delete", "reg add", "shutdown", "restart-computer",
            "stop-computer", "takeown", "icacls", "net user", "net localgroup", "bcdedit",
            "vssadmin", "cipher /w", "cleanmgr", "remove-item", "rm -", "attrib",
            "wevtutil cl", "sc delete", "stop-process", "taskkill", "move ", "ren ",
            "xcopy", "robocopy", "powershell -enc", "powershell -e ", "python -c",
            "cmd /c", "> c:", ">c:", "&& del", "& del", "| del"
    };

    /** Lower case, spaces squeezed, so "rd   /s" and "rd /s" look the same. */
    static String norm(String cmd) {
        return cmd.toLowerCase(Locale.US).replaceAll("\\s+", " ").trim();
    }

    static boolean isDangerous(String cmd) {
        String c = norm(cmd);
        for (String d : DANGER) if (c.contains(d)) return true;
        return false;
    }

    boolean dangerousAllowed() {
        return "1".equals(Store.get(this, "board_danger", "0"));
    }

    // --------------------------------------------------------------- reply

    /** Answers are signed with the PC secret so nobody can fake one. */
    /** Makes the PC key once; the private half never leaves the phone. */
    void ensurePcKey() { ensurePcKey(this); }

    static String ownerName(android.content.Context c) {
        String n = Store.get(c, "owner_name", "owner");
        return n.trim().length() == 0 ? "owner" : n.trim();
    }

    static synchronized void ensurePcKey(android.content.Context c) {
        String priv = Store.get(c, "pc_priv_b64", "");
        String pub = Store.get(c, "pc_pub", "");
        if (priv.length() > 0 && pub.length() > 0 && Crypto.pubFrom(pub) != null) {
            try {
                byte[] raw = android.util.Base64.decode(priv, android.util.Base64.NO_WRAP);
                java.security.KeyFactory.getInstance("EC").generatePrivate(
                        new java.security.spec.PKCS8EncodedKeySpec(raw));
                return;  // existing key pair is intact: never rotate it
            } catch (Exception ignored) { }
        }
        java.security.KeyPair kp = Crypto.newKeyPair();
        if (kp == null) return;
        Store.setSync(c, "pc_priv_b64",
                android.util.Base64.encodeToString(kp.getPrivate().getEncoded(),
                        android.util.Base64.NO_WRAP));
        Store.setSync(c, "pc_pub", Crypto.pubB64(kp.getPublic()));
        Store.setSync(c, "pc_fp", Crypto.fingerprint(kp.getPublic()));
    }

    /** Hands the PC public key to one identity so it can check our replies. */
    boolean publishPcKey(Boards.B b) {
        ensurePcKey();
        String pub = Store.get(this, "pc_pub", "");
        if (pub.length() == 0) return false;
        return Board.post(b.url, b.board, b.key, ownerName(PollService.this), b.name,
                "PCKEY|" + pub + "|" + Store.get(this, "pc_fp", ""));
    }

    /** Signs an answer with the PC key. */
    String signReply(String text, String reqNonce) {
        String priv = Store.get(this, "pc_priv_b64", "");
        if (priv.length() == 0) return text;
        String inner = (reqNonce == null || reqNonce.length() == 0)
                ? text : "RE|" + reqNonce + "|" + text;
        try {
            byte[] raw = android.util.Base64.decode(priv, android.util.Base64.NO_WRAP);
            java.security.KeyFactory kf = java.security.KeyFactory.getInstance("EC");
            java.security.PrivateKey sk = kf.generatePrivate(
                    new java.security.spec.PKCS8EncodedKeySpec(raw));
            long ts = System.currentTimeMillis() / 1000;
            String nonce = Long.toHexString(System.nanoTime());
            String sig = Crypto.signB64(sk, ts + "|" + nonce + "|" + inner);
            if (sig.length() == 0) return text;
            return "BRIDGE2|" + ts + "|" + nonce + "|" + sig + "|" + inner;
        } catch (Exception e) {
            return text;
        }
    }

    boolean reply(Boards.B b, String to, String text, boolean sign) {
        return reply(b, to, text, sign, "");
    }

    boolean reply(Boards.B b, String to, String text, boolean sign, String reqNonce) {
        String board = b == null ? "" : b.url.trim();
        String key = b == null ? "" : b.key.trim();
        String body = sign ? signReply(text, reqNonce) : text;
        if (sign && !body.startsWith("BRIDGE2|")) {
            Store.addLog(this, "الرد ما اتبعتش: مفيش مفتاح توقيع للكمبيوتر");
            note("مش قادر أوقّع الرد — مش هبعت رد من غير توقيع");
            return false;
        }
        boolean sent = board.length() > 0 && key.length() > 0
                && Board.post(board, b == null ? "" : b.board, key, ownerName(PollService.this), to, body);
        Store.addLog(this, sent ? "  اتبعت الرد على اللوحة" : "  فشل إرسال الرد للوحة");
        note(sent ? "نفّذت أمر من " + to : "الرد ما اتبعتش للوحة");
        return sent;
    }

    /** If the app died mid-command, say so instead of staying silent for ever. */
    void recoverInterrupted() {
        String pending = Store.get(this, "board_pending", "");
        if (pending == null || pending.length() == 0) return;
        String[] parts = pending.split("\u0001");
        if (parts.length >= 4) {
            Boards.B b = Boards.find(Boards.load(this), parts[0]);
            if (b != null && reply(b, parts[2],
                    "⚠️ الأمر اتقطع قبل ما يخلص (التطبيق قفل أو الموبايل نام):\n$ "
                            + parts[3] + "\nلو محتاجه، ابعته تاني.", true)) {
                Store.setSync(this, "board_pending", "");
            }
        } else {
            Store.setSync(this, "board_pending", "");
        }
    }

    // -------------------------------------------------------------- memory

    boolean seen(String id) {
        if (id == null || id.length() == 0) return false;
        return ("," + Store.get(this, "board_seen", "") + ",").contains("," + id + ",");
    }

    synchronized void markSeen(String id) {
        if (id == null || id.length() == 0) return;
        LinkedHashSet<String> set = new LinkedHashSet<>();
        for (String s : Store.get(this, "board_seen", "").split(","))
            if (s.trim().length() > 0) set.add(s.trim());
        set.add(id);
        List<String> list = new ArrayList<>(set);
        while (list.size() > 300) list.remove(0);
        StringBuilder sb = new StringBuilder();
        for (String s : list) { if (sb.length() > 0) sb.append(','); sb.append(s); }
        Store.set(this, "board_seen", sb.toString());
    }

    boolean nonceSeen(String board, String nonce) {
        if (nonce == null || nonce.length() == 0) return false;
        String all = Store.get(this, "nonce_" + board, "");
        return ("," + all + ",").contains("," + nonce + ",");
    }

    synchronized void markNonce(String board, String nonce) {
        if (nonce == null || nonce.length() == 0) return;
        LinkedHashSet<String> set = new LinkedHashSet<>();
        for (String x : Store.get(this, "nonce_" + board, "").split(","))
            if (x.trim().length() > 0) set.add(x.trim());
        set.add(nonce);
        List<String> list = new ArrayList<>(set);
        while (list.size() > 400) list.remove(0);
        StringBuilder sb = new StringBuilder();
        for (String x : list) { if (sb.length() > 0) sb.append(','); sb.append(x); }
        Store.set(this, "nonce_" + board, sb.toString());
    }

    void note(String s) {
        Store.set(this, "board_status", clock() + "  " + s);
    }

    /** Two moments only: a command needs him, and a command finished. */
    void tell(String title, String body, int id) {
        try {
            NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            if (Build.VERSION.SDK_INT >= 26) {
                nm.createNotificationChannel(new NotificationChannel(CHANNEL, "Bridge Control",
                        NotificationManager.IMPORTANCE_DEFAULT));
            }
            Intent open = new Intent(this, MainActivity.class);
            open.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
            PendingIntent pi = PendingIntent.getActivity(this, id, open,
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            Notification.Builder b = Build.VERSION.SDK_INT >= 26
                    ? new Notification.Builder(this, CHANNEL) : new Notification.Builder(this);
            b.setSmallIcon(android.R.drawable.stat_notify_sync)
                    .setContentTitle(title).setContentText(body)
                    .setContentIntent(pi).setAutoCancel(true);
            nm.notify(id, b.build());
        } catch (Exception ignored) { }
    }


    // ---------------------------------------------------------- Telegram

    String telegramConfigStamp() {
        return Store.providerPlatform(this) + "|"
                + Store.providerBotToken(this).hashCode() + "|"
                + Store.providerAllowedChatId(this) + "|"
                + (Store.telegramListening(this) ? "1" : "0");
    }

    void telegramLoop() {
        int failures = 0;
        while (alive) {
            int gen = telegramGen;
            try {
                if (!Store.telegramListening(this)) {
                    Store.setTelegramStatus(this, "Stopped", "");
                    if (!boardEnabled()) {
                        stopSelf();
                        return;
                    }
                    sleepTelegram(1000, gen);
                    continue;
                }
                if (!Store.telegramEligible(this)) {
                    // Listening is on but the config can never poll
                    // (wrong platform, malformed bot token, or bad
                    // chat id — e.g. left over from an older build).
                    // Turn listening off instead of holding a
                    // foreground service forever re-checking a config
                    // that only a Save + explicit toggle can fix;
                    // the Error status stays visible in Settings.
                    Store.setTelegramListening(this, false);
                    Store.setTelegramStatus(this, "Error",
                            "Telegram config incomplete");
                    if (!boardEnabled()) {
                        stopSelf();
                        return;
                    }
                    sleepTelegram(1000, gen);
                    continue;
                }
                String stamp = telegramConfigStamp();
                String token = Store.providerBotToken(this);
                long allowed = TelegramLogic.parseChatId(
                        Store.providerAllowedChatId(this));
                long offset = Store.telegramOffset(this);
                Store.setTelegramStatus(this, "Polling", "");
                final int pollGen = gen;
                TelegramClient.Result r = TelegramClient.getUpdates(
                        token, offset,
                        () -> telegramStill(pollGen, stamp));
                if (!alive) return;
                if (gen != telegramGen || !stamp.equals(telegramConfigStamp())) {
                    // Stopped or reconfigured mid-poll (the long poll
                    // was disconnected): discard, never act on it.
                    failures = 0;
                    continue;
                }
                if (!r.ok()) {
                    if (r.code == 401 || r.code == 403) {
                        // Invalid/revoked bot token: retrying forever
                        // only hammers Telegram. Stop until the user
                        // fixes the token and toggles listening again.
                        Store.setTelegramListening(this, false);
                        Store.setTelegramStatus(this, "Error",
                                TelegramLogic.redact(r.error, token));
                        telegramGen++;
                        if (!boardEnabled()) { stopSelf(); return; }
                        sleepTelegram(1000, telegramGen);
                        continue;
                    }
                    failures++;
                    Store.setTelegramStatus(this, "Error",
                            TelegramLogic.redact(r.error, token));
                    if (!sleepTelegram(TelegramLogic.backoffMs(
                            failures, Math.random()), gen))
                        failures = 0;
                    continue;
                }
                failures = 0;
                Store.setTelegramStatus(this, "Polling", "");
                for (TelegramClient.Update up : r.updates) {
                    if (!telegramStill(gen, stamp)) break;
                    handleTelegramUpdate(token, allowed, up, gen, stamp);
                }
            } catch (InterruptedException e) {
                return;
            } catch (Throwable t) {
                // Never crash the foreground service, and never surface a
                // raw exception that could carry a token-bearing URL.
                if (gen != telegramGen) { failures = 0; continue; }
                failures++;
                try {
                    Store.setTelegramStatus(this, "Error",
                            "Telegram polling error");
                    if (!sleepTelegram(TelegramLogic.backoffMs(
                            failures, Math.random()), gen))
                        failures = 0;
                } catch (InterruptedException e) {
                    return;
                } catch (Throwable ignored) { }
            }
        }
    }

    void handleTelegramUpdate(String token, long allowed,
                              TelegramClient.Update up, int gen,
                              String stamp) {
        long offset = Store.telegramOffset(this);
        if (!TelegramLogic.shouldProcess(offset, up.updateId)) return;
        long next = TelegramLogic.nextOffset(offset, up.updateId);
        // At-most-once: claim the update BEFORE acting on it. If the
        // process dies mid-command, the restart must not execute the
        // same command a second time; the user can always resend.
        Store.saveTelegramHandled(this, up.updateId, next);
        boolean stopListening = false;
        try {
            if (!TelegramLogic.authorized(allowed, up.chatId,
                    up.fromId, up.hasFrom)) {
                Store.incrementTelegramIgnoredUnauthorized(this);
                return; // silent: no reply to unauthorized chats
            }
            String text = up.text == null ? "" : up.text.trim();
            if (text.length() == 0) return;
            TelegramLogic.Route route = TelegramLogic.route(text);
            // /stop is exempt from the rate limiter: a stop sent
            // within a second of the previous command (or repeated
            // within the duplicate window) must never be silently
            // dropped while that command keeps running.
            if (route != TelegramLogic.Route.STOP
                    && !telegramRate.accept(text,
                            System.currentTimeMillis()))
                return; // rapid burst / duplicate: silently ignored
            switch (route) {
                case HELP:
                    telegramReply(token, allowed, TelegramLogic.helpText(),
                            gen, stamp);
                    break;
                case STATUS:
                    telegramReply(token, allowed, telegramStatusText(),
                            gen, stamp);
                    break;
                case SCREEN:
                    submitTelegramCmd(() -> {
                        try { telegramScreen(token, allowed, gen, stamp); }
                        catch (Throwable ignored) { }
                    });
                    break;
                case STOP: {
                    // Cancel every queued/running command at once, then stop.
                    // Also disconnect every Telegram connection those
                    // commands have in flight (sendMessage/sendPhoto),
                    // not just the long poll: interrupting the command
                    // thread alone does not abort a blocked socket
                    // read, so a photo/reply could still land after
                    // /stop. The stop reply below opens a fresh
                    // connection under the new generation.
                    cancelTelegramCmds();
                    telegramGen++;
                    TelegramClient.cancelActive();
                    stopListening = telegramStop(token, allowed,
                            telegramGen, stamp);
                    break;
                }
                case PLAIN:
                    submitTelegramCmd(() -> {
                        try {
                            telegramPlain(token, allowed, text, gen, stamp);
                        } catch (Throwable ignored) { }
                    });
                    break;
                default:
                    break;
            }
        } catch (Throwable t) {
            try {
                telegramReply(token, allowed,
                        "⚠️ حصلت مشكلة في تنفيذ الأمر — جرّب تاني.",
                        gen, stamp);
            } catch (Throwable ignored) { }
        } finally {
            if (stopListening) {
                Store.setTelegramListening(this, false);
                Store.setTelegramStatus(this, "Stopped", "");
                telegramGen++; // abandon the rest of this batch at once
                if (!boardEnabled()) stopSelf();
            }
        }
    }

    boolean telegramReply(String token, long chatId, String text,
                          int gen, String stamp) {
        // Listening stopped / config changed while working: stay silent.
        if (!telegramStill(gen, stamp)) return false;
        TelegramClient.Result r = TelegramClient.sendMessage(
                token, chatId, text, () -> telegramStill(gen, stamp));
        if (!r.ok() && (r.code == 429 || r.code >= 500 || r.code < 0)
                && telegramStill(gen, stamp)) {
            try { sleepTelegram(1500, gen); }
            catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
            if (telegramStill(gen, stamp))
                r = TelegramClient.sendMessage(token, chatId, text,
                        () -> telegramStill(gen, stamp));
        }
        if (!r.ok()) {
            Store.setTelegramStatus(this, "Error",
                    TelegramLogic.redact(r.error, token));
            return false;
        }
        return true;
    }

    boolean pcReady(StringBuilder why) {
        if (Store.base(this).length() == 0) {
            why.append("الموبايل مش عارف عنوان الكمبيوتر — اربطه الأول "
                    + "من التطبيق (USB أو شبكة خاصة أو Tailscale).");
            return false;
        }
        if (!Store.paired(this)) {
            why.append("الموبايل مش مربوط بالكمبيوتر — اعمل ربط الأول "
                    + "من التطبيق.");
            return false;
        }
        return true;
    }

    String telegramStatusText() {
        StringBuilder why = new StringBuilder();
        if (!pcReady(why))
            return "📱 Telegram polling شغال من الموبايل.\n⚠️ " + why;
        Api.R r = Api.get(Store.base(this), "/api/status",
                Store.token(this), Store.device(this));
        if (!r.ok()) {
            return "📱 Telegram polling شغال من الموبايل.\n"
                    + "🔴 الكمبيوتر مش بيرد (HTTP " + r.code + ") — "
                    + "اتأكد إن Bridge Control شغال وإن الموبايل على "
                    + "نفس الشبكة الخاصة / USB / Tailscale.";
        }
        try {
            org.json.JSONObject o = new org.json.JSONObject(r.body);
            org.json.JSONObject visual = o.optJSONObject("visual");
            org.json.JSONObject screen = o.optJSONObject("screen");
            String vState = visual == null ? "idle"
                    : MainActivity.visualStr(visual, "state");
            if (vState.length() == 0) vState = "idle";
            String vMode = visual == null ? ""
                    : MainActivity.visualStr(visual, "mode");
            int vStep = visual == null ? 0 : visual.optInt("step", 0);
            int vMax = visual == null ? 0 : visual.optInt("max_steps", 0);
            boolean screenOn = screen != null && screen.optBoolean("on", false);
            String host = MainActivity.visualStr(o, "host");
            String version = MainActivity.visualStr(o, "version");
            return "🟢 الكمبيوتر متصل — " + (host.length() == 0 ? "PC" : host)
                    + "\nBridge Control v"
                    + (version.length() == 0 ? "?" : version)
                    + " · شغلانات شغالة: " + o.optInt("running", 0)
                    + "\nالتحكم البصري: " + vState
                    + (vMode.length() == 0 ? "" : " (" + vMode + ")")
                    + (vMax > 0 ? " · خطوة " + vStep + "/" + vMax : "")
                    + "\nالشاشة: " + (screenOn ? "مفتوحة للموبايل" : "مقفولة")
                    + "\nTelegram: Polling من الموبايل";
        } catch (Exception e) {
            return "🟢 الكمبيوتر رد، بس حالته ما اتقرتش. جرّب /status تاني.";
        }
    }

    void telegramScreen(String token, long allowed, int gen, String stamp) {
        StringBuilder why = new StringBuilder();
        if (!pcReady(why)) {
            telegramReply(token, allowed, "⚠️ " + why, gen, stamp);
            return;
        }
        String base = Store.base(this);
        Api.Bin shot = Api.getBytesR(base, "/api/screen",
                Store.token(this), Store.device(this));
        if (shot.code == 200 && shot.data != null && shot.data.length > 0) {
            sendTelegramPhoto(token, allowed, shot.data, gen, stamp);
            return;
        }
        if (shot.code < 0) {
            telegramReply(token, allowed,
                    "🔴 الكمبيوتر مش بيرد — ما عرفتش أجيب لقطة الشاشة.", gen, stamp);
            return;
        }
        // Locked: ask on the PC page and wait for the person there.
        // Recheck the generation immediately before the POST: a /stop
        // that landed while fetching the shot must not ask the PC.
        if (!telegramStill(gen, stamp)) return;
        Api.R ask = Api.post(base, "/api/screen/ask", Store.token(this),
                Store.device(this), "{}", "telegram");
        if (!ask.ok()) {
            telegramReply(token, allowed,
                    "⚠️ الشاشة مقفولة وطلب الموافقة ما وصلش للكمبيوتر (HTTP "
                    + ask.code + ").", gen, stamp);
            return;
        }
        telegramReply(token, allowed,
                "🖥️ الشاشة مقفولة — طلبت موافقة من صفحة الكمبيوتر. "
                + "وافق هناك وهبعتلك لقطة واحدة هنا.", gen, stamp);
        long until = System.currentTimeMillis() + 120000;
        while (System.currentTimeMillis() < until
                && telegramStill(gen, stamp)) {
            try { if (!sleepTelegram(3000, gen)) return; }
            catch (InterruptedException e) { return; }
            shot = Api.getBytesR(base, "/api/screen",
                    Store.token(this), Store.device(this));
            if (shot.code == 200 && shot.data != null
                    && shot.data.length > 0) {
                sendTelegramPhoto(token, allowed, shot.data, gen, stamp);
                return;
            }
            if (shot.code < 0) break;
        }
        telegramReply(token, allowed,
                "⌛ ما جتش موافقة شاشة من الكمبيوتر في دقيقتين — "
                + "ابعت /screen تاني لما تكون جاهز توافق هناك.", gen, stamp);
    }

    void sendTelegramPhoto(String token, long allowed, byte[] jpeg,
                           int gen, String stamp) {
        if (!telegramStill(gen, stamp)) return;
        TelegramClient.Result r = TelegramClient.sendPhoto(token, allowed,
                jpeg, "Bridge Control — لقطة شاشة واحدة",
                () -> telegramStill(gen, stamp));
        if (!r.ok()) {
            Store.setTelegramStatus(this, "Error",
                    TelegramLogic.redact(r.error, token));
            telegramReply(token, allowed,
                    "⚠️ جبت اللقطة بس إرسالها لتيليجرام فشل: "
                    + TelegramLogic.redact(r.error, token), gen, stamp);
        }
    }

    /** Returns true when Telegram listening should stop after replying. */
    boolean telegramStop(String token, long allowed, int gen, String stamp) {
        StringBuilder why = new StringBuilder();
        if (!pcReady(why)) {
            telegramReply(token, allowed, "⚠️ " + why
                    + "\nهقفل استقبال تيليجرام على الموبايل.", gen, stamp);
            return true;
        }
        String base = Store.base(this);
        Api.R visual = Api.post(base, "/api/visual/stop",
                Store.token(this), Store.device(this), "{}", "telegram");
        Api.R stop = Api.post(base, "/api/stop", Store.token(this),
                Store.device(this), "{}", "telegram");
        if (stop.ok()) {
            telegramReply(token, allowed,
                    "⏹ إيقاف فوري تم على الكمبيوتر، والتحكم البصري اتنهى. "
                    + "استقبال تيليجرام هيقفل دلوقتي؛ شغّله من التطبيق "
                    + "لما تحب.", gen, stamp);
        } else {
            telegramReply(token, allowed,
                    "⚠️ طلب الإيقاف الفوري ما اتنفذش على الكمبيوتر (HTTP "
                    + stop.code + ")"
                    + (visual.ok() ? "، بس التحكم البصري اتوقف." : ".")
                    + " استقبال تيليجرام هيقفل على الموبايل.", gen, stamp);
        }
        return true;
    }

    /**
     * Plain text goes through the exact PC /api/exec validation and
     * approval pipeline used by the phone and Board. No raw shell path
     * exists here: dangerous requests wait for the PC approval card.
     */
    void telegramPlain(String token, long allowed, String text,
                       int gen, String stamp) {
        StringBuilder why = new StringBuilder();
        if (!pcReady(why)) {
            telegramReply(token, allowed, "⚠️ " + why, gen, stamp);
            return;
        }
        if (!telegramStill(gen, stamp)) return;
        String base = Store.base(this);
        Store.addLog(this, "من تيليجرام: " + text);
        // Recheck the generation immediately before the POST.
        if (!telegramStill(gen, stamp)) return;
        Api.R r = Api.post(base, "/api/exec", Store.token(this),
                Store.device(this),
                "{\"cmd\":\"" + MainActivity.esc(text)
                        + "\",\"via\":\"telegram\"}", "telegram");
        long approvalUntil = System.currentTimeMillis() + 180000;
        while (r.code == 409 && Api.truthy(r.body, "needs_confirm")
                && Api.s(r.body, "request").length() > 0) {
            String req = Api.s(r.body, "request");
            telegramReply(token, allowed,
                    "🛑 الطلب ده محتاج موافقة صاحب الكمبيوتر من صفحته:\n"
                    + text + "\nهوافق هناك وهكمل لوحدي.", gen, stamp);
            boolean decided = false;
            while (System.currentTimeMillis() < approvalUntil
                    && telegramStill(gen, stamp)) {
                try { if (!sleepTelegram(3000, gen)) return; }
                catch (InterruptedException e) { return; }
                if (!telegramStill(gen, stamp)) return;
                r = Api.post(base, "/api/exec", Store.token(this),
                        Store.device(this),
                        "{\"cmd\":\"" + MainActivity.esc(text)
                                + "\",\"confirm\":\"" + req
                                + "\",\"via\":\"telegram\"}", "telegram");
                if (r.code == 409
                        && Api.truthy(r.body, "needs_confirm")) continue;
                decided = true;
                break;
            }
            if (!decided) {
                telegramReply(token, allowed,
                        "⌛ الموافقة ما جتش من الكمبيوتر في ٣ دقايق — "
                        + "ابعت الطلب تاني لو لسه عايزه.", gen, stamp);
                return;
            }
        }
        if (!r.ok()) {
            String err = Api.s(r.body, "error");
            if (r.code == 403 && Api.truthy(r.body, "refused"))
                telegramReply(token, allowed,
                        "⛔ صاحب الكمبيوتر رفض الطلب:\n" + text, gen, stamp);
            else if (r.code == 401)
                telegramReply(token, allowed,
                        "⚠️ الكمبيوتر مش قبل مفتاح الموبايل — اربط من جديد.", gen, stamp);
            else
                telegramReply(token, allowed,
                        "⚠️ الطلب ما اتنفذش (HTTP " + r.code + ")"
                        + (err.length() == 0 ? "" : ": " + err), gen, stamp);
            return;
        }
        if (Api.truthy(r.body, "chat")) {
            String noteText = Api.s(r.body, "note");
            telegramReply(token, allowed,
                    (noteText.length() == 0
                            ? "وصلت رسالتك للكمبيوتر." : noteText)
                    + "\nابعت /help للأوامر، أو اكتب طلب تنفيذ واضح.", gen, stamp);
            return;
        }
        String id = Api.s(r.body, "id");
        if (id.length() == 0) {
            telegramReply(token, allowed,
                    "⚠️ الكمبيوتر قبل الطلب بس ما بدأش شغلانة.", gen, stamp);
            return;
        }
        String out = "", status = "running", exit = "";
        int errors = 0;
        long until = System.currentTimeMillis() + 5 * 60 * 1000;
        while (System.currentTimeMillis() < until
                && telegramStill(gen, stamp)) {
            try { if (!sleepTelegram(800, gen)) return; }
            catch (InterruptedException e) { status = "lost"; break; }
            Api.R j = Api.get(base, "/api/job/" + id,
                    Store.token(this), Store.device(this));
            if (!j.ok() || Api.s(j.body, "status").length() == 0) {
                if (j.code == 401 || j.code == 404 || ++errors >= 10) {
                    status = "lost";
                    break;
                }
                continue;
            }
            errors = 0;
            out = Api.s(j.body, "output");
            status = Api.s(j.body, "status");
            exit = Api.s(j.body, "exit");
            if (!"running".equals(status) && !"pending".equals(status)
                    && !"queued".equals(status)) break;
        }
        String shown = out.length() > 3000
                ? out.substring(out.length() - 3000) : out;
        if (shown.trim().length() == 0) shown = "(مفيش مخرجات)";
        String head = "lost".equals(status)
                ? "⚠️ انقطعت متابعة الطلب (#" + id + ")"
                : ("running".equals(status) || "pending".equals(status)
                        || "queued".equals(status))
                ? "⏳ الطلب لسه شغال بعد ٥ دقايق (#" + id + ")"
                : ("0".equals(exit) ? "✅ تم" : "⚠️ خلص")
                        + " (#" + id + ", exit "
                        + (exit.length() == 0 ? "?" : exit) + ")";
        telegramReply(token, allowed, head + "\n" + text + "\n\n" + shown, gen, stamp);
    }

    static String clock() {
        return new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date());
    }
}
