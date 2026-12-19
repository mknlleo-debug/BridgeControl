package com.bridgecontrol.app;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.os.Build;
import android.service.notification.NotificationListenerService;
import android.service.notification.StatusBarNotification;

/**
 * Reads WhatsApp notifications that start with !run and runs the rest of the
 * message on the PC. The PC is only reachable on the local network; nothing
 * here talks to any other service.
 */
public class NotifListener extends NotificationListenerService {

    static final String PREFIX = "!run";
    static final String CHANNEL = "bridge";

    private static String lastCmd = "";
    private static long lastAt = 0;

    @Override
    public void onNotificationPosted(StatusBarNotification sbn) {
        try {
            String pkg = sbn.getPackageName();
            if (pkg == null) return;
            if (!pkg.equals("com.whatsapp") && !pkg.equals("com.whatsapp.w4b")) return;
            Notification n = sbn.getNotification();
            if (n == null || n.extras == null) return;
            CharSequence title = n.extras.getCharSequence(Notification.EXTRA_TITLE);
            CharSequence text = n.extras.getCharSequence(Notification.EXTRA_TEXT);
            if (text == null) text = n.extras.getCharSequence(Notification.EXTRA_BIG_TEXT);
            if (text == null) return;
            String body = text.toString().trim();
            if (!body.startsWith(PREFIX)) return;
            // "!runner" must not count as a command
            if (body.length() > PREFIX.length()
                    && !Character.isWhitespace(body.charAt(PREFIX.length()))) return;
            final String cmd = body.substring(PREFIX.length()).trim();
            if (cmd.length() == 0) return;

            // Only chats or people the owner named on the phone may run commands.
            // Without this, anyone who can send a WhatsApp message could run
            // anything on the PC just by typing "!run ...".
            String allow = Store.get(this, "notif_from", "").trim();
            if (allow.length() == 0) return;
            String from = title == null ? "" : title.toString().trim();
            boolean okFrom = false;
            for (String part : allow.split(",")) {
                String one = part.trim();
                if (one.length() > 0 && from.contains(one)) { okFrom = true; break; }
            }
            if (!okFrom) return;
            long now = System.currentTimeMillis();
            if (cmd.equals(lastCmd) && now - lastAt < 20000) return;
            lastCmd = cmd;
            lastAt = now;
            handle(cmd);
        } catch (Throwable ignored) {
        }
    }

    void handle(final String cmd) {
        new Thread(() -> {
            String base = Store.base(this);
            if (base.length() == 0) {
                notify("مفيش عنوان للكمبيوتر", "افتح التطبيق واربطه الأول");
                return;
            }
            if (!Store.paired(this)) {
                notify("الموبايل مش مربوط", "افتح التطبيق واضغط «طلب ربط» الأول");
                return;
            }
            Store.addLog(this, "من الشات: " + cmd);
            Api.R r = Api.post(base, "/api/exec", Store.token(this), Store.device(this),
                    "{\"cmd\":\"" + MainActivity.esc(cmd) + "\"}");
            if (r.code == 409 && Api.truthy(r.body, "needs_confirm")) {
                notify("مستني موافقة على الكمبيوتر",
                        "الأمر ده محتاج موافقة من صفحة الكمبيوتر: " + cmd);
                Store.addLog(this, "مستني موافقة: " + cmd);
                return;
            }
            if (!r.ok()) {
                String why = Api.s(r.body, "error");
                notify("الأمر اترفض", why.length() == 0 ? "الكمبيوتر ما ردش صح" : why);
                Store.addLog(this, "مرفوض: " + why);
                return;
            }
            String id = Api.s(r.body, "id");
            if (id.length() == 0) {
                String note = Api.s(r.body, "note");
                notify(note.length() == 0 ? "الكمبيوتر ما بدأش الأمر" : "رد الكمبيوتر",
                        note.length() == 0 ? cmd : note);
                return;
            }
            String out = "";
            int errors = 0;
            long deadline = System.currentTimeMillis() + 10 * 60 * 1000;
            while (System.currentTimeMillis() < deadline) {
                try { Thread.sleep(700); } catch (InterruptedException e) { return; }
                Api.R j = Api.get(base, "/api/job/" + id, Store.token(this), Store.device(this));
                if (!j.ok() || Api.s(j.body, "status").length() == 0) {
                    if (j.code == 401 || j.code == 404 || ++errors >= 10) {
                        notify("انقطعت متابعة الأمر",
                                "مش عارف الأمر خلص ولا لأ — شوف التطبيق أو الكمبيوتر");
                        return;
                    }
                    continue;
                }
                errors = 0;
                out = Api.s(j.body, "output");
                String st = Api.s(j.body, "status");
                if (!"running".equals(st) && !"pending".equals(st) && !"queued".equals(st)) {
                    String ex = Api.s(j.body, "exit");
                    Store.addLog(this, "  exit " + ex + "  " + (out.length() > 300 ? out.substring(0, 300) : out));
                    notify("خلص: exit " + (ex.length() == 0 ? "?" : ex),
                            out.length() > 500 ? out.substring(0, 500) + "…" : out);
                    return;
                }
            }
            notify("لسه شغال", "الأمر خد وقت طويل، شوف التطبيق");
        }).start();
    }

    void notify(String title, String body) {
        try {
            NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            if (Build.VERSION.SDK_INT >= 26) {
                NotificationChannel ch = new NotificationChannel(CHANNEL, "Bridge Control",
                        NotificationManager.IMPORTANCE_DEFAULT);
                nm.createNotificationChannel(ch);
            }
            PendingIntent pi = PendingIntent.getActivity(this, 0,
                    new Intent(this, MainActivity.class),
                    Build.VERSION.SDK_INT >= 23 ? PendingIntent.FLAG_IMMUTABLE : 0);
            Notification.Builder b = Build.VERSION.SDK_INT >= 26
                    ? new Notification.Builder(this, CHANNEL)
                    : new Notification.Builder(this);
            b.setSmallIcon(android.R.drawable.stat_sys_download_done)
                    .setContentTitle(title)
                    .setContentText(body)
                    .setStyle(new Notification.BigTextStyle().bigText(body))
                    .setContentIntent(pi)
                    .setAutoCancel(true);
            nm.notify((int) (System.currentTimeMillis() % 100000), b.build());
        } catch (Throwable ignored) {
        }
    }
}
