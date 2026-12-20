package com.bridgecontrol.app;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.ArrayList;
import java.util.List;

/**
 * Minimal Telegram Bot API client used only by the Android foreground
 * PollService. The bot token necessarily appears in the HTTPS request
 * path required by Telegram; it is never logged, returned in an error,
 * stored in a status string, or included in an exception message.
 */
public final class TelegramClient {
    private TelegramClient() { }

    /**
     * Every in-flight Telegram connection, so stopping listening can
     * disconnect a 25-second long poll at once instead of letting it
     * (and any updates it returns) run on after the user said stop.
     * This must be a set, not a single slot: getUpdates runs on the
     * poll thread while sendMessage/sendPhoto run on the command
     * thread, so several connections are routinely in flight at
     * once and a stop must cancel ALL of them — with one slot the
     * newest registration evicted the older connection, which then
     * ran on to its full timeout after the user said stop.
     * Guarded by ACTIVE_LOCK.
     */
    private static final java.util.Set<HttpURLConnection> ACTIVE =
            new java.util.HashSet<>();

    private static final Object ACTIVE_LOCK = new Object();

    public static void cancelActive() {
        java.util.List<HttpURLConnection> all;
        synchronized (ACTIVE_LOCK) {
            all = new java.util.ArrayList<>(ACTIVE);
            ACTIVE.clear();
        }
        for (HttpURLConnection c : all) {
            try { c.disconnect(); } catch (Throwable ignored) { }
        }
    }

    private static HttpURLConnection open(String token, String method)
            throws Exception {
        return open(token, method, null);
    }

    /**
     * Register as the active connection and re-check validity under
     * the same lock cancelActive uses: a stop that lands before
     * registration is caught by stillValid, a stop after it
     * disconnects this connection. No window where a stopped poll
     * runs on for its full timeout.
     */
    private static HttpURLConnection open(String token, String method,
            java.util.function.BooleanSupplier stillValid) throws Exception {
        HttpURLConnection conn = (HttpURLConnection) new URL(
                endpoint(token, method)).openConnection();
        // The token is in the path: a redirect must never carry it
        // to another host.
        conn.setInstanceFollowRedirects(false);
        conn.setRequestProperty("User-Agent", Api.UA);
        synchronized (ACTIVE_LOCK) {
            ACTIVE.add(conn);
            if (stillValid != null && !stillValid.getAsBoolean()) {
                ACTIVE.remove(conn);
                conn.disconnect();
                throw new java.io.IOException("telegram stopped");
            }
        }
        return conn;
    }

    private static void close(HttpURLConnection conn) {
        if (conn != null) {
            synchronized (ACTIVE_LOCK) { ACTIVE.remove(conn); }
            conn.disconnect();
        }
    }

    public static final class Update {
        public long updateId = -1;
        public long chatId = 0;
        public long fromId = 0;
        public boolean hasFrom = false;
        public String text = "";
    }

    public static final class Result {
        public int code = -1;
        public String error = "";
        public List<Update> updates = new ArrayList<>();
        public boolean ok() { return code >= 200 && code < 300 && error.length() == 0; }
    }

    private static String endpoint(String token, String method) {
        return "https://api.telegram.org/bot" + token.trim() + "/" + method;
    }

    private static String readBody(HttpURLConnection conn, int code) {
        InputStream in = null;
        try {
            in = code >= 400 ? conn.getErrorStream() : conn.getInputStream();
            // Capped streaming read: the old cap was checked only after
            // readLine had already materialised one unbounded line.
            return Api.readBodyCapped(in, 2 * 1024 * 1024);
        } catch (Exception ignored) {
            return "";
        }
    }

    private static Result postJson(String token, String method,
                                   JSONObject body, int readTimeoutMs) {
        return postJson(token, method, body, readTimeoutMs, null);
    }

    private static Result postJson(String token, String method,
            JSONObject body, int readTimeoutMs,
            java.util.function.BooleanSupplier stillValid) {
        Result out = new Result();
        if (!TelegramLogic.validBotToken(token)) {
            out.error = TelegramLogic.safeError(401, "", token);
            return out;
        }
        HttpURLConnection conn = null;
        try {
            conn = open(token, method, stillValid);
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(10000);
            conn.setReadTimeout(readTimeoutMs);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type",
                    "application/json; charset=utf-8");
            byte[] payload = body.toString().getBytes("UTF-8");
            conn.setFixedLengthStreamingMode(payload.length);
            try (OutputStream os = conn.getOutputStream()) {
                os.write(payload);
                os.flush();
            }
            out.code = conn.getResponseCode();
            String raw = readBody(conn, out.code);
            JSONObject json = null;
            try { json = new JSONObject(raw); } catch (Exception ignored) { }
            boolean apiOk = json != null && json.optBoolean("ok", false);
            if (!apiOk) {
                String detail = json == null ? ""
                        : json.optString("description", "");
                out.error = TelegramLogic.safeError(out.code, detail, token);
                if (out.code >= 200 && out.code < 300) out.code = 502;
                return out;
            }
            JSONArray arr = json.optJSONArray("result");
            if (arr != null) {
                for (int i = 0; i < arr.length(); i++) {
                    JSONObject u = arr.optJSONObject(i);
                    if (u == null) continue;
                    Update up = new Update();
                    up.updateId = u.optLong("update_id", -1);
                    JSONObject msg = u.optJSONObject("message");
                    if (msg == null) msg = u.optJSONObject("edited_message");
                    if (msg != null) {
                        JSONObject chat = msg.optJSONObject("chat");
                        if (chat != null) up.chatId = chat.optLong("id", 0);
                        JSONObject from = msg.optJSONObject("from");
                        if (from != null && from.has("id")) {
                            up.hasFrom = true;
                            up.fromId = from.optLong("id", 0);
                        }
                        up.text = msg.optString("text", "");
                        if (up.text.length() == 0)
                            up.text = msg.optString("caption", "");
                    }
                    out.updates.add(up);
                }
            }
            return out;
        } catch (Exception e) {
            out.code = -1;
            out.error = TelegramLogic.safeError(-1, "", token);
            return out;
        } finally {
            close(conn);
        }
    }

    /** Long polling: Telegram holds this request for up to 25 seconds. */
    public static Result getUpdates(String token, long offset,
            java.util.function.BooleanSupplier stillValid) {
        try {
            JSONObject body = new JSONObject();
            body.put("offset", Math.max(0, offset));
            body.put("timeout", 25);
            body.put("allowed_updates", new JSONArray().put("message"));
            return postJson(token, "getUpdates", body, 35000, stillValid);
        } catch (Exception e) {
            Result r = new Result();
            r.error = TelegramLogic.safeError(-1, "", token);
            return r;
        }
    }

    public static Result sendMessage(String token, long chatId, String text,
            java.util.function.BooleanSupplier stillValid) {
        try {
            String clean = TelegramLogic.redact(text, token);
            if (clean.length() > 3900) clean = clean.substring(0, 3900) + "\n…";
            JSONObject body = new JSONObject();
            body.put("chat_id", chatId);
            body.put("text", clean);
            body.put("disable_web_page_preview", true);
            return postJson(token, "sendMessage", body, 20000, stillValid);
        } catch (Exception e) {
            Result r = new Result();
            r.error = TelegramLogic.safeError(-1, "", token);
            return r;
        }
    }

    public static Result sendPhoto(String token, long chatId, byte[] jpeg,
                                   String caption,
            java.util.function.BooleanSupplier stillValid) {
        Result out = new Result();
        if (!TelegramLogic.validBotToken(token)) {
            out.error = TelegramLogic.safeError(401, "", token);
            return out;
        }
        HttpURLConnection conn = null;
        String boundary = "BridgeControl" + System.nanoTime();
        try {
            // Whole multipart body first, so it can go fixed-length
            // (Content-Length) instead of chunked.
            java.io.ByteArrayOutputStream payload =
                    new java.io.ByteArrayOutputStream();
            writePart(payload, boundary, "chat_id", String.valueOf(chatId));
            if (caption != null && caption.length() > 0) {
                String clean = TelegramLogic.redact(caption, token);
                if (clean.length() > 900) clean = clean.substring(0, 900);
                writePart(payload, boundary, "caption", clean);
            }
            payload.write(("--" + boundary + "\r\n").getBytes("UTF-8"));
            payload.write(("Content-Disposition: form-data; name=\"photo\"; "
                    + "filename=\"screen.jpg\"\r\n").getBytes("UTF-8"));
            payload.write("Content-Type: image/jpeg\r\n\r\n".getBytes("UTF-8"));
            payload.write(jpeg);
            payload.write("\r\n".getBytes("UTF-8"));
            payload.write(("--" + boundary + "--\r\n").getBytes("UTF-8"));
            byte[] bytes = payload.toByteArray();

            conn = open(token, "sendPhoto", stillValid);
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(10000);
            conn.setReadTimeout(30000);
            conn.setDoOutput(true);
            conn.setFixedLengthStreamingMode(bytes.length);
            conn.setRequestProperty("Content-Type",
                    "multipart/form-data; boundary=" + boundary);
            try (OutputStream os = conn.getOutputStream()) {
                os.write(bytes);
                os.flush();
            }
            out.code = conn.getResponseCode();
            String raw = readBody(conn, out.code);
            JSONObject json = null;
            try { json = new JSONObject(raw); } catch (Exception ignored) { }
            if (json == null || !json.optBoolean("ok", false)) {
                String detail = json == null ? ""
                        : json.optString("description", "");
                out.error = TelegramLogic.safeError(out.code, detail, token);
                if (out.code >= 200 && out.code < 300) out.code = 502;
            }
            return out;
        } catch (Exception e) {
            out.code = -1;
            out.error = TelegramLogic.safeError(-1, "", token);
            return out;
        } finally {
            close(conn);
        }
    }

    private static void writePart(OutputStream os, String boundary,
                                  String name, String value) throws Exception {
        os.write(("--" + boundary + "\r\n").getBytes("UTF-8"));
        os.write(("Content-Disposition: form-data; name=\"" + name
                + "\"\r\n\r\n").getBytes("UTF-8"));
        os.write(value.getBytes("UTF-8"));
        os.write("\r\n".getBytes("UTF-8"));
    }
}
