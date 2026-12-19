package com.bridgecontrol.app;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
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
            if (in == null) return "";
            StringBuilder sb = new StringBuilder();
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(in, "UTF-8"))) {
                String line;
                while ((line = br.readLine()) != null) {
                    sb.append(line);
                    if (sb.length() > 2 * 1024 * 1024) break;
                }
            }
            return sb.toString();
        } catch (Exception ignored) {
            return "";
        }
    }

    private static Result postJson(String token, String method,
                                   JSONObject body, int readTimeoutMs) {
        Result out = new Result();
        HttpURLConnection conn = null;
        try {
            conn = (HttpURLConnection) new URL(endpoint(token, method))
                    .openConnection();
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(10000);
            conn.setReadTimeout(readTimeoutMs);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type",
                    "application/json; charset=utf-8");
            conn.setRequestProperty("User-Agent", "BridgeControl/1.74.0 (Android)");
            byte[] payload = body.toString().getBytes("UTF-8");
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
            if (conn != null) conn.disconnect();
        }
    }

    /** Long polling: Telegram holds this request for up to 25 seconds. */
    public static Result getUpdates(String token, long offset) {
        try {
            JSONObject body = new JSONObject();
            body.put("offset", Math.max(0, offset));
            body.put("timeout", 25);
            body.put("allowed_updates", new JSONArray().put("message"));
            return postJson(token, "getUpdates", body, 35000);
        } catch (Exception e) {
            Result r = new Result();
            r.error = TelegramLogic.safeError(-1, "", token);
            return r;
        }
    }

    public static Result sendMessage(String token, long chatId, String text) {
        try {
            String clean = TelegramLogic.redact(text, token);
            if (clean.length() > 3900) clean = clean.substring(0, 3900) + "\n…";
            JSONObject body = new JSONObject();
            body.put("chat_id", chatId);
            body.put("text", clean);
            body.put("disable_web_page_preview", true);
            return postJson(token, "sendMessage", body, 20000);
        } catch (Exception e) {
            Result r = new Result();
            r.error = TelegramLogic.safeError(-1, "", token);
            return r;
        }
    }

    public static Result sendPhoto(String token, long chatId, byte[] jpeg,
                                   String caption) {
        Result out = new Result();
        HttpURLConnection conn = null;
        String boundary = "BridgeControl" + System.nanoTime();
        try {
            conn = (HttpURLConnection) new URL(endpoint(token, "sendPhoto"))
                    .openConnection();
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(10000);
            conn.setReadTimeout(30000);
            conn.setDoOutput(true);
            conn.setChunkedStreamingMode(64 * 1024);
            conn.setRequestProperty("Content-Type",
                    "multipart/form-data; boundary=" + boundary);
            conn.setRequestProperty("User-Agent", "BridgeControl/1.74.0 (Android)");
            try (OutputStream os = conn.getOutputStream()) {
                writePart(os, boundary, "chat_id", String.valueOf(chatId));
                if (caption != null && caption.length() > 0) {
                    String clean = TelegramLogic.redact(caption, token);
                    if (clean.length() > 900) clean = clean.substring(0, 900);
                    writePart(os, boundary, "caption", clean);
                }
                os.write(("--" + boundary + "\r\n").getBytes("UTF-8"));
                os.write(("Content-Disposition: form-data; name=\"photo\"; "
                        + "filename=\"screen.jpg\"\r\n").getBytes("UTF-8"));
                os.write("Content-Type: image/jpeg\r\n\r\n".getBytes("UTF-8"));
                os.write(jpeg);
                os.write("\r\n".getBytes("UTF-8"));
                os.write(("--" + boundary + "--\r\n").getBytes("UTF-8"));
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
            if (conn != null) conn.disconnect();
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
