package com.bridgecontrol.app;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;

/** Plain HTTP to the PC on the local network. No third party is involved. */
public class Api {

    static final String UA = "BridgeControl/1.75.6 (Android)";

    /** Secrets travel in headers (and the board key in a query): a redirect
     *  must never carry them to another host, so redirects are never
     *  followed on any connection this app makes. */
    static HttpURLConnection open(String url) throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
        c.setInstanceFollowRedirects(false);
        c.setRequestProperty("User-Agent", UA);
        return c;
    }

    /** Generous for a 2 MB job output plus JSON escaping; still a hard
     *  ceiling so a hostile/broken peer cannot OOM the phone with one
     *  unbounded line (readLine had no limit at all). */
    static final int MAX_BODY_BYTES = 8 * 1024 * 1024;

    /** Streaming capped body read: never materialises more than the cap. */
    static String readBodyCapped(InputStream in, int maxBytes)
            throws java.io.IOException {
        if (in == null) return "";
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        try (InputStream stream = in) {
            while ((n = stream.read(buf)) > 0) {
                if (out.size() + n > maxBytes)
                    throw new java.io.IOException("response too large");
                out.write(buf, 0, n);
            }
        }
        return new String(out.toByteArray(), "UTF-8");
    }

    public static class R {
        public int code;
        public String body;
        public R(int c, String b) { code = c; body = b; }
        public boolean ok() { return code >= 200 && code < 300; }
    }

    /** Never an exception name: what happened, in Arabic, and what to do. */
    static String plain(Exception e) {
        String n = e.getClass().getSimpleName();
        if (n.contains("Timeout")) return "الكمبيوتر مش بيرد — اتأكد إن البرنامج شغال على الكمبيوتر";
        if (n.contains("Connect") || n.contains("Refused"))
            return "مش لاقي البرنامج على الكمبيوتر — شغّله، وشغّل firewall.bat كمسؤول";
        if (n.contains("Reset") || n.contains("Broken")) return "الاتصال اتقطع — جرّب تاني";
        if (n.contains("UnknownHost")) return "العنوان غلط — راجع عنوان الكمبيوتر";
        return "حصلت مشكلة في الاتصال — جرّب تاني";
    }

    public static R req(String url, String method, String token, String device,
                        String json, int timeoutMs) {
        return req(url, method, token, device, json, timeoutMs, null);
    }

    /**
     * Cleartext is only for the PC on a private / loopback / Tailscale
     * address (or a LAN-only name). A credential must never travel over
     * plain http to a public host: such a request is refused here, in
     * one place, whatever the caller typed as the address.
     */
    public static boolean cleartextAllowed(String url) {
        try {
            java.net.URI u = new java.net.URI(url == null ? "" : url.trim());
            String scheme = u.getScheme() == null ? "" : u.getScheme().toLowerCase(java.util.Locale.US);
            // A login in the URL is a secret in a place that gets logged.
            if (u.getUserInfo() != null) return false;
            String auth0 = u.getAuthority();
            if (auth0 != null && auth0.indexOf('@') >= 0) return false;
            if ("https".equals(scheme)) return true;
            if (!"http".equals(scheme)) return false;
            String host = u.getHost();
            if (host == null || host.length() == 0) {
                // URI rejects some LAN names (underscores); read authority.
                String auth = u.getAuthority();
                if (auth == null) return false;
                int at = auth.lastIndexOf('@');
                if (at >= 0) auth = auth.substring(at + 1);
                if (auth.startsWith("[")) {
                    int close = auth.indexOf(']');
                    host = close > 0 ? auth.substring(1, close) : auth;
                } else {
                    int colon = auth.lastIndexOf(':');
                    host = colon > 0 ? auth.substring(0, colon) : auth;
                }
            }
            return host.length() > 0 && privateHost(host);
        } catch (Exception e) {
            return false;
        }
    }

    public static boolean privateHost(String host) {
        String h = host.trim().toLowerCase(java.util.Locale.US);
        if (h.startsWith("[") && h.endsWith("]")) h = h.substring(1, h.length() - 1);
        if (h.equals("localhost") || h.endsWith(".local") || h.endsWith(".ts.net")) return true;
        if (h.indexOf(':') >= 0) {
            return h.equals("::1") || h.startsWith("fe8") || h.startsWith("fe9")
                    || h.startsWith("fea") || h.startsWith("feb")
                    || h.startsWith("fc") || h.startsWith("fd");
        }
        String[] parts = h.split("\\.");
        if (parts.length == 1) {
            // A bare number is an encoded IPv4 address (2130706433 is
            // 127.0.0.1, 134744072 is a public address), not a LAN name.
            if (h.matches("[0-9]+") || h.matches("0x[0-9a-f]+")) {
                try {
                    long v = h.startsWith("0x")
                            ? Long.parseLong(h.substring(2), 16)
                            : Long.parseLong(h);
                    if (v < 0 || v > 0xffffffffL) return false;
                    return privateHost(((v >> 24) & 255) + "."
                            + ((v >> 16) & 255) + "." + ((v >> 8) & 255)
                            + "." + (v & 255));
                } catch (Exception e) { return false; }
            }
            return true; // a LAN-only name
        }
        if (parts.length != 4) return false;
        int[] o = new int[4];
        for (int i = 0; i < 4; i++) {
            // Leading zeros are read as octal by some resolvers: refuse
            // the ambiguity instead of guessing which host was meant.
            if (parts[i].length() > 1 && parts[i].startsWith("0"))
                return false;
            try { o[i] = Integer.parseInt(parts[i]); } catch (Exception e) { return false; }
            if (o[i] < 0 || o[i] > 255) return false;
        }
        if (o[0] == 10 || o[0] == 127) return true;
        if (o[0] == 192 && o[1] == 168) return true;
        if (o[0] == 172 && o[1] >= 16 && o[1] <= 31) return true;
        if (o[0] == 169 && o[1] == 254) return true;
        if (o[0] == 100 && o[1] >= 64 && o[1] <= 127) return true;
        return false;
    }

    static R blocked() {
        return new R(-2, "{\"error\":\"" + Board.esc(
                "العنوان ده http على النت — مش هبعت بياناتك من غير تشفير. "
                + "استخدم عنوان الشبكة المحلية أو https") + "\"}");
    }

    public static R req(String url, String method, String token, String device,
                        String json, int timeoutMs, String source) {
        return req(url, method, token, device, json, timeoutMs, source, null);
    }

    /** boardKey, when given, travels in a header instead of the URL. */
    public static R req(String url, String method, String token, String device,
                        String json, int timeoutMs, String source, String boardKey) {
        if (!cleartextAllowed(url)) return blocked();
        HttpURLConnection c = null;
        try {
            c = open(url);
            c.setConnectTimeout(timeoutMs);
            c.setReadTimeout(timeoutMs);
            c.setRequestMethod(method);
            c.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            if (token != null && token.length() > 0) c.setRequestProperty("X-Bridge-Token", token);
            if (device != null && device.length() > 0) c.setRequestProperty("X-Bridge-Device", device);
            if (source != null && source.length() > 0) c.setRequestProperty("X-Bridge-Source", source);
            if (boardKey != null && boardKey.length() > 0)
                c.setRequestProperty("X-Board-Key", boardKey);
            if (json != null) {
                // Fixed length, never chunked: the PC refuses chunked
                // bodies with 411 and demands Content-Length.
                byte[] payload = json.getBytes("UTF-8");
                c.setDoOutput(true);
                c.setFixedLengthStreamingMode(payload.length);
                try (OutputStream os = c.getOutputStream()) {
                    os.write(payload);
                    os.flush();
                }
            }
            int code = c.getResponseCode();
            InputStream is = code >= 400 ? c.getErrorStream() : c.getInputStream();
            return new R(code, readBodyCapped(is, MAX_BODY_BYTES));
        } catch (Exception e) {
            if ("response too large".equals(e.getMessage()))
                return new R(-1, "{\"error\":\"" + Board.esc(
                        "رد الكمبيوتر كبير أوي — اترفض عشان ما يعلّقش الموبايل") + "\"}");
            return new R(-1, "{\"error\":\"" + Board.esc(plain(e)) + "\"}");
        } finally {
            if (c != null) c.disconnect();
        }
    }

    /** A picture with the status code, so the app can say why there is no picture. */
    public static class Bin {
        public int code;
        public byte[] data;
        public String body;
        public Bin(int c, byte[] d, String b) { code = c; data = d; body = b == null ? "" : b; }
    }

    public static Bin getBytesR(String base, String path, String token, String device) {
        if (!cleartextAllowed(base + path)) return new Bin(-2, null, blocked().body);
        java.net.HttpURLConnection c = null;
        try {
            c = open(base + path);
            c.setConnectTimeout(4000);
            c.setReadTimeout(8000);
            if (token != null) c.setRequestProperty("X-Bridge-Token", token);
            if (device != null) c.setRequestProperty("X-Bridge-Device", device);
            int code = c.getResponseCode();
            java.io.InputStream in = code == 200 ? c.getInputStream() : c.getErrorStream();
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            if (in != null) {
                try (java.io.InputStream stream = in) {
                    byte[] buf = new byte[8192];
                    int n;
                    while ((n = stream.read(buf)) > 0) {
                        if (out.size() + n > 16 * 1024 * 1024)
                            return new Bin(-1, null,
                                    "{\"error\":\"response too large\"}");
                        out.write(buf, 0, n);
                    }
                }
            }
            byte[] all = out.toByteArray();
            return new Bin(code, code == 200 ? all : null, new String(all, "UTF-8"));
        } catch (Exception e) {
            return new Bin(-1, null, "{\"error\":\"" + Board.esc(plain(e)) + "\"}");
        } finally {
            if (c != null) c.disconnect();
        }
    }

    /** A picture, not text: the screen frames come back as raw JPEG. */
    public static byte[] getBytes(String base, String path, String token, String device) {
        if (!cleartextAllowed(base + path)) return null;
        java.net.HttpURLConnection c = null;
        try {
            c = open(base + path);
            c.setConnectTimeout(4000);
            c.setReadTimeout(8000);
            if (token != null) c.setRequestProperty("X-Bridge-Token", token);
            if (device != null) c.setRequestProperty("X-Bridge-Device", device);
            if (c.getResponseCode() != 200) return null;
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            try (java.io.InputStream in = c.getInputStream()) {
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) > 0) {
                    if (out.size() + n > 16 * 1024 * 1024) return null;
                    out.write(buf, 0, n);
                }
            }
            return out.toByteArray();
        } catch (Exception e) {
            return null;
        } finally {
            if (c != null) c.disconnect();
        }
    }

    public static R get(String base, String path, String token, String device) {
        return req(base + path, "GET", token, device, null, 4000);
    }

    public static R post(String base, String path, String token, String device, String json) {
        return req(base + path, "POST", token, device, json == null ? "{}" : json, 8000);
    }

    public static R post(String base, String path, String token, String device, String json,
                         String source) {
        return req(base + path, "POST", token, device, json == null ? "{}" : json, 8000, source);
    }


    /**
     * Raw-stream upload (chat attachment / file manager): body is the
     * file itself. Always fixed-length with Content-Length, never
     * chunked: the PC answers chunked uploads with 411. When the
     * caller does not know the size, the stream is spooled to a temp
     * file first so the length is known before anything is sent.
     */
    public static R uploadStream(String base, String path, String token, String device,
                                 String filename, String mime, InputStream in, long size) { return uploadStream(base,path,token,device,filename,mime,in,size,false); }
    public static R uploadStream(String base, String path, String token, String device,
                                 String filename, String mime, InputStream in, long size, boolean replace) {
        if (in == null)
            return new R(-1, "{\"error\":\"" + Board.esc("الملف ما اتفتحش من الموبايل") + "\"}");
        if (!cleartextAllowed(base + path)) return blocked();
        java.io.File spool = null;
        InputStream body = in;
        long length = size;
        try {
            if (length < 0) {
                spool = java.io.File.createTempFile("bridge-upload-", ".part");
                long total = 0;
                try (OutputStream os = new java.io.FileOutputStream(spool)) {
                    byte[] buf = new byte[64 * 1024];
                    int n;
                    while ((n = in.read(buf)) > 0) { os.write(buf, 0, n); total += n; }
                    os.flush();
                }
                length = total;
                body = new java.io.FileInputStream(spool);
            }
            HttpURLConnection c = null;
            try {
                c = open(base + path);
                c.setConnectTimeout(10000);
                c.setReadTimeout(120000);
                c.setRequestMethod("POST");
                c.setDoOutput(true);
                c.setFixedLengthStreamingMode(length);
                c.setRequestProperty("Content-Type",
                        mime == null || mime.length() == 0 ? "application/octet-stream" : mime);
                c.setRequestProperty("X-Filename",
                        java.net.URLEncoder.encode(filename == null ? "file" : filename, "UTF-8"));
                c.setRequestProperty("X-File-Size", String.valueOf(length)); if(replace)c.setRequestProperty("X-Replace","1");
                if (token != null && token.length() > 0) c.setRequestProperty("X-Bridge-Token", token);
                if (device != null && device.length() > 0) c.setRequestProperty("X-Bridge-Device", device);
                long sent = 0;
                try (OutputStream os = c.getOutputStream()) {
                    byte[] buf = new byte[64 * 1024];
                    int n;
                    while ((n = body.read(buf)) > 0) {
                        sent += n;
                        if (sent > length)
                            throw new java.io.IOException("file grew while uploading");
                        os.write(buf, 0, n);
                    }
                    os.flush();
                }
                if (sent != length)
                    return new R(-1, "{\"error\":\"" + Board.esc(
                            "الملف اتغيّر أثناء الرفع — جرّب تاني") + "\"}");
                int code = c.getResponseCode();
                InputStream is = code >= 400 ? c.getErrorStream() : c.getInputStream();
                return new R(code, readBodyCapped(is, MAX_BODY_BYTES));
            } finally {
                if (c != null) c.disconnect();
            }
        } catch (Exception e) {
            return new R(-1, "{\"error\":\"" + Board.esc(plain(e)) + "\"}");
        } finally {
            if (spool != null) {
                try { body.close(); } catch (Exception ignored) { }
                try { spool.delete(); } catch (Exception ignored) { }
            }
        }
    }

    /** Raw-stream download to a file; returns bytes written, or -1 on failure. */
    public static long downloadToFile(String base, String path, String token, String device,
                                      java.io.File out) {
        if (!cleartextAllowed(base + path)) return -1;
        java.io.File tmp = new java.io.File(out.getParentFile(),
                out.getName() + ".part-" + System.currentTimeMillis());
        HttpURLConnection c = null;
        try {
            c = open(base + path);
            c.setConnectTimeout(10000);
            c.setReadTimeout(120000);
            if (token != null && token.length() > 0) c.setRequestProperty("X-Bridge-Token", token);
            if (device != null && device.length() > 0) c.setRequestProperty("X-Bridge-Device", device);
            if (c.getResponseCode() != 200) return -1;
            long total = 0;
            try (InputStream in = c.getInputStream();
                 OutputStream os = new java.io.FileOutputStream(tmp)) {
                byte[] buf = new byte[64 * 1024];
                int n;
                while ((n = in.read(buf)) > 0) { os.write(buf, 0, n); total += n; }
                os.flush();
            }
            long want = c.getContentLengthLong();
            if (want >= 0 && total != want) { tmp.delete(); return -1; }
            java.io.File backup = null;
            if (out.exists()) {
                backup = new java.io.File(out.getParentFile(),
                        out.getName() + ".bak-" + System.currentTimeMillis());
                if (!out.renameTo(backup)) { tmp.delete(); return -1; }
            }
            if (!tmp.renameTo(out)) {
                tmp.delete();
                if (backup != null) backup.renameTo(out); // restore
                return -1;
            }
            if (backup != null) backup.delete();
            return total;
        } catch (Exception e) {
            try { tmp.delete(); } catch (Exception ignored) { }
            return -1;
        } finally {
            if (c != null) c.disconnect();
        }
    }

    /**
     * Field reader for the JSON the bridge returns. Parsed as real JSON
     * first (nested keys, escapes and booleans come out right); the old
     * substring scan stays only as a fallback for fragments.
     */
    public static String s(String json, String key) {
        if (json == null) return "";
        String t = json.trim();
        if (t.startsWith("{")) {
            try {
                org.json.JSONObject o = new org.json.JSONObject(t);
                if (!o.has(key) || o.isNull(key)) return "";
                Object v = o.get(key);
                // A nested object/array is not a displayable scalar:
                // never hand the UI its JSON (or "[object Object]").
                if (v instanceof org.json.JSONObject || v instanceof org.json.JSONArray)
                    return "";
                return String.valueOf(v);
            } catch (Exception ignored) { }
        }
        String pat = "\"" + key + "\":";
        int i = json.indexOf(pat);
        if (i < 0) return "";
        int j = i + pat.length();
        while (j < json.length() && json.charAt(j) == ' ') j++;
        if (j >= json.length()) return "";
        if (json.charAt(j) == '"') {
            StringBuilder sb = new StringBuilder();
            for (int k = j + 1; k < json.length(); k++) {
                char ch = json.charAt(k);
                if (ch == '\\' && k + 1 < json.length()) {
                    char n = json.charAt(k + 1);
                    if (n == 'n') sb.append('\n');
                    else if (n == 'r') sb.append('\r');
                    else if (n == 't') sb.append('\t');
                    else if (n == 'b') sb.append('\b');
                    else if (n == 'f') sb.append('\f');
                    else if (n == 'u' && k + 5 < json.length()) {
                        try {
                            sb.append((char) Integer.parseInt(json.substring(k + 2, k + 6), 16));
                            k += 4;
                        } catch (Exception e) { sb.append('u'); }
                    } else sb.append(n);
                    k++;
                } else if (ch == '"') {
                    break;
                } else {
                    sb.append(ch);
                }
            }
            return sb.toString();
        }
        int k = j;
        while (k < json.length() && ",}\n".indexOf(json.charAt(k)) < 0) k++;
        String raw = json.substring(j, k).trim();
        return "null".equals(raw) ? "" : raw;
    }

    /** JSON true, not merely a non-empty value: "false" must not count. */
    public static boolean truthy(String json, String key) {
        String v = s(json, key).trim().toLowerCase(java.util.Locale.US);
        return v.equals("true") || v.equals("1") || v.equals("yes");
    }
}
