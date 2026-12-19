package com.bridgecontrol.app;

import java.util.ArrayList;
import java.util.List;

/**
 * The board: the small shared page the agent writes to.
 *
 * A command looks like  {"from":"agent","to":"pc","text":"dir C:\\"}
 * and the answer goes back as {"from":"PC","to":"agent","text":"..."} so each
 * assistant reads only its own results.
 *
 * Read-after-write on the board is not instant (the page is cached for a
 * while), so this class never assumes a message it just posted is visible.
 */
public class Board {

    public static class Msg {
        public String id = "";
        public long ts = 0;
        public String from = "";
        public String to = "";
        public String text = "";
        public String key = "";
    }

    public static String esc(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
            }
        }
        return sb.toString();
    }

    static String unesc(String s) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c != '\\' || i + 1 >= s.length()) { sb.append(c); continue; }
            char n = s.charAt(++i);
            switch (n) {
                case 'n': sb.append('\n'); break;
                case 'r': sb.append('\r'); break;
                case 't': sb.append('\t'); break;
                case 'b': sb.append('\b'); break;
                case 'f': sb.append('\f'); break;
                case 'u':
                    if (i + 4 <= s.length() - 1) {
                        try {
                            char hi = (char) Integer.parseInt(s.substring(i + 1, i + 5), 16);
                            i += 4;
                            if (Character.isHighSurrogate(hi) && i + 6 <= s.length() - 1
                                    && s.charAt(i + 1) == '\\' && s.charAt(i + 2) == 'u') {
                                char lo = (char) Integer.parseInt(s.substring(i + 3, i + 7), 16);
                                i += 6;
                                sb.append(hi).append(lo);
                            } else {
                                sb.append(hi);
                            }
                        } catch (Exception e) { sb.append('u'); }
                    } else {
                        sb.append('u');
                    }
                    break;
                default: sb.append(n);
            }
        }
        return sb.toString();
    }

    /**
     * Splits a JSON array into its raw object strings. A wrapper object
     * ({"files":[...]}, {"msgs":[...]}) yields the objects inside its
     * array, not the wrapper itself; a single object yields itself.
     */
    public static List<String> objects(String json) {
        List<String> out = new ArrayList<>();
        if (json == null) return out;
        String t = json.trim();
        try {
            if (t.startsWith("[")) {
                org.json.JSONArray a = new org.json.JSONArray(t);
                for (int i = 0; i < a.length(); i++) {
                    org.json.JSONObject o = a.optJSONObject(i);
                    if (o != null) out.add(o.toString());
                }
                return out;
            }
            if (t.startsWith("{")) {
                org.json.JSONObject o = new org.json.JSONObject(t);
                java.util.Iterator<String> keys = o.keys();
                while (keys.hasNext()) {
                    org.json.JSONArray a = o.optJSONArray(keys.next());
                    if (a != null) {
                        for (int i = 0; i < a.length(); i++) {
                            org.json.JSONObject el = a.optJSONObject(i);
                            if (el != null) out.add(el.toString());
                        }
                        return out;
                    }
                }
                out.add(o.toString());
                return out;
            }
        } catch (Exception ignored) { }
        int arr = json.indexOf('[');
        int from = arr >= 0 ? arr + 1 : 0;
        int i = from, depth = 0, start = -1;
        boolean inStr = false, esc = false;
        while (i < json.length()) {
            char c = json.charAt(i);
            if (inStr) {
                if (esc) esc = false;
                else if (c == '\\') esc = true;
                else if (c == '"') inStr = false;
            } else {
                if (c == '"') inStr = true;
                else if (c == '{') { if (depth == 0) start = i; depth++; }
                else if (c == '}') {
                    depth--;
                    if (depth == 0 && start >= 0) { out.add(json.substring(start, i + 1)); start = -1; }
                    if (depth < 0) depth = 0;
                } else if (c == ']' && depth == 0 && arr >= 0) {
                    break;
                }
            }
            i++;
        }
        return out;
    }

    /** Pulls the message objects out of the array the board returns. */
    public static List<Msg> parse(String json) {
        List<Msg> out = new ArrayList<>();
        if (json == null) return out;
        for (String obj : objects(json)) {
            Msg m = one(obj);
            if (m != null && m.id.length() > 0) out.add(m);
        }
        return out;
    }

    static Msg one(String obj) {
        Msg m = new Msg();
        m.id = field(obj, "id");
        m.from = field(obj, "from");
        m.to = field(obj, "to");
        m.text = field(obj, "text");
        m.key = field(obj, "_k");
        String ts = field(obj, "ts");
        try { m.ts = Long.parseLong(ts); } catch (Exception e) { m.ts = 0; }
        return m;
    }

    /** Reads a top-level string or number field, unescaping it. */
    static String field(String obj, String name) {
        if (obj == null) return "";
        String t = obj.trim();
        if (t.startsWith("{")) {
            try {
                org.json.JSONObject o = new org.json.JSONObject(t);
                if (!o.has(name) || o.isNull(name)) return "";
                Object v = o.get(name);
                if (v instanceof org.json.JSONObject || v instanceof org.json.JSONArray)
                    return v.toString();
                return String.valueOf(v);
            } catch (Exception ignored) { }
        }
        String pat = "\"" + name + "\":";
        int i = obj.indexOf(pat);
        if (i < 0) return "";
        int j = i + pat.length();
        while (j < obj.length() && obj.charAt(j) == ' ') j++;
        if (j >= obj.length()) return "";
        if (obj.charAt(j) == '"') {
            StringBuilder sb = new StringBuilder();
            boolean esc = false;
            for (int k = j + 1; k < obj.length(); k++) {
                char c = obj.charAt(k);
                if (esc) { sb.append('\\').append(c); esc = false; }
                else if (c == '\\') esc = true;
                else if (c == '"') break;
                else sb.append(c);
            }
            return unesc(sb.toString());
        }
        int k = j;
        while (k < obj.length() && ",}\n ".indexOf(obj.charAt(k)) < 0) k++;
        String raw = obj.substring(j, k).trim();
        return "null".equals(raw) ? "" : raw;
    }

    static String enc(String v) {
        try { return java.net.URLEncoder.encode(v == null ? "" : v, "UTF-8"); }
        catch (Exception e) { return ""; }
    }

    /** https, or plain http only to a private address (Api enforces it too). */
    static boolean boardUrlOk(String base) {
        return base != null && Api.cleartextAllowed(base.trim());
    }

    static Api.R badBoard() {
        return new Api.R(-2, "{\"error\":\"" + esc(
                "عنوان اللوحة لازم https — مش هبعت المفتاح من غير تشفير") + "\"}");
    }

    /** Reads every message after the given cursor (the board's _k value). */
    public static List<Msg> poll(String base, String board, String key, String after) {
        Api.R r = pollR(base, board, key, after);
        if (!r.ok()) return null;
        return parse(r.body);
    }

    public static boolean post(String base, String board, String key, String from, String to,
                              String text) throws RuntimeException {
        return postR(base, board, key, from, to, text).ok();
    }

    /** The same write, but the caller sees the status code (401 wrong key, 429 too fast...). */
    public static Api.R postR(String base, String board, String key, String from, String to,
                              String text) {
        if (!boardUrlOk(base)) return badBoard();
        String root = base.trim().replaceAll("/+$", "");
        String url = board != null && board.length() > 0
                ? root + "/post?b=" + enc(board) + "&k=" + enc(key)
                : root + "/post?k=" + enc(key);
        String body = "{\"from\":\"" + esc(from) + "\",\"to\":\"" + esc(to) +
                "\",\"text\":\"" + esc(text) + "\"}";
        // The key also goes in a header, so a worker that accepts it there
        // never needs it in the URL; the query stays only for compatibility
        // with the current worker, over https.
        return Api.req(url, "POST", "", "", body, 10000, null, key);
    }

    /** Moves the cursor past every message in this batch, reply or not. */
    public static String advanceCursor(List<Msg> msgs, String after) {
        if (msgs == null) return after;
        for (Msg m : msgs) {
            if (m != null && m.key != null && m.key.length() > 0) after = m.key;
        }
        return after;
    }

    /**
     * The first answer in this batch meant for him. Reading it never shows it twice,
     * because the caller moves the cursor past the batch before asking again.
     */
    public static Msg pickReply(List<Msg> msgs, String me, String cardName, String pinnedName) {
        if (msgs == null) return null;
        for (Msg m : msgs) {
            if (m == null || m.text == null) continue;
            if (!m.text.startsWith("RE|")) continue;
            String to = m.to == null ? "" : m.to.trim();
            String from = m.from == null ? "" : m.from.trim();
            // our own answer to someone else, never an answer to us. A peer that
            // carries the same name as the owner still gets through when it is
            // addressed to him, which is the normal case.
            boolean ownLine = me != null && me.length() > 0 && from.equalsIgnoreCase(me)
                    && to.length() > 0 && !me.equalsIgnoreCase(to);
            if (ownLine) continue;
            boolean mine = to.length() == 0
                    || (me != null && me.length() > 0 && me.equalsIgnoreCase(to))
                    || (cardName != null && cardName.length() > 0 && cardName.equalsIgnoreCase(to))
                    || (pinnedName != null && pinnedName.length() > 0 && pinnedName.equalsIgnoreCase(from));
            if (!mine) continue;
            return m;
        }
        return null;
    }

    /** The same read, but the caller sees the status code. */
    public static Api.R pollR(String base, String board, String key, String after) {
        if (!boardUrlOk(base)) return badBoard();
        String root = base.trim().replaceAll("/+$", "");
        String url = board != null && board.length() > 0
                ? root + "/msgs?b=" + enc(board) + "&k=" + enc(key)
                : root + "/msgs?k=" + enc(key);
        if (after != null && after.length() > 0) url += "&after=" + enc(after);
        Api.R r = Api.req(url, "GET", "", "", null, 10000, null, key);
        if (r.ok()) {
            String t = r.body == null ? "" : r.body.trim();
            if (t.length() == 0) return new Api.R(r.code, "[]");
            if (!t.startsWith("[") && !t.startsWith("{"))
                return new Api.R(-3, "{\"error\":\"" + esc(
                        "اللوحة ردت بحاجة مش مفهومة — جرّب تاني") + "\"}");
        }
        return r;
    }

    /** A plain read with the stored key: the board's own answer says whether the key is good. */
    public static Api.R check(String base, String board, String key) {
        return pollR(base, board, key, "");
    }
}
