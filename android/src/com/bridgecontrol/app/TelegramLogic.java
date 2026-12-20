package com.bridgecontrol.app;

import java.util.Locale;

/**
 * Pure Telegram polling rules: no Android, network, or secret storage.
 * Keeping these decisions separate makes authorization, routing,
 * deduplication, rate limiting, backoff, and redaction unit-testable.
 */
public final class TelegramLogic {
    private TelegramLogic() { }

    public enum Route { STATUS, SCREEN, STOP, HELP, PLAIN, IGNORE }

    /** Numeric, non-zero Telegram chat/user id; groups may be negative. */
    public static long parseChatId(String value) {
        if (value == null) return 0;
        String v = value.trim();
        StringBuilder folded = new StringBuilder(v.length());
        for (int i = 0; i < v.length(); i++) {
            char ch = v.charAt(i);
            if (ch >= '\u0660' && ch <= '\u0669')
                ch = (char) ('0' + ch - '\u0660');
            else if (ch >= '\u06f0' && ch <= '\u06f9')
                ch = (char) ('0' + ch - '\u06f0');
            else if (Character.isWhitespace(ch) || ch == '\u00a0')
                continue;
            folded.append(ch);
        }
        v = folded.toString();
        if (v.length() > 1 && v.charAt(0) == '+') v = v.substring(1);
        if (!v.matches("-?[0-9]+")) return 0;
        try {
            long id = Long.parseLong(v);
            return id == 0 ? 0 : id;
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    public static boolean validChatId(String value) {
        return parseChatId(value) != 0;
    }

    /**
     * Bot token shape only (digits, colon, secret): anything with a
     * slash, space, or URL punctuation must never reach the request
     * path, where it could rewrite the endpoint.
     */
    public static boolean validBotToken(String value) {
        return value != null
                && value.trim().matches("[0-9]{5,}:[A-Za-z0-9_-]{20,}");
    }

    /**
     * Authorization: the chat must exactly match allowed_chat_id.
     * For a private chat (positive id), a supplied sender must be that
     * same user. For an explicitly configured group (negative id), a
     * real sender must be present; every member of that group can then
     * command the PC, so a private chat id is strongly preferred.
     * Channel posts without a sender are rejected.
     */
    public static boolean authorized(long allowedChatId, long chatId,
                                     long fromId, boolean hasFrom) {
        if (allowedChatId == 0 || chatId != allowedChatId) return false;
        if (allowedChatId > 0) return hasFrom && fromId == allowedChatId;
        return hasFrom && fromId > 0;
    }

    public static Route route(String text) {
        if (text == null) return Route.IGNORE;
        String t = text.trim();
        if (t.length() == 0) return Route.IGNORE;
        String first = t.split("\\s+", 2)[0].trim();
        int at = first.indexOf('@');
        if (at > 0) first = first.substring(0, at);
        String low = first.toLowerCase(Locale.US);
        if (low.equals("/status") || low.equals("/حالة")
                || t.equals("حالة") || t.equals("الحالة"))
            return Route.STATUS;
        if (low.equals("/screen") || low.equals("/screenshot")
                || low.equals("/شاشة") || t.equals("شاشة")
                || t.equals("لقطة") || t.equals("لقطة-شاشة"))
            return Route.SCREEN;
        if (low.equals("/stop") || low.equals("/إيقاف")
                || low.equals("/ايقاف") || t.equals("إيقاف")
                || t.equals("ايقاف") || t.equals("وقف"))
            return Route.STOP;
        if (low.equals("/help") || low.equals("/start")
                || low.equals("/مساعدة") || t.equals("مساعدة")
                || t.equals("المساعدة"))
            return Route.HELP;
        return Route.PLAIN;
    }

    /** An update below the persisted offset was already handled. */
    public static boolean shouldProcess(long offset, long updateId) {
        return updateId >= 0 && updateId >= offset;
    }

    /** Offset to persist immediately after handling this update. */
    public static long nextOffset(long offset, long updateId) {
        if (updateId < 0) return Math.max(0, offset);
        return Math.max(Math.max(0, offset), updateId + 1);
    }

    /** 2, 5, 10, then 30 seconds maximum, plus up to 20% jitter. */
    public static long backoffMs(int failures, double jitter01) {
        long base;
        if (failures <= 1) base = 2000;
        else if (failures == 2) base = 5000;
        else if (failures == 3) base = 10000;
        else base = 30000;
        double j = jitter01;
        if (Double.isNaN(j) || j < 0) j = 0;
        if (j > 1) j = 1;
        return base + (long) (base * 0.20 * j);
    }

    /**
     * At most one accepted command per second. The same text repeated
     * inside three seconds is a burst/duplicate and is ignored too.
     */
    public static final class RateLimiter {
        private long lastAcceptedMs = Long.MIN_VALUE / 4;
        private long lastTextMs = Long.MIN_VALUE / 4;
        private String lastText = "";

        public synchronized boolean accept(String text, long nowMs) {
            String t = text == null ? "" : text.trim();
            if (nowMs - lastAcceptedMs < 1000) return false;
            if (t.length() > 0 && t.equals(lastText)
                    && nowMs - lastTextMs < 3000) return false;
            lastAcceptedMs = nowMs;
            lastTextMs = nowMs;
            lastText = t;
            return true;
        }
    }

    /** Remove a bot token and any bot-token URL from arbitrary text. */
    public static String redact(String text, String token) {
        String out = text == null ? "" : text;
        String t = token == null ? "" : token.trim();
        if (t.length() > 0) out = out.replace(t, "•••");
        out = out.replaceAll("(?i)(api\\.telegram\\.org/bot)[^/\\s\"']+",
                "$1•••");
        out = out.replaceAll("(?i)(/bot)[0-9]{5,}:[A-Za-z0-9_-]+",
                "$1•••");
        out = out.replaceAll("[0-9]{5,}:[A-Za-z0-9_-]{20,}", "•••");
        return out;
    }

    /** Short, safe error text; raw Telegram bodies are never echoed. */
    public static String safeError(int code, String detail, String token) {
        if (code == 401 || code == 403)
            return "Telegram HTTP " + code + " invalid token";
        if (code == 409)
            return "Telegram HTTP 409 polling conflict (webhook or another poller)";
        if (code == 429)
            return "Telegram HTTP 429 rate limited";
        if (code >= 500)
            return "Telegram HTTP " + code + " server error";
        if (code < 0)
            return "Telegram network error";
        String clean = redact(detail, token).replaceAll("\\s+", " ").trim();
        if (clean.length() > 120) clean = clean.substring(0, 120);
        return "Telegram HTTP " + code
                + (clean.length() == 0 ? "" : ": " + clean);
    }

    public static String helpText() {
        return "Bridge Control — أوامر تيليجرام / Telegram commands\n"
                + "/status — حالة الكمبيوتر والتحكم البصري\n"
                + "/screen — لقطة شاشة واحدة (بعد موافقة الكمبيوتر لو مقفولة)\n"
                + "/stop — إيقاف فوري على الكمبيوتر وإنهاء التحكم البصري\n"
                + "/help — المساعدة دي\n"
                + "أي كلام تاني بيتبعت للكمبيوتر المربوط وبيعدي على نفس "
                + "فحص وموافقات Bridge Control. الأوامر الخطيرة محتاجة "
                + "موافقة من صفحة الكمبيوتر.";
    }
}
