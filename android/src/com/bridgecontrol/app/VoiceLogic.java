package com.bridgecontrol.app;

/**
 * Pure voice-command logic (no Android APIs, unit-testable on a JVM).
 *
 * Voice control is push-to-talk only: the microphone opens while the
 * user holds the button (or the system recognizer sheet is up) and
 * never listens in the background / always-on. A transcript is just
 * another way to type the task: it goes through the exact same
 * Guide/Drive pipeline and the same explicit PC approval. The only
 * commands handled locally are stop / next, which can only stop or
 * advance a session the PC already approved.
 */
public final class VoiceLogic {

    private VoiceLogic() { }

    /** Lowercase, strip punctuation/diacritics, collapse spaces. */
    public static String normalize(String s) {
        if (s == null) return "";
        String t = s.toLowerCase(java.util.Locale.ROOT).trim();
        // Arabic: unify alef/ya/ta-marbuta, drop tatweel + harakat
        t = t.replace('إ', 'ا').replace('أ', 'ا').replace('آ', 'ا')
             .replace('ى', 'ي').replace('ة', 'ه').replace('ؤ', 'و')
             .replace('ئ', 'ي').replace("ـ", "");
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < t.length(); i++) {
            char c = t.charAt(i);
            if (c >= 0x064B && c <= 0x0652) continue; // harakat
            if (Character.isLetterOrDigit(c) || c == ' ') sb.append(c);
            else sb.append(' ');
        }
        return sb.toString().replaceAll("\\s+", " ").trim();
    }

    private static boolean anyOf(String norm, String... phrases) {
        // Exact standalone commands only: "وقف الفيديو على يوتيوب",
        // "كمل الكتابة", "stop the music" and "next slide" are tasks,
        // not local stop/next.
        for (String p : phrases) {
            if (norm.equals(normalize(p))) return true;
        }
        return false;
    }

    /** "stop / إيقاف / وقف / ستوب" as the whole (or leading) command. */
    public static boolean isStopCommand(String s) {
        String n = normalize(s);
        return anyOf(n, "stop", "cancel", "abort", "halt",
                "ايقاف", "وقف", "اوقف", "ستوب", "الغي", "إلغاء", "خلاص وقف");
    }

    /** Guide-mode "next step" by voice. */
    public static boolean isNextCommand(String s) {
        String n = normalize(s);
        return anyOf(n, "next", "continue", "go on",
                "التالي", "كمل", "كمّل", "اللي بعده", "خطوه تانيه");
    }

    /** "ar" if the text is mostly Arabic script, else "en". */
    public static String detectLang(String s) {
        if (s == null) return "en";
        int ar = 0, en = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c >= 0x0600 && c <= 0x06FF) ar++;
            else if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) en++;
        }
        return ar >= en && ar > 0 ? "ar" : "en";
    }

    /**
     * Canonical stored setting: "ar" / "en" / "auto". Full tags
     * (ar-EG, en-US, any case) fold into it; anything else is not on
     * the allowlist and falls back to Arabic.
     */
    public static String canonicalSetting(String setting) {
        String v = setting == null ? ""
                : setting.trim().toLowerCase(java.util.Locale.US);
        if (v.equals("en") || v.equals("en-us")) return "en";
        if (v.equals("auto")) return "auto";
        return "ar"; // "ar", "ar-eg", and every unlisted value
    }

    /**
     * The voice_lang value sent to the PC: exactly one of the
     * allowlisted "ar-EG" / "en-US" / "auto", whatever was stored.
     */
    public static String voiceLangForPc(String setting) {
        String v = canonicalSetting(setting);
        if ("en".equals(v)) return "en-US";
        if ("auto".equals(v)) return "auto";
        return "ar-EG";
    }

    /** Recognizer locale tag for a stored setting: ar / en / auto. */
    public static String recognizerLocale(String setting) {
        String v = canonicalSetting(setting);
        if ("en".equals(v)) return "en-US";
        if ("auto".equals(v)) return ""; // device default
        return "ar-EG";
    }

    public static String nextLangSetting(String setting) {
        String v = canonicalSetting(setting);
        if ("ar".equals(v)) return "en";
        if ("en".equals(v)) return "auto";
        return "ar";
    }

    public static String langLabel(String setting) {
        String v = canonicalSetting(setting);
        if ("en".equals(v)) return "🌐 English";
        if ("auto".equals(v)) return "🌐 Auto · تلقائي";
        return "🌐 عربي";
    }
}
