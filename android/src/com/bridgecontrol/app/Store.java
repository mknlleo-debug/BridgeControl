package com.bridgecontrol.app;

import android.content.Context;
import android.content.SharedPreferences;

public class Store {
    static final String P = "bridgecontrol";

    static SharedPreferences sp(Context c) {
        return c.getSharedPreferences(P, Context.MODE_PRIVATE);
    }

    static String get(Context c, String k, String d) {
        return sp(c).getString(k, d);
    }

    static void set(Context c, String k, String v) {
        sp(c).edit().putString(k, v).apply();
    }

    /** For credentials and state that must survive the process dying. */
    static boolean setSync(Context c, String k, String v) {
        return sp(c).edit().putString(k, v).commit();
    }

    private static String trim(String v) {
        return v == null ? "" : v.trim();
    }

    static String token(Context c) { return get(c, "token", ""); }
    static String host(Context c) { return trim(get(c, "host", "")); }
    static String port(Context c) {
        String p = trim(get(c, "port", "8787"));
        try {
            int n = Integer.parseInt(p);
            if (n >= 1 && n <= 65535) return String.valueOf(n);
        } catch (Exception ignored) { }
        return "8787";
    }
    static String device(Context c) { return get(c, "device", android.os.Build.MODEL); }

    static boolean remote(Context c) {
        return "1".equals(get(c, "remote_mode", "0"));
    }

    static String hostKey(Context c) {
        return remote(c) ? "host_remote" : "host";
    }

    static String activeHost(Context c) {
        return trim(get(c, hostKey(c), ""));
    }

    static String base(Context c) {
        String h = trim(activeHost(c));
        if (h.length() == 0) return "";
        while (h.endsWith("/")) h = h.substring(0, h.length() - 1).trim();
        if (h.length() == 0) return "";
        String low = h.toLowerCase(java.util.Locale.US);
        if (low.startsWith("http://") || low.startsWith("https://")) {
            try {
                java.net.URI u = new java.net.URI(h);
                if (u.getHost() == null) return "";
                String host = u.getHost();
                if (host.indexOf(':') >= 0) host = "[" + host + "]";
                return u.getScheme().toLowerCase(java.util.Locale.US) + "://" + host
                        + (u.getPort() > 0 ? ":" + u.getPort() : "");
            } catch (Exception e) {
                return "";
            }
        }
        int colon = h.lastIndexOf(':');
        if (colon > 0 && h.indexOf(':') == colon) {
            try {
                int n = Integer.parseInt(h.substring(colon + 1).trim());
                if (n >= 1 && n <= 65535)
                    return "http://" + h.substring(0, colon).trim() + ":" + n;
            } catch (Exception ignored) { }
        }
        if (h.indexOf('/') >= 0 || h.indexOf(' ') >= 0 || h.indexOf('?') >= 0) return "";
        return "http://" + h + ":" + port(c);
    }

    static boolean paired(Context c) {
        String t = token(c);
        return t != null && t.length() > 0;
    }

    // Gemini API key entered by the user on the phone (legacy field; the
    // provider config below is the source of truth and mirrors into it
    // when the selected platform is Gemini). Stored only in this app's
    // private SharedPreferences, persistently (commit, not session),
    // never embedded in the APK and never written to any log.
    static String geminiKey(Context c) { return trim(get(c, "gemini_api_key", "")); }
    static boolean hasGeminiKey(Context c) { return geminiKey(c).length() > 0; }
    static boolean setGeminiKey(Context c, String v) {
        boolean ok = sp(c).edit().putString("gemini_api_key", trim(v)).commit();
        return ok && trim(v).equals(geminiKey(c));
    }
    static boolean clearGeminiKey(Context c) {
        boolean ok = sp(c).edit().remove("gemini_api_key").commit();
        return ok && !hasGeminiKey(c);
    }

    // ------------------------------------------------ provider config
    // Platform & Keys (Settings), matching the PC program. Every field
    // lives only in this app's private SharedPreferences. Secrets
    // (api_key, bot_token) are never logged and never shown in full:
    // the UI only ever displays a masked hint (•••• + last 4).
    static final String[] PLATFORMS = {"offline", "telegram", "gemini",
            "openai", "anthropic", "deepseek", "openrouter", "claude",
            "custom"};

    static boolean isPlatform(String v) {
        if (v == null) return false;
        for (String p : PLATFORMS) if (p.equals(v)) return true;
        return false;
    }

    static boolean isAiPlatform(String v) {
        return "gemini".equals(v) || "openai".equals(v)
                || "anthropic".equals(v) || "deepseek".equals(v)
                || "openrouter".equals(v) || "claude".equals(v)
                || "custom".equals(v);
    }

    static String defaultBaseUrl(String platform) {
        if ("gemini".equals(platform))
            return "https://generativelanguage.googleapis.com/v1beta";
        if ("openai".equals(platform)) return "https://api.openai.com/v1";
        if ("openrouter".equals(platform)) return "https://openrouter.ai/api/v1";
        if ("claude".equals(platform) || "anthropic".equals(platform))
            return "https://api.anthropic.com/v1";
        if ("deepseek".equals(platform)) return "https://api.deepseek.com";
        return ""; // offline / telegram / custom: user supplies it
    }

    static String defaultModel(String platform) {
        if ("gemini".equals(platform)) return "gemini-3.5-flash-lite";
        if ("openai".equals(platform)) return "gpt-4o-mini";
        if ("openrouter".equals(platform)) return "openai/gpt-4o-mini";
        if ("claude".equals(platform) || "anthropic".equals(platform))
            return "claude-3-5-sonnet-latest";
        if ("deepseek".equals(platform)) return "deepseek-chat";
        return "";
    }

    static String platformLabel(String platform) {
        if ("telegram".equals(platform)) return "Telegram";
        if ("gemini".equals(platform)) return "Gemini";
        if ("openai".equals(platform)) return "OpenAI";
        if ("openrouter".equals(platform)) return "OpenRouter";
        if ("anthropic".equals(platform)) return "Anthropic";
        if ("deepseek".equals(platform)) return "DeepSeek";
        if ("claude".equals(platform)) return "Claude";
        if ("custom".equals(platform)) return "Custom";
        return "Offline";
    }

    /**
     * Selected platform. Unset means the user never opened Platform &
     * Keys: a previously saved Gemini key migrates in as the provider
     * api_key on the Gemini platform; with no key the app is offline.
     */
    static String providerPlatform(Context c) {
        String v = trim(get(c, "provider_platform", ""))
                .toLowerCase(java.util.Locale.US);
        if (isPlatform(v)) return v;
        if (hasGeminiKey(c)) {
            saveProvider(c, "gemini", providerBotName(c), geminiKey(c),
                    providerBotToken(c), "", "", providerAllowedChatId(c),
                    providerSync(c));
            return "gemini";
        }
        return "offline";
    }

    static String providerBotName(Context c) {
        return trim(get(c, "provider_bot_name", ""));
    }

    static String providerApiKey(Context c) {
        String k = trim(get(c, "provider_api_key", ""));
        if (k.length() == 0 && "gemini".equals(providerPlatform(c)))
            k = geminiKey(c);
        return k;
    }

    /**
     * A bot token never contains whitespace, but a pasted one often
     * picks up spaces/newlines from the copy source. Strip them all
     * instead of storing a token that can never validate or poll.
     */
    static String normalizeBotToken(String v) {
        if (v == null) return "";
        StringBuilder sb = new StringBuilder(v.length());
        for (int i = 0; i < v.length(); i++) {
            char ch = v.charAt(i);
            if (!Character.isWhitespace(ch) && ch != '\u00A0') sb.append(ch);
        }
        return sb.toString();
    }

    /**
     * Chat ids are plain signed numbers, but they get typed/pasted
     * with spaces, a leading '+', or Arabic-Indic digits (١٢٣ /
     * ۱۲۳) from an Arabic keyboard — all of which the strict
     * validator rejected, so a correct id looked "not saved".
     * Fold those to plain ASCII digits; anything else is left
     * untouched so genuinely invalid input still fails validation.
     */
    static String normalizeChatId(String v) {
        if (v == null) return "";
        StringBuilder sb = new StringBuilder(v.length());
        for (int i = 0; i < v.length(); i++) {
            char ch = v.charAt(i);
            if (ch >= '٠' && ch <= '٩') ch = (char) ('0' + ch - '٠');
            else if (ch >= '۰' && ch <= '۹') ch = (char) ('0' + ch - '۰');
            if (Character.isWhitespace(ch) || ch == '\u00A0') continue;
            sb.append(ch);
        }
        String out = sb.toString();
        if (out.length() > 1 && out.charAt(0) == '+')
            out = out.substring(1);
        return out;
    }

    static String providerBotToken(Context c) {
        return normalizeBotToken(get(c, "provider_bot_token", ""));
    }

    static String providerBaseUrl(Context c) {
        String v = trim(get(c, "provider_base_url", ""));
        while (v.endsWith("/")) v = v.substring(0, v.length() - 1).trim();
        return v.length() > 0 ? v : defaultBaseUrl(providerPlatform(c));
    }

    static String providerModel(Context c) {
        String v = trim(get(c, "provider_model", ""));
        return v.length() > 0 ? v : defaultModel(providerPlatform(c));
    }

    static String providerAllowedChatId(Context c) {
        return normalizeChatId(get(c, "provider_allowed_chat_id", ""));
    }

    static boolean providerSync(Context c) {
        return "1".equals(get(c, "provider_sync_keys_with_phone", "0"));
    }

    static long providerUpdatedAt(Context c) {
        try {
            return Long.parseLong(trim(get(c, "provider_updated_at", "0")));
        } catch (Exception e) {
            return 0;
        }
    }

    /** Masked hint only: •••• + last 4. The full secret is never shown,
     *  and a short secret gets no tail at all (the tail would be most
     *  of it) — same rule as the PC. */
    static String maskHint(String secret) {
        String v = trim(secret);
        if (v.length() == 0) return "";
        return v.length() <= 4 ? "••••"
                : "••••" + v.substring(v.length() - 4);
    }

    /** True when an AI platform is selected and usable from the phone. */
    static boolean hasAiProvider(Context c) {
        String p = providerPlatform(c);
        if (!isAiPlatform(p)) return false;
        if (providerBaseUrl(c).length() == 0
                || providerModel(c).length() == 0) return false;
        // A custom endpoint may legitimately need no key.
        return "custom".equals(p) || providerApiKey(c).length() > 0;
    }

    /**
     * Saves the whole provider config in one commit. Empty base_url /
     * model mean "use the platform default". A Gemini api_key is
     * mirrored into the legacy field so older code paths keep working.
     */
    static boolean saveProvider(Context c, String platform, String botName,
                                String apiKey, String botToken, String baseUrl,
                                String model, String allowedChatId,
                                boolean sync) {
        return saveProviderAt(c, platform, botName, apiKey, botToken,
                baseUrl, model, allowedChatId, sync,
                System.currentTimeMillis());
    }

    static boolean saveProviderAt(Context c, String platform, String botName,
                                  String apiKey, String botToken, String baseUrl,
                                  String model, String allowedChatId,
                                  boolean sync, long updatedAt) {
        String p = isPlatform(platform) ? platform : "offline";
        // Persist the canonical forms so what is stored is exactly
        // what validation, polling, and sync later read back.
        String cleanToken = normalizeBotToken(botToken);
        String cleanChatId = normalizeChatId(allowedChatId);
        SharedPreferences.Editor e = sp(c).edit();
        e.putString("provider_platform", p);
        e.putString("provider_bot_name", trim(botName));
        e.putString("provider_api_key", trim(apiKey));
        e.putString("provider_bot_token", cleanToken);
        e.putString("provider_base_url", trim(baseUrl));
        e.putString("provider_model", trim(model));
        e.putString("provider_allowed_chat_id", cleanChatId);
        e.putString("provider_sync_keys_with_phone", sync ? "1" : "0");
        // Verbatim (clamped at 0): a sync payload with no updated_at
        // must stay 0, not become "now" — otherwise the phone always
        // looks newest and wins every later sync. Local saves pass
        // System.currentTimeMillis() explicitly via saveProvider.
        e.putString("provider_updated_at",
                String.valueOf(Math.max(0, updatedAt)));
        if ("gemini".equals(p) && trim(apiKey).length() > 0)
            e.putString("gemini_api_key", trim(apiKey));
        else e.remove("gemini_api_key");
        if (!"telegram".equals(p) || !TelegramLogic.validBotToken(cleanToken)
                || !TelegramLogic.validChatId(cleanChatId)) {
            e.putString("telegram_listening", "0");
            e.putString("telegram_state", "Stopped");
            e.putString("telegram_error", "");
        }
        return e.commit();
    }

    static boolean setProviderSync(Context c, boolean sync) {
        return sp(c).edit()
                .putString("provider_sync_keys_with_phone", sync ? "1" : "0")
                .commit();
    }

    /** Removes every stored secret; platform and non-secret fields stay. */
    static boolean clearProviderKeys(Context c) {
        boolean ok = sp(c).edit()
                .remove("provider_api_key")
                .remove("provider_bot_token")
                .remove("gemini_api_key")
                .putString("telegram_listening", "0")
                .putString("telegram_state", "Stopped")
                .putString("telegram_error", "")
                .putString("provider_updated_at",
                        String.valueOf(System.currentTimeMillis()))
                .commit();
        return ok && providerApiKey(c).length() == 0
                && providerBotToken(c).length() == 0;
    }

    /** The config as exchanged with the paired PC (sync endpoint). */
    static org.json.JSONObject providerJson(Context c) {
        org.json.JSONObject o = new org.json.JSONObject();
        try {
            o.put("platform", providerPlatform(c));
            o.put("bot_name", providerBotName(c));
            o.put("api_key", providerApiKey(c));
            o.put("bot_token", providerBotToken(c));
            o.put("base_url", providerBaseUrl(c));
            o.put("model", providerModel(c));
            o.put("allowed_chat_id", providerAllowedChatId(c));
            o.put("sync_keys_with_phone", providerSync(c));
            o.put("updated_at", providerUpdatedAt(c));
        } catch (Exception ignored) { }
        return o;
    }

    /** String field only: an object/array/number is not a config value. */
    private static String strField(org.json.JSONObject cfg, String key,
                                   String fallback) {
        if (!cfg.has(key) || cfg.isNull(key)) return fallback;
        Object v = cfg.opt(key);
        return v instanceof String ? ((String) v).trim() : fallback;
    }

    private static boolean secretOk(String v) {
        return v.length() > 0 && v.length() <= 512
                && !v.matches(".*[\\x00-\\x20\\x7f].*")
                && v.indexOf('•') < 0 && !v.startsWith("***");
    }

    /**
     * Applies the winning config from a provider sync. Rules, matching
     * the PC side:
     *  - only fields actually present (and of the right type) apply;
     *  - a blank or masked secret never replaces the real one;
     *  - the phone's own sync toggle is never flipped by the PC (each
     *    side owns its toggle; a push cannot flip the PC's either);
     *  - updated_at is the PC config's own timestamp, preserved as-is
     *    so the next sync can still tell which side is newer instead
     *    of the phone always looking newest;
     *  - an empty base_url/model (offline/telegram on the PC) does not
     *    wipe the endpoint stored for an AI platform, and a value
     *    equal to the platform default is stored as empty so defaults
     *    stay dynamic.
     * Returns true if the config was applied.
     */
    static boolean applyProviderJson(Context c, org.json.JSONObject o) {
        if (o == null) return false;
        org.json.JSONObject cfg = o.optJSONObject("config");
        if (cfg == null) cfg = o.optJSONObject("provider");
        if (cfg == null) cfg = o;
        if (!cfg.has("platform") && !cfg.has("api_key")
                && !cfg.has("bot_token") && !cfg.has("model")
                && !cfg.has("base_url")) return false;
        String platform = strField(cfg, "platform", providerPlatform(c))
                .toLowerCase(java.util.Locale.US);
        if (!isPlatform(platform)) platform = providerPlatform(c);

        String apiKey = providerApiKey(c);
        String inKey = strField(cfg, "api_key", "");
        if (secretOk(inKey)) apiKey = inKey;
        else if (!platform.equals(providerPlatform(c))
                && !(("anthropic".equals(platform)
                        || "claude".equals(platform))
                    && ("anthropic".equals(providerPlatform(c))
                        || "claude".equals(providerPlatform(c)))))
            apiKey = "";  // never carry one platform's key to another
        String botToken = providerBotToken(c);
        String inToken = normalizeBotToken(strField(cfg, "bot_token", ""));
        if (secretOk(inToken)) botToken = inToken;

        boolean switched = !platform.equals(providerPlatform(c));
        String baseUrl = switched ? ""
                : trim(get(c, "provider_base_url", ""));
        String inBase = strField(cfg, "base_url", "");
        if (inBase.length() > 0 && Provider.baseUrlOk(platform, inBase))
            baseUrl = inBase;
        if (baseUrl.equals(defaultBaseUrl(platform))) baseUrl = "";

        String model = switched ? "" : trim(get(c, "provider_model", ""));
        String inModel = strField(cfg, "model", "");
        if (inModel.length() > 0 && Provider.modelOk(inModel))
            model = inModel;
        if (model.equals(defaultModel(platform))) model = "";

        String chatId = providerAllowedChatId(c);
        if (cfg.has("allowed_chat_id") && !cfg.isNull("allowed_chat_id")) {
            Object v = cfg.opt("allowed_chat_id");
            String inChat = v instanceof Number
                    ? String.valueOf(((Number) v).longValue())
                    : v instanceof String
                            ? normalizeChatId((String) v) : null;
            if (inChat != null && (inChat.length() == 0
                    || TelegramLogic.validChatId(inChat)))
                chatId = inChat;
        }

        String botName = providerBotName(c);
        if (cfg.has("bot_name")) {
            String inName = strField(cfg, "bot_name", botName);
            if (inName.length() <= 64
                    && !inName.matches(".*[\\x00-\\x1f\\x7f].*"))
                botName = inName;
        }

        long remoteAt = 0;
        Object at = cfg.opt("updated_at");
        if (at instanceof Number) remoteAt = ((Number) at).longValue();
        else if (at instanceof String) {
            try { remoteAt = Long.parseLong(((String) at).trim()); }
            catch (Exception ignored) { }
        }

        return saveProviderAt(c, platform, botName, apiKey, botToken,
                baseUrl, model, chatId, providerSync(c), remoteAt);
    }


    // ------------------------------------------- Telegram polling state
    // The toggle defaults OFF. Offset/last_update_id, the unauthorized
    // counter, and the masked status all live only in private prefs.
    static boolean telegramListening(Context c) {
        return "1".equals(get(c, "telegram_listening", "0"));
    }

    static boolean setTelegramListening(Context c, boolean on) {
        return sp(c).edit()
                .putString("telegram_listening", on ? "1" : "0")
                .putString("telegram_state", on ? "Polling" : "Stopped")
                .putString("telegram_error", "")
                .commit();
    }

    static boolean telegramEligible(Context c) {
        return "telegram".equals(providerPlatform(c))
                && TelegramLogic.validBotToken(providerBotToken(c))
                && TelegramLogic.validChatId(providerAllowedChatId(c))
                && telegramListening(c);
    }

    static long telegramOffset(Context c) {
        try {
            long offset = Long.parseLong(trim(get(c, "telegram_offset", "0")));
            if (offset > 0) return offset;
        } catch (Exception ignored) { }
        try {
            long last = Long.parseLong(trim(get(c, "telegram_last_update_id", "-1")));
            return last >= 0 ? last + 1 : 0;
        } catch (Exception e) {
            return 0;
        }
    }

    static long telegramLastUpdateId(Context c) {
        try {
            return Long.parseLong(trim(get(c, "telegram_last_update_id", "-1")));
        } catch (Exception e) {
            return -1;
        }
    }

    /** Persist dedupe state immediately after an update is handled. */
    static boolean saveTelegramHandled(Context c, long updateId, long offset) {
        return sp(c).edit()
                .putString("telegram_last_update_id", String.valueOf(updateId))
                .putString("telegram_offset", String.valueOf(Math.max(0, offset)))
                .putString("telegram_last_update_time",
                        String.valueOf(System.currentTimeMillis()))
                .commit();
    }

    static long telegramLastUpdateTime(Context c) {
        try {
            return Long.parseLong(trim(get(c, "telegram_last_update_time", "0")));
        } catch (Exception e) {
            return 0;
        }
    }

    static long telegramIgnoredUnauthorized(Context c) {
        try {
            return Math.max(0, Long.parseLong(
                    trim(get(c, "telegram_ignored_unauthorized_count", "0"))));
        } catch (Exception e) {
            return 0;
        }
    }

    static long incrementTelegramIgnoredUnauthorized(Context c) {
        long next = telegramIgnoredUnauthorized(c) + 1;
        sp(c).edit().putString("telegram_ignored_unauthorized_count",
                String.valueOf(next)).commit();
        return next;
    }

    static String telegramState(Context c) {
        String v = trim(get(c, "telegram_state", "Stopped"));
        return v.length() == 0 ? "Stopped" : v;
    }

    static String telegramError(Context c) {
        return TelegramLogic.redact(trim(get(c, "telegram_error", "")),
                providerBotToken(c));
    }

    static void setTelegramStatus(Context c, String state, String error) {
        String safe = TelegramLogic.redact(error == null ? "" : error,
                providerBotToken(c));
        if (safe.length() > 180) safe = safe.substring(0, 180);
        sp(c).edit()
                .putString("telegram_state",
                        state == null || state.length() == 0 ? "Stopped" : state)
                .putString("telegram_error", safe)
                .apply();
    }

    static synchronized void addLog(Context c, String line) {
        String old = get(c, "log", "");
        String stamp = new java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US)
                .format(new java.util.Date());
        String entry = stamp + "  " + line + "\n";
        String next = entry + old;
        if (next.length() > 8000) next = next.substring(0, 8000);
        set(c, "log", next);
    }
}
