package com.bridgecontrol.app;

import android.content.Context;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.HashMap;
import java.util.Map;

/**
 * Phone-side AI client for the platform chosen in Settings > Platform
 * & Keys. Reads platform / base_url / model / api_key from Store on
 * every call, so changing the settings takes effect immediately.
 *
 * Adapters:
 *  - gemini:                 POST {base}/models/{model}:generateContent,
 *                            x-goog-api-key header, inlineData vision.
 *  - openai/deepseek/openrouter/custom (OpenAI-compatible):
 *                            POST {base}/chat/completions, Bearer key,
 *                            image_url data-URI vision.
 *  - claude/anthropic:       POST {base}/messages, x-api-key +
 *                            anthropic-version, base64 image source.
 *  - offline / telegram:     no AI call is possible; a clear message
 *                            is thrown instead. Telegram polling is a
 *                            command channel, not an AI provider.
 *
 * The api_key travels only in a request header to the configured
 * endpoint. It is never put in a URL, a message, or a log, and it is
 * stripped out of any error text before that text can be shown.
 */
public class Provider {

    /** Clear, user-facing reason chat/vision cannot run right now. */
    static String unavailableReason(Context c) {
        String p = Store.providerPlatform(c);
        if ("offline".equals(p))
            return "المنصة مضبوطة على Offline — الشات الذكي والتحكم البصري "
                    + "محتاجين منصة ذكاء اصطناعي. اختار واحدة من الإعدادات "
                    + "> المنصة والمفاتيح (Platform & Keys).";
        if ("telegram".equals(p))
            return "تيليجرام شغال كقناة أوامر من الموبايل للكمبيوتر، "
                    + "لكنه مش منصة ذكاء اصطناعي ومش بيقرأ الشاشة بنفسه — "
                    + "الشات الذكي والتحكم البصري محتاجين Gemini أو OpenAI "
                    + "أو Anthropic أو DeepSeek أو OpenRouter أو Claude أو "
                    + "Custom من الإعدادات > المنصة والمفاتيح.";
        if (Store.providerBaseUrl(c).length() == 0
                || Store.providerModel(c).length() == 0)
            return "كمّل عنوان المنصة (base_url) واسم الموديل من الإعدادات "
                    + "> المنصة والمفاتيح الأول.";
        if (!"custom".equals(p) && Store.providerApiKey(c).length() == 0)
            return "حط مفتاح " + Store.platformLabel(p) + " بتاعك من "
                    + "الإعدادات > المنصة والمفاتيح، وهيتحفظ على الموبايل "
                    + "على طول ومش هتحتاج الكمبيوتر.";
        return "";
    }

    /** Display name for bubbles/status: bot name, else the platform. */
    static String displayName(Context c) {
        String bot = Store.providerBotName(c);
        if (bot.length() > 0 && bot.length() <= 24) return bot;
        return Store.platformLabel(Store.providerPlatform(c));
    }

    /** Text chat with the selected provider. Throws a readable error. */
    static String chat(Context c, String prompt) throws Exception {
        return ask(c, prompt, null, false, 45000);
    }

    /** Vision (screenshot JPEG + prompt), JSON reply expected. */
    static String vision(Context c, byte[] jpeg, String prompt)
            throws Exception {
        return ask(c, prompt, jpeg, true, 60000);
    }

    private static String ask(Context c, String prompt, byte[] jpeg,
                              boolean jsonMode, int readTimeoutMs)
            throws Exception {
        String why = unavailableReason(c);
        if (why.length() > 0) throw new Exception(why);
        String platform = Store.providerPlatform(c);
        String base = Store.providerBaseUrl(c);
        String model = Store.providerModel(c);
        String key = Store.providerApiKey(c);
        if (!Api.cleartextAllowed(base))
            throw new Exception("عنوان المنصة لازم يكون https (أو عنوان "
                    + "شبكة محلية) عشان المفتاح ما يمشيش من غير تشفير — "
                    + "راجعه من الإعدادات > المنصة والمفاتيح.");
        if ("gemini".equals(platform))
            return gemini(base, model, key, prompt, jpeg, jsonMode,
                    readTimeoutMs);
        if ("claude".equals(platform) || "anthropic".equals(platform))
            return claude(base, model, key, prompt, jpeg, readTimeoutMs);
        return openAiCompatible(platform, base, model, key, prompt, jpeg,
                jsonMode, readTimeoutMs);
    }

    // ------------------------------------------------------------ gemini

    private static String gemini(String base, String model, String key,
                                 String prompt, byte[] jpeg,
                                 boolean jsonMode, int readTimeoutMs)
            throws Exception {
        String url = base.endsWith(":generateContent") ? base
                : base + "/models/" + model + ":generateContent";
        boolean useMime = jsonMode;
        for (int attempt = 0; attempt < 2; attempt++) {
            JSONArray parts = new JSONArray();
            parts.put(new JSONObject().put("text", prompt));
            if (jpeg != null) {
                JSONObject inline = new JSONObject();
                inline.put("mimeType", "image/jpeg");
                inline.put("data", android.util.Base64.encodeToString(
                        jpeg, android.util.Base64.NO_WRAP));
                parts.put(new JSONObject().put("inlineData", inline));
            }
            JSONObject content = new JSONObject();
            content.put("role", "user");
            content.put("parts", parts);
            JSONObject body = new JSONObject();
            body.put("contents", new JSONArray().put(content));
            JSONObject genCfg = new JSONObject();
            if (useMime) genCfg.put("responseMimeType", "application/json");
            genCfg.put("temperature", jsonMode ? 0.1 : 0.7);
            genCfg.put("maxOutputTokens", jsonMode ? 1024 : 2048);
            body.put("generationConfig", genCfg);

            Map<String, String> headers = new HashMap<>();
            headers.put("x-goog-api-key", key);
            Resp r = post(url, headers, body, readTimeoutMs, key);
            if (r.code == 400 && useMime) {
                // responseMimeType not accepted for this model/key.
                useMime = false;
                continue;
            }
            if (!r.ok()) throw new Exception(errorText("Gemini", r, key));
            JSONObject json = r.json();
            if (json != null) {
                JSONArray cand = json.optJSONArray("candidates");
                if (cand != null && cand.length() > 0) {
                    JSONObject c0 = cand.optJSONObject(0);
                    JSONObject cc = c0 == null ? null
                            : c0.optJSONObject("content");
                    JSONArray pp = cc == null ? null
                            : cc.optJSONArray("parts");
                    StringBuilder out = new StringBuilder();
                    if (pp != null) {
                        for (int i = 0; i < pp.length(); i++) {
                            JSONObject po = pp.optJSONObject(i);
                            if (po != null)
                                out.append(po.optString("text", ""));
                        }
                    }
                    String reply = out.toString().trim();
                    if (reply.length() > 0) return reply;
                    String finish = c0 == null ? ""
                            : c0.optString("finishReason", "");
                    if (finish.length() > 0 && !"STOP".equals(finish))
                        throw new Exception("Gemini وقّف الرد (" + finish
                                + ") — جرّب تاني أو صيّغ الكلام بشكل تاني");
                }
                JSONObject feedback = json.optJSONObject("promptFeedback");
                String block = feedback == null ? ""
                        : feedback.optString("blockReason", "");
                if (block.length() > 0)
                    throw new Exception("Gemini رفض يرد على الرسالة دي ("
                            + block + ")");
            }
            throw new Exception("Gemini رد فاضي — جرّب تاني");
        }
        throw new Exception("Gemini ما ردش — جرّب تاني");
    }

    // ------------------------------------------- openai / openrouter / custom

    private static String openAiCompatible(String platform, String base,
                                           String model, String key,
                                           String prompt, byte[] jpeg,
                                           boolean jsonMode,
                                           int readTimeoutMs)
            throws Exception {
        String label = Store.platformLabel(platform);
        String url = base.endsWith("/chat/completions") ? base
                : base + "/chat/completions";
        boolean useJsonFormat = jsonMode;
        for (int attempt = 0; attempt < 2; attempt++) {
            Object content;
            if (jpeg == null) {
                content = prompt;
            } else {
                JSONArray arr = new JSONArray();
                arr.put(new JSONObject().put("type", "text")
                        .put("text", prompt));
                JSONObject imageUrl = new JSONObject();
                imageUrl.put("url", "data:image/jpeg;base64,"
                        + android.util.Base64.encodeToString(
                                jpeg, android.util.Base64.NO_WRAP));
                arr.put(new JSONObject().put("type", "image_url")
                        .put("image_url", imageUrl));
                content = arr;
            }
            JSONObject msg = new JSONObject();
            msg.put("role", "user");
            msg.put("content", content);
            JSONObject body = new JSONObject();
            body.put("model", model);
            body.put("messages", new JSONArray().put(msg));
            body.put("temperature", jsonMode ? 0.1 : 0.7);
            body.put("max_tokens", jsonMode ? 1024 : 2048);
            if (useJsonFormat)
                body.put("response_format",
                        new JSONObject().put("type", "json_object"));

            Map<String, String> headers = new HashMap<>();
            if (key.length() > 0)
                headers.put("Authorization", "Bearer " + key);
            Resp r = post(url, headers, body, readTimeoutMs, key);
            if (r.code == 400 && useJsonFormat) {
                // Endpoint/model does not accept response_format.
                useJsonFormat = false;
                continue;
            }
            if (!r.ok()) throw new Exception(errorText(label, r, key));
            JSONObject json = r.json();
            if (json != null) {
                JSONArray choices = json.optJSONArray("choices");
                if (choices != null && choices.length() > 0) {
                    JSONObject ch = choices.optJSONObject(0);
                    JSONObject m = ch == null ? null
                            : ch.optJSONObject("message");
                    String reply = "";
                    if (m != null) {
                        Object mc = m.opt("content");
                        if (mc instanceof String) {
                            reply = ((String) mc).trim();
                        } else if (mc instanceof JSONArray) {
                            StringBuilder out = new StringBuilder();
                            JSONArray arr = (JSONArray) mc;
                            for (int i = 0; i < arr.length(); i++) {
                                JSONObject po = arr.optJSONObject(i);
                                if (po != null)
                                    out.append(po.optString("text", ""));
                            }
                            reply = out.toString().trim();
                        }
                    }
                    if (reply.length() > 0) return reply;
                    String finish = ch == null ? ""
                            : ch.optString("finish_reason", "");
                    if (finish.length() > 0 && !"stop".equals(finish))
                        throw new Exception(label + " وقّف الرد (" + finish
                                + ") — جرّب تاني أو صيّغ الكلام بشكل تاني");
                }
            }
            throw new Exception(label + " رد فاضي — جرّب تاني");
        }
        throw new Exception(label + " ما ردش — جرّب تاني");
    }

    // ------------------------------------------------------------ claude

    private static String claude(String base, String model, String key,
                                 String prompt, byte[] jpeg,
                                 int readTimeoutMs) throws Exception {
        String url = base.endsWith("/messages") ? base : base + "/messages";
        JSONArray content = new JSONArray();
        if (jpeg != null) {
            JSONObject source = new JSONObject();
            source.put("type", "base64");
            source.put("media_type", "image/jpeg");
            source.put("data", android.util.Base64.encodeToString(
                    jpeg, android.util.Base64.NO_WRAP));
            content.put(new JSONObject().put("type", "image")
                    .put("source", source));
        }
        content.put(new JSONObject().put("type", "text")
                .put("text", prompt));
        JSONObject msg = new JSONObject();
        msg.put("role", "user");
        msg.put("content", content);
        JSONObject body = new JSONObject();
        body.put("model", model);
        body.put("max_tokens", jpeg == null ? 2048 : 1024);
        body.put("temperature", jpeg == null ? 0.7 : 0.1);
        body.put("messages", new JSONArray().put(msg));

        Map<String, String> headers = new HashMap<>();
        headers.put("x-api-key", key);
        headers.put("anthropic-version", "2023-06-01");
        Resp r = post(url, headers, body, readTimeoutMs, key);
        if (!r.ok()) throw new Exception(errorText("Claude", r, key));
        JSONObject json = r.json();
        if (json != null) {
            JSONArray blocks = json.optJSONArray("content");
            StringBuilder out = new StringBuilder();
            if (blocks != null) {
                for (int i = 0; i < blocks.length(); i++) {
                    JSONObject b = blocks.optJSONObject(i);
                    if (b != null && "text".equals(b.optString("type", "")))
                        out.append(b.optString("text", ""));
                }
            }
            String reply = out.toString().trim();
            if (reply.length() > 0) return reply;
            String stop = json.optString("stop_reason", "");
            if (stop.length() > 0 && !"end_turn".equals(stop))
                throw new Exception("Claude وقّف الرد (" + stop
                        + ") — جرّب تاني أو صيّغ الكلام بشكل تاني");
        }
        throw new Exception("Claude رد فاضي — جرّب تاني");
    }

    // -------------------------------------------------------------- http

    private static class Resp {
        int code;
        String body = "";
        boolean ok() { return code >= 200 && code < 300; }
        JSONObject json() {
            try { return new JSONObject(body); }
            catch (Exception e) { return null; }
        }
    }

    private static Resp post(String url, Map<String, String> headers,
                             JSONObject body, int readTimeoutMs, String key)
            throws Exception {
        HttpURLConnection conn = null;
        try {
            conn = (HttpURLConnection) new URL(url).openConnection();
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(15000);
            conn.setReadTimeout(readTimeoutMs);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type",
                    "application/json; charset=utf-8");
            for (Map.Entry<String, String> h : headers.entrySet())
                conn.setRequestProperty(h.getKey(), h.getValue());
            byte[] payload = body.toString().getBytes("UTF-8");
            try (OutputStream os = conn.getOutputStream()) {
                os.write(payload);
                os.flush();
            }
            Resp r = new Resp();
            r.code = conn.getResponseCode();
            InputStream in = r.ok() ? conn.getInputStream()
                    : conn.getErrorStream();
            StringBuilder sb = new StringBuilder();
            if (in != null) {
                try (BufferedReader br = new BufferedReader(
                        new InputStreamReader(in, "UTF-8"))) {
                    String line;
                    while ((line = br.readLine()) != null) sb.append(line);
                }
            }
            r.body = sb.toString();
            return r;
        } catch (java.io.IOException e) {
            throw new Exception("ما وصلتش للمنصة من الموبايل — اتأكد من "
                    + "النت وعنوان المنصة والمفتاح وجرّب تاني");
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    /** Readable error; the key is stripped before anything is shown. */
    private static String errorText(String label, Resp r, String key) {
        if (r.code == 400)
            return label + " رفض الطلب (400) — راجع الموديل والعنوان "
                    + "والمفتاح من الإعدادات > المنصة والمفاتيح، أو صيّغ "
                    + "الرسالة بشكل تاني";
        if (r.code == 401 || r.code == 403)
            return label + " رفض المفتاح (" + r.code + ") — راجعه من "
                    + "الإعدادات > المنصة والمفاتيح";
        if (r.code == 404)
            return label + ": الموديل أو العنوان مش متاح (404) — راجع "
                    + "base_url واسم الموديل في الإعدادات";
        if (r.code == 429)
            return label + ": خلصت الحصة مؤقتًا (429) — استنى شوية وجرّب";
        if (r.code >= 500)
            return label + " عنده مشكلة دلوقتي (" + r.code
                    + ") — جرّب بعد شوية";
        String msg = "";
        JSONObject json = r.json();
        if (json != null) {
            JSONObject err = json.optJSONObject("error");
            msg = err == null ? "" : err.optString("message", "");
            if (msg.length() == 0) msg = json.optString("message", "");
        }
        if (key != null && key.length() > 0) msg = msg.replace(key, "•••");
        if (msg.length() > 140) msg = msg.substring(0, 140);
        return label + " رفض الطلب (" + r.code + ")"
                + (msg.length() == 0 ? "" : ": " + msg);
    }
}
