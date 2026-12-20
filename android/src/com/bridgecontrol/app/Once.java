package com.bridgecontrol.app;

import android.content.Context;

/** One command, one run: a key that has already been claimed cannot be claimed again. */
public class Once {

    static synchronized boolean claim(Context c, String key) {
        if (key == null) return false;
        key = key.trim();
        if (key.length() == 0) return false;
        // Store a hash, never the raw key: a key containing a comma
        // would corrupt the comma-joined list and could be claimed
        // twice (or block unrelated keys). Hex has no comma.
        String hashed = hashKey(key);
        String raw = Store.get(c, "once", "");
        java.util.List<String> keys = new java.util.ArrayList<>();
        if (raw != null && raw.length() > 0) {
            for (String k : raw.split(",")) {
                String t = k.trim();
                if (t.length() == 0) continue;
                // Legacy entries are raw keys; honour them as-is.
                if (t.equals(key) || t.equals(hashed)) return false;
                keys.add(t);
            }
        }
        keys.add(hashed);
        if (keys.size() > 1000) {
            keys = new java.util.ArrayList<>(keys.subList(keys.size() - 1000, keys.size()));
        }
        StringBuilder sb = new StringBuilder();
        for (String k : keys) {
            if (sb.length() > 0) sb.append(',');
            sb.append(k);
        }
        // Commit, not apply: the claim must survive the process dying
        // mid-command, or the same command could run again on restart.
        return Store.setSync(c, "once", sb.toString());
    }

    private static String hashKey(String key) {
        try {
            byte[] digest = java.security.MessageDigest.getInstance("SHA-256")
                    .digest(key.getBytes("UTF-8"));
            StringBuilder sb = new StringBuilder("sha256:");
            for (byte b : digest) sb.append(String.format(
                    java.util.Locale.US, "%02x", b & 0xff));
            return sb.toString();
        } catch (Exception e) {
            // SHA-256 is guaranteed on Android; this is only a fallback
            // that still cannot contain a comma.
            return "h:" + Integer.toHexString(key.hashCode())
                    + ":" + key.length();
        }
    }
}
