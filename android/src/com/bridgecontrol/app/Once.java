package com.bridgecontrol.app;

import android.content.Context;

/** One command, one run: a key that has already been claimed cannot be claimed again. */
public class Once {

    static synchronized boolean claim(Context c, String key) {
        if (key == null) return false;
        key = key.trim();
        if (key.length() == 0) return false;
        String raw = Store.get(c, "once", "");
        java.util.List<String> keys = new java.util.ArrayList<>();
        if (raw != null && raw.length() > 0) {
            for (String k : raw.split(",")) {
                String t = k.trim();
                if (t.length() == 0) continue;
                if (t.equals(key)) return false;
                keys.add(t);
            }
        }
        keys.add(key);
        if (keys.size() > 1000) {
            keys = new java.util.ArrayList<>(keys.subList(keys.size() - 1000, keys.size()));
        }
        StringBuilder sb = new StringBuilder();
        for (String k : keys) {
            if (sb.length() > 0) sb.append(',');
            sb.append(k);
        }
        Store.set(c, "once", sb.toString());
        return true;
    }
}
