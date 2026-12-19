package com.bridgecontrol.app;

import android.content.Context;

import java.util.ArrayList;
import java.util.List;

/** One board per identity: its own address, its own key, its own secret. */
public class Boards {

    public static class B {
        public String name = "";
        public String board = "";
        public String url = "";
        public String key = "";
        public String secret = "";
        public String pub = "";
        public String pending = "";
        public String cursor = "";
        public long since = 0;
    }

    static final Object LOCK = new Object();

    static List<B> load(Context c) {
        synchronized (LOCK) { return load0(c); }
    }

    static List<B> load0(Context c) {
        List<B> out = new ArrayList<>();
        String raw = Store.get(c, "boards_json", "");
        java.util.List<String> objs = Board.objects(raw);
        if (raw.trim().length() > 0 && objs.isEmpty())
            Store.setSync(c, "boards_json_bad", raw);
        for (String obj : objs) {
            B b = new B();
            b.name = Board.field(obj, "id");
            b.board = Board.field(obj, "board");
            b.url = Board.field(obj, "url");
            b.key = Board.field(obj, "key");
            b.secret = Board.field(obj, "secret");
            b.pub = Board.field(obj, "pub");
            b.pending = Board.field(obj, "pending");
            b.cursor = Board.field(obj, "cursor");
            try { b.since = Long.parseLong(Board.field(obj, "since")); } catch (Exception e) { b.since = 0; }
            if (b.name.length() > 0 && find(out, b.name) == null) out.add(b);
        }

        // Generic identities only, with no endpoint or key: the user
        // fills in their own board address and key in Settings.
        String[][] defs = {{"owner","1"},{"agent","2"},{"gemini","3"}};
        boolean changed = false;
        for (String[] d : defs) {
            if (find(out, d[0]) == null) {
                B b = new B(); b.name=d[0]; b.board=d[1];
                b.url=""; b.key="";
                out.add(b);
                changed = true;
            }
        }
        if (changed) save0(c, out);
        return out;
    }

    static void save(Context c, List<B> list) {
        synchronized (LOCK) { save0(c, list); }
    }

    static void save0(Context c, List<B> list) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < list.size(); i++) {
            B b = list.get(i);
            if (i > 0) sb.append(',');
            sb.append("{\"id\":\"").append(Board.esc(b.name))
              .append("\",\"board\":\"").append(Board.esc(b.board))
              .append("\",\"url\":\"").append(Board.esc(b.url))
              .append("\",\"key\":\"").append(Board.esc(b.key))
              .append("\",\"secret\":\"").append(Board.esc(b.secret))
              .append("\",\"pub\":\"").append(Board.esc(b.pub))
              .append("\",\"pending\":\"").append(Board.esc(b.pending))
              .append("\",\"cursor\":\"").append(Board.esc(b.cursor))
              .append("\",\"since\":").append(b.since).append('}');
        }
        sb.append(']');
        Store.setSync(c, "boards_json", sb.toString());
    }

    static B find(List<B> list, String name) {
        if (list == null || name == null) return null;
        for (B b : list) if (b.name != null && b.name.equalsIgnoreCase(name)) return b;
        return null;
    }
}
