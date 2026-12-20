package com.bridgecontrol.app;

import android.content.Context;

/** Six palettes: two dark, four light. Every theme brings its own text colours. */
public class Theme {

    // bg, card, card2, txt, dim, accent, onAccent, in, out, onOut, codeBg, codeTx, ok, bad, line
    static final String[][] P = {
        // Midnight (dark)
        {"#080B10", "#0E141B", "#141C25", "#E8EFF6", "#93A2B2", "#22D3A6", "#04231B",
         "#131C25", "#17796A", "#EAFBF6", "#0A1016", "#BFD6E8", "#34E0B0", "#EF4444", "#1D2731"},
        // Graphite (dark)
        {"#101114", "#17181D", "#1E2027", "#E9EBEF", "#9AA3B2", "#3B82F6", "#FFFFFF",
         "#1E2027", "#2563EB", "#EAF1FF", "#0C0D10", "#C3CBD8", "#4ADE80", "#EF4444", "#24262E"},
        // Sand (light)
        {"#F6F4EF", "#FFFFFF", "#F1EEE7", "#14120F", "#5F5A50", "#0F9D74", "#FFFFFF",
         "#FFFFFF", "#12A37B", "#FFFFFF", "#F4F2EC", "#2B2A26", "#0F9D74", "#C8402F", "#E2DCD1"},
        // Sky (light)
        {"#F4F7FB", "#FFFFFF", "#EAF0F7", "#111820", "#4E5A6B", "#2563EB", "#FFFFFF",
         "#FFFFFF", "#2563EB", "#FFFFFF", "#F1F5FA", "#26313D", "#1D7A4B", "#C8402F", "#DCE5EF"},
        // Rose (light)
        {"#FBF5F6", "#FFFFFF", "#F6EAED", "#1D1418", "#6B4A56", "#C2456B", "#FFFFFF",
         "#FFFFFF", "#C2456B", "#FFFFFF", "#FBF3F5", "#3A2229", "#1D7A4B", "#C8402F", "#EDDCE1"},
        // Paper (light)
        {"#FFFFFF", "#F7F8FA", "#EDEFF3", "#12161C", "#4E5866", "#334155", "#FFFFFF",
         "#F2F4F7", "#334155", "#FFFFFF", "#F4F6F9", "#1B2430", "#1D7A4B", "#C8402F", "#E1E5EB"},
    };

    static final String[] NAMES = {"Midnight", "Graphite", "Sand", "Sky", "Rose", "Paper"};
    static final boolean[] DARK = {true, true, false, false, false, false};

    static String[] palette(int i) {
        return P[Math.max(0, Math.min(i, P.length - 1))];
    }

    static String name(int i) {
        return NAMES[Math.max(0, Math.min(i, NAMES.length - 1))];
    }

    static boolean dark(int i) {
        return DARK[Math.max(0, Math.min(i, DARK.length - 1))];
    }

    static int count() { return P.length; }

    static int current(Context c) {
        try {
            int i = Integer.parseInt(Store.get(c, "theme", "0"));
            return Math.max(0, Math.min(i, P.length - 1));
        } catch (Exception e) {
            return 0;
        }
    }

    static void set(Context c, int i) {
        Store.set(c, "theme",
                String.valueOf(Math.max(0, Math.min(i, P.length - 1))));
    }

    /** 0 = صغير، 1 = عادي، 2 = كبير */
    static int fontStep(Context c) {
        try {
            int s = Integer.parseInt(Store.get(c, "font_step", "1"));
            return Math.max(0, Math.min(s, 2));
        } catch (Exception e) {
            return 1;
        }
    }

    static float fontScale(Context c) {
        int s = fontStep(c);
        return s == 0 ? 0.9f : (s == 2 ? 1.15f : 1f);
    }
}
