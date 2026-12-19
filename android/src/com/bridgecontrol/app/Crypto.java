package com.bridgecontrol.app;

import android.util.Base64;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;

/**
 * Commands are signed with the sender's own private key and checked with the
 * sender's public key. No secret ever crosses the board: a public key is
 * useless to anyone who reads it.
 */
public class Crypto {

    public static KeyPair newKeyPair() {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new ECGenParameterSpec("secp256r1"));
            return g.generateKeyPair();
        } catch (Exception e) {
            return null;
        }
    }

    public static String pubB64(PublicKey k) {
        return Base64.encodeToString(k.getEncoded(), Base64.NO_WRAP);
    }

    public static PublicKey pubFrom(String b64) {
        try {
            byte[] raw = Base64.decode(b64, Base64.NO_WRAP);
            return KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(raw));
        } catch (Exception e) {
            return null;
        }
    }

    public static String signB64(PrivateKey k, String data) {
        try {
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initSign(k);
            s.update(data.getBytes("UTF-8"));
            return Base64.encodeToString(s.sign(), Base64.NO_WRAP);
        } catch (Exception e) {
            return "";
        }
    }

    public static boolean verifyB64(PublicKey k, String data, String sigB64) {
        try {
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initVerify(k);
            s.update(data.getBytes("UTF-8"));
            return s.verify(Base64.decode(sigB64, Base64.NO_WRAP));
        } catch (Exception e) {
            return false;
        }
    }

    /** Short human fingerprint so the owner can compare it out loud. */
    public static String fingerprint(PublicKey k) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] d = md.digest(k.getEncoded());
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 8; i++) sb.append(String.format("%02x", d[i]));
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }

    /**
     * A signed command looks like:
     *   BRIDGE2|<unix seconds>|<nonce>|<signature>|<command...>
     * signature = base64(SHA256withECDSA(ts|nonce|command))
     */
    public static class Signed {
        public boolean ok = false;
        public String reason = "";
        public String cmd = "";
        public String nonce = "";
        public long ts = 0;
    }

    public static Signed verify(String text, PublicKey key, long nowSec, long windowSec) {
        Signed s = new Signed();
        if (text == null) { s.reason = "فاضي"; return s; }
        String body = text.trim();
        if (!body.startsWith("BRIDGE2|")) { s.reason = "مش موقّع"; return s; }
        String[] parts = body.split("\\|", 5);
        if (parts.length < 5) { s.reason = "صيغة ناقصة"; return s; }
        long ts;
        try { ts = Long.parseLong(parts[1].trim()); } catch (Exception e) { s.reason = "وقت غلط"; return s; }
        String nonce = parts[2].trim();
        String sig = parts[3].trim();
        String cmd = parts[4];
        if (key == null) { s.reason = "مفيش مفتاح موثوق للمرسل"; return s; }
        if (nonce.length() < 6) { s.reason = "nonce قصير"; return s; }
        long skew = Math.abs(nowSec - ts);
        if (skew > windowSec) { s.reason = "الأمر قديم (" + skew + " ثانية)"; return s; }
        if (!verifyB64(key, ts + "|" + nonce + "|" + cmd, sig)) {
            s.reason = "التوقيع غلط"; return s;
        }
        s.ok = true;
        s.cmd = cmd;
        s.nonce = nonce;
        s.ts = ts;
        return s;
    }
}
