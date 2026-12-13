package com.mojahid.routercontrol;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/** Hash helpers for router login encodings. Pure Java, unit-testable. */
public class Crypto {
    public static String hexDigest(String algo, String text, boolean upper) {
        try {
            MessageDigest md = MessageDigest.getInstance(algo);
            byte[] d = md.digest(text.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : d) sb.append(String.format("%02x", b & 0xff));
            return upper ? sb.toString().toUpperCase() : sb.toString();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
    /** ZTE paswordAlgorithmsCookie(): SHA-256 hex, uppercase. */
    public static String sha256Upper(String text) { return hexDigest("SHA-256", text, true); }
    /** ZTE AD token uses MD5 hex, lowercase. */
    public static String md5Lower(String text) { return hexDigest("MD5", text, false); }
}
