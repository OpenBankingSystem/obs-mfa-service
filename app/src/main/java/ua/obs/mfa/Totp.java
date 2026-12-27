package ua.obs.mfa;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Locale;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** RFC 6238 / RFC 4226, SHA-1, six digits, 30-second time step. */
public final class Totp {
    private Totp() { }
    public static String code(byte[] seed, long step) {
        try {
            Mac mac = Mac.getInstance("HmacSHA1"); mac.init(new SecretKeySpec(seed, "HmacSHA1"));
            byte[] hash = mac.doFinal(ByteBuffer.allocate(8).putLong(step).array());
            int offset = hash[hash.length - 1] & 15;
            int binary = ((hash[offset] & 127) << 24) | ((hash[offset + 1] & 255) << 16)
                    | ((hash[offset + 2] & 255) << 8) | (hash[offset + 3] & 255);
            return String.format(Locale.ROOT, "%06d", binary % 1_000_000);
        } catch (java.security.GeneralSecurityException ex) { throw new IllegalStateException("TOTP cryptography unavailable", ex); }
    }
    public static long matchedStep(byte[] seed, String proof, Instant now, long lastUsed) {
        long current = Math.floorDiv(now.getEpochSecond(), 30);
        long match = -1;
        for (long step = current - 1; step <= current + 1; step++) {
            if (step >= 0 && step > lastUsed && MessageDigest.isEqual(code(seed, step).getBytes(StandardCharsets.US_ASCII),
                    proof.getBytes(StandardCharsets.US_ASCII))) match = step;
        }
        return match;
    }
    public static String base32(byte[] value) {
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        StringBuilder out = new StringBuilder(); int buffer = 0, bits = 0;
        for (byte b : value) { buffer = (buffer << 8) | (b & 255); bits += 8;
            while (bits >= 5) { bits -= 5; out.append(alphabet.charAt((buffer >>> bits) & 31)); } }
        if (bits > 0) out.append(alphabet.charAt((buffer << (5 - bits)) & 31));
        return out.toString();
    }
}
