package ua.obs.mfa;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public final class SecretCrypto {
    private final SecretKeySpec key;
    private final byte[] fingerprintKey;
    private final SecureRandom random = new SecureRandom();
    public SecretCrypto(@Value("${mfa.seed-key}") String encoded) {
        byte[] bytes;
        try { bytes = Base64.getDecoder().decode(encoded); }
        catch (IllegalArgumentException ex) { throw new IllegalArgumentException("MFA_SEED_KEY must be base64 encoded", ex); }
        if (bytes.length != 32) throw new IllegalArgumentException("MFA_SEED_KEY must decode to 32 bytes");
        key = new SecretKeySpec(bytes, "AES");
        fingerprintKey = hmac(bytes, "obs-mfa-request-fingerprint-v1".getBytes(StandardCharsets.UTF_8));
    }
    byte[] seed() { byte[] seed = new byte[20]; random.nextBytes(seed); return seed; }
    byte[] seal(byte[] plain, String aad) {
        byte[] nonce = new byte[12]; random.nextBytes(nonce);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce)); cipher.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
            byte[] encrypted = cipher.doFinal(plain);
            return ByteBuffer.allocate(1 + nonce.length + encrypted.length).put((byte) 1).put(nonce).put(encrypted).array();
        } catch (java.security.GeneralSecurityException ex) { throw new IllegalStateException("Seed encryption unavailable", ex); }
    }
    byte[] open(byte[] sealed, String aad) {
        if (sealed.length < 29 || sealed[0] != 1) throw new IllegalStateException("Invalid encrypted data");
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, java.util.Arrays.copyOfRange(sealed, 1, 13)));
            cipher.updateAAD(aad.getBytes(StandardCharsets.UTF_8)); return cipher.doFinal(sealed, 13, sealed.length - 13);
        } catch (java.security.GeneralSecurityException ex) { throw new IllegalStateException("Encrypted data authentication failed", ex); }
    }
    byte[] fingerprint(byte[] request) { return hmac(fingerprintKey, request); }
    private static byte[] hmac(byte[] key, byte[] input) {
        try { Mac mac = Mac.getInstance("HmacSHA256"); mac.init(new SecretKeySpec(key, "HmacSHA256")); return mac.doFinal(input); }
        catch (java.security.GeneralSecurityException ex) { throw new IllegalStateException(ex); }
    }
}
