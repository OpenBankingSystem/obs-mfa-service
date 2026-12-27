package ua.obs.mfa;

import static org.assertj.core.api.Assertions.*;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import org.junit.jupiter.api.Test;

class TotpTest {
    @Test void matchesRfc6238Sha1TestVectorsReducedToSixDigits() {
        byte[] secret = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);
        long[] times = {59L,1111111109L,1111111111L,1234567890L,2000000000L,20000000000L};
        String[] expected = {"287082","081804","050471","005924","279037","353130"};
        for (int i = 0; i < times.length; i++) assertThat(Totp.code(secret, times[i] / 30)).isEqualTo(expected[i]);
    }
    @Test void acceptsOnlyAdjacentUnusedStepsAndBase32HasNoPadding() {
        byte[] secret = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);
        assertThat(Totp.base32(secret)).isEqualTo("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        Instant now = Instant.ofEpochSecond(90);
        assertThat(Totp.matchedStep(secret, Totp.code(secret, 2), now, -1)).isEqualTo(2);
        assertThat(Totp.matchedStep(secret, Totp.code(secret, 4), now, -1)).isEqualTo(4);
        assertThat(Totp.matchedStep(secret, Totp.code(secret, 1), now, -1)).isEqualTo(-1);
        assertThat(Totp.matchedStep(secret, Totp.code(secret, 3), now, 3)).isEqualTo(-1);
    }
    @Test void encryptsSecretsWithAuthenticatedBindingsAndHidesLowEntropyRequestProofs() {
        var crypto = new SecretCrypto(java.util.Base64.getEncoder().encodeToString(new byte[32]));
        byte[] seed = crypto.seed(); byte[] encrypted = crypto.seal(seed, "userA");
        assertThat(crypto.open(encrypted, "userA")).isEqualTo(seed);
        assertThat(new String(encrypted, StandardCharsets.ISO_8859_1)).doesNotContain(new String(seed, StandardCharsets.ISO_8859_1));
        assertThatThrownBy(() -> crypto.open(encrypted, "userB")).isInstanceOf(IllegalStateException.class);
        encrypted[15] ^= 1;
        assertThatThrownBy(() -> crypto.open(encrypted, "userA")).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> new SecretCrypto("AA==")).isInstanceOf(IllegalArgumentException.class);
    }
}
