package ua.obs.mfa;

import java.security.SecureRandom;
import java.time.Clock;
import java.util.UUID;
import org.springframework.stereotype.Component;

@Component
public final class UuidV7Generator {
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();

    public UuidV7Generator(Clock clock) {
        this.clock = clock;
    }

    public UUID nextId() {
        long millis = clock.millis();
        if (millis < 0 || millis > 0xffffffffffffL) {
            throw new IllegalStateException("Clock is outside UUID v7 timestamp range");
        }
        long most = (millis << 16) | 0x7000L | (random.nextLong() & 0xfffL);
        long least = (random.nextLong() & 0x3fffffffffffffffL) | 0x8000000000000000L;
        return new UUID(most, least);
    }
}
