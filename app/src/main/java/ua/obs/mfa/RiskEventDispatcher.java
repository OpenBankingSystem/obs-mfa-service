package ua.obs.mfa;

import com.google.protobuf.InvalidProtocolBufferException;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import ua.obs.antifraud.api.v1.RecordSecurityEventRequest;
import ua.obs.antifraud.api.v1.SecurityEventServiceGrpc;

/**
 * Delivers outbox events to anti-fraud at least once: claimed with SKIP LOCKED under a lease, retried with
 * exponential backoff while unavailable, parked as failed when anti-fraud rejects the request itself.
 */
@Component
public class RiskEventDispatcher {
    private static final Logger log = LoggerFactory.getLogger(RiskEventDispatcher.class);
    private static final int BATCH = 50;
    private static final Duration LEASE = Duration.ofMinutes(1);
    private static final Duration MAX_BACKOFF = Duration.ofMinutes(10);
    private static final Duration DELIVERED_RETENTION = Duration.ofDays(7);
    private static final Set<Status.Code> PERMANENT = Set.of(Status.Code.INVALID_ARGUMENT, Status.Code.NOT_FOUND, Status.Code.ALREADY_EXISTS);
    private final JdbcClient jdbc;
    private final TransactionTemplate transactions;
    private final SecurityEventServiceGrpc.SecurityEventServiceBlockingStub events;
    private final Clock clock;

    private record Claimed(UUID id, byte[] payload, int attempts) { }

    public RiskEventDispatcher(JdbcClient jdbc, PlatformTransactionManager manager, SecurityEventServiceGrpc.SecurityEventServiceBlockingStub events,
            Clock clock) {
        this.jdbc = jdbc;
        this.transactions = new TransactionTemplate(manager);
        this.events = events;
        this.clock = clock;
    }

    public int dispatchDue() {
        int delivered = 0;
        for (var event : claim()) {
            Instant now = clock.instant();
            try {
                events.withDeadlineAfter(2, TimeUnit.SECONDS).recordSecurityEvent(RecordSecurityEventRequest.parseFrom(event.payload()));
                jdbc.sql("UPDATE mfa.risk_event_outbox SET delivered_at = :now, last_error = NULL WHERE id = :id")
                        .param("now", Timestamp.from(now)).param("id", event.id()).update();
                delivered++;
            } catch (StatusRuntimeException ex) {
                var code = ex.getStatus().getCode();
                if (PERMANENT.contains(code)) {
                    log.warn("Anti-fraud rejected risk event {} ({}): parked as failed", event.id(), code);
                    jdbc.sql("UPDATE mfa.risk_event_outbox SET failed_at = :now, last_error = :error WHERE id = :id")
                            .param("now", Timestamp.from(now)).param("error", code.name()).param("id", event.id()).update();
                } else {
                    long seconds = Math.min(MAX_BACKOFF.toSeconds(), 1L << Math.min(event.attempts(), 20));
                    jdbc.sql("UPDATE mfa.risk_event_outbox SET next_attempt_at = :next, last_error = :error WHERE id = :id")
                            .param("next", Timestamp.from(now.plusSeconds(seconds))).param("error", code.name()).param("id", event.id()).update();
                }
            } catch (InvalidProtocolBufferException ex) {
                jdbc.sql("UPDATE mfa.risk_event_outbox SET failed_at = :now, last_error = 'UNREADABLE_PAYLOAD' WHERE id = :id")
                        .param("now", Timestamp.from(now)).param("id", event.id()).update();
            }
        }
        jdbc.sql("DELETE FROM mfa.risk_event_outbox WHERE id IN (SELECT id FROM mfa.risk_event_outbox WHERE delivered_at < :before LIMIT 500)")
                .param("before", Timestamp.from(clock.instant().minus(DELIVERED_RETENTION))).update();
        return delivered;
    }

    private List<Claimed> claim() {
        return transactions.execute(status -> {
            Instant now = clock.instant();
            var due = jdbc.sql("""
                    SELECT id, payload, attempts FROM mfa.risk_event_outbox
                     WHERE delivered_at IS NULL AND failed_at IS NULL AND next_attempt_at <= :now
                     ORDER BY next_attempt_at LIMIT :batch FOR UPDATE SKIP LOCKED
                    """).param("now", Timestamp.from(now)).param("batch", BATCH)
                    .query((rs, row) -> new Claimed(rs.getObject("id", UUID.class), rs.getBytes("payload"), rs.getInt("attempts") + 1)).list();
            for (var event : due) {
                jdbc.sql("UPDATE mfa.risk_event_outbox SET attempts = :attempts, next_attempt_at = :lease WHERE id = :id")
                        .param("attempts", event.attempts()).param("lease", Timestamp.from(now.plus(LEASE))).param("id", event.id()).update();
            }
            return due;
        });
    }
}
