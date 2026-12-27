package ua.obs.mfa;

import java.time.Instant;
import java.util.UUID;
import org.springframework.data.annotation.Id;
import org.springframework.data.jdbc.core.JdbcAggregateOperations;
import org.springframework.data.relational.core.mapping.Table;
import org.springframework.stereotype.Component;
import ua.obs.antifraud.api.v1.RecordSecurityEventRequest;
import ua.obs.antifraud.api.v1.SecurityEventType;

/** Records new-factor enrollments for anti-fraud. Call inside the enrollment transaction. */
@Component
public class RiskEventOutbox {
    private final JdbcAggregateOperations rows;
    private final UuidV7Generator ids;

    public RiskEventOutbox(JdbcAggregateOperations rows, UuidV7Generator ids) {
        this.rows = rows;
        this.ids = ids;
    }

    public void secondFactorEnrolled(UUID user, Instant at) {
        UUID id = ids.nextId();
        byte[] payload = RecordSecurityEventRequest.newBuilder().setEventId(id.toString()).setUserId(user.toString())
                .setType(SecurityEventType.SECURITY_EVENT_TYPE_SECOND_FACTOR_ENROLLED).setOccurredAt(Validation.timestamp(at)).build().toByteArray();
        rows.insert(new Row(id, payload, at, at));
    }

    /** Columns set on enqueue; delivery bookkeeping keeps its defaults until {@link RiskEventDispatcher} claims the row. */
    @Table(schema = "mfa", value = "risk_event_outbox")
    record Row(@Id UUID id, byte[] payload, Instant createdAt, Instant nextAttemptAt) { }
}
