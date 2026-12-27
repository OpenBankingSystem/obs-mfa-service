package ua.obs.mfa;

import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import java.time.Clock;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import ua.obs.mfa.matrixwire.RecordOtpVerificationRequest;
import ua.obs.mfa.matrixwire.SignatureMatrixServiceGrpc.SignatureMatrixServiceBlockingStub;

/** Attests an accepted code to the signature matrix, outside any transaction. Safe to repeat. */
@Component
public class SigningConfirmationReporter {
    private static final Logger log = LoggerFactory.getLogger(SigningConfirmationReporter.class);
    private final JdbcClient jdbc;
    private final SignatureMatrixServiceBlockingStub matrix;
    private final Clock clock;
    public SigningConfirmationReporter(JdbcClient jdbc, SignatureMatrixServiceBlockingStub matrix, Clock clock) {
        this.jdbc = jdbc; this.matrix = matrix; this.clock = clock;
    }
    public void report(UUID id) {
        var pending = jdbc.sql("SELECT * FROM mfa.signing_confirmations WHERE id=:id AND reported_at IS NULL").param("id", id)
                .query((rs, row) -> RecordOtpVerificationRequest.newBuilder().setClientId(rs.getString("client_id")).setSessionId(rs.getString("session_id"))
                        .setGroupId(rs.getString("group_id")).setUserId(rs.getString("user_id")).setVerificationId(id.toString())
                        .setSigningPayloadHash(rs.getString("payload_hash")).setIdempotencyKey(id.toString())
                        .setVerifiedAt(Validation.timestamp(rs.getTimestamp("verified_at").toInstant()))
                        .setExpiresAt(Validation.timestamp(rs.getTimestamp("expires_at").toInstant())).build()).optional();
        if (pending.isEmpty()) return;
        try { matrix.withDeadlineAfter(1500, TimeUnit.MILLISECONDS).recordOtpVerification(pending.get()); }
        catch (StatusRuntimeException failure) {
            String reason = String.valueOf(failure.getStatus().getDescription());
            log.warn("Signature matrix did not accept confirmation {}: {}", id, failure.getStatus().getCode());
            // Someone else completed the group, the session ended or the membership was revoked meanwhile.
            if (java.util.Set.of("GROUP_COMPLETED", "GROUP_NOT_AVAILABLE", "GROUP_NOT_FOUND", "ALREADY_SIGNED", "SIGNER_NOT_IN_GROUP",
                    "MEMBER_NOT_ACTIVE_IN_CLIENT", "SESSION_COMPLETED", "SESSION_CANCELLED", "SESSION_EXPIRED", "SESSION_NOT_FOUND",
                    "SIGNING_PAYLOAD_MISMATCH", "SIGNATURE_EVIDENCE_EXPIRED", "INVALID_OTP_EXPIRY", "OTP_NOT_REQUIRED").contains(reason))
                throw Validation.failure(Status.FAILED_PRECONDITION, "SIGNING_SESSION_REFUSED");
            throw Validation.failure(Status.UNAVAILABLE, "SIGNATURE_MATRIX_UNAVAILABLE");
        }
        jdbc.sql("UPDATE mfa.signing_confirmations SET reported_at=:now WHERE id=:id")
                .param("now", java.sql.Timestamp.from(clock.instant())).param("id", id).update();
    }
}
