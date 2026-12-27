package ua.obs.mfa;

import ua.obs.mfa.audit.AuditTrail;
import ua.obs.mfa.audit.AuditContext;

import com.google.protobuf.MessageLite;
import com.google.protobuf.Parser;
import io.grpc.Status;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.UUID;
import java.util.function.Supplier;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;
import ua.obs.mfa.api.v1.*;

@Service
public class MfaRegistry {
    private AuditTrail auditTrail;
    @org.springframework.beans.factory.annotation.Autowired
    public void setAuditTrail(AuditTrail auditTrail) { this.auditTrail = java.util.Objects.requireNonNull(auditTrail); }

    public static final String POLICY = "customer-login-mfa-v1";
    private final JdbcClient jdbc;
    private final TransactionTemplate tx;
    private final IdentityDirectory identities;
    private final SecretCrypto crypto;
    private final UuidV7Generator ids;
    private final RiskEventOutbox riskEvents;
    private final Clock clock;
    private record Enrollment(UUID id, UUID user, String account, byte[] seed, String state, int attempts, Instant expiry) { }
    private record Factor(byte[] seed, long lastStep, int failures, Instant lockedUntil) { }
    private record Challenge(UUID id, UUID user, UUID attempt, String policy, String state, int attempts, Instant expiry) { }

    public MfaRegistry(JdbcClient jdbc, PlatformTransactionManager manager, IdentityDirectory identities,
            SecretCrypto crypto, UuidV7Generator ids, RiskEventOutbox riskEvents, Clock clock) {
        this.jdbc = jdbc; this.identities = identities; this.crypto = crypto; this.ids = ids; this.riskEvents = riskEvents; this.clock = clock;
        tx = new TransactionTemplate(manager); tx.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW); tx.setTimeout(10);
    }

    public BeginTotpEnrollmentResponse beginEnrollment(String caller, BeginTotpEnrollmentRequest request) {
        UUID user = Validation.uuid(request.getUserId()); Validation.text(request.getAccountName(), 255);
        identities.requireUser(user, false);
        return operation(caller, "BeginTotpEnrollment", request.getIdempotencyKey(), request,
                BeginTotpEnrollmentResponse.parser(), () -> {
            lockUser(user); Instant now = now();
            if (factor(user) != null) throw Validation.failure(Status.FAILED_PRECONDITION, "FACTOR_ALREADY_ACTIVE");
            jdbc.sql("UPDATE mfa.enrollments SET state='EXPIRED' WHERE user_id=:user AND state='PENDING' AND expires_at <= :now")
                    .param("user", user).param("now", java.sql.Timestamp.from(now)).update();
            var existing = jdbc.sql("SELECT * FROM mfa.enrollments WHERE user_id=:user AND state='PENDING'")
                    .param("user", user).query(this::enrollment).optional();
            Enrollment enrollment;
            if (existing.isPresent()) {
                enrollment = existing.get();
                if (!enrollment.account().equals(request.getAccountName())) throw Validation.failure(Status.ALREADY_EXISTS, "ENROLLMENT_PENDING");
            } else {
                UUID id = ids.nextId(); byte[] seed = crypto.seed();
                try { enrollment = new Enrollment(id, user, request.getAccountName(), crypto.seal(seed, enrollmentAad(user, id)),
                        "PENDING", 0, now.plusSeconds(600)); }
                finally { Arrays.fill(seed, (byte) 0); }
                jdbc.sql("INSERT INTO mfa.enrollments(id,user_id,account_name,encrypted_seed,state,expires_at,created_at) VALUES(:id,:user,:name,:seed,'PENDING',:expiry,:now)")
                        .param("id", enrollment.id()).param("user", user).param("name", enrollment.account()).param("seed", enrollment.seed())
                        .param("expiry", java.sql.Timestamp.from(enrollment.expiry())).param("now", java.sql.Timestamp.from(now)).update();
                audit(caller, user, "BEGIN_ENROLLMENT", "PENDING", enrollment.id());
            }
            byte[] seed = crypto.open(enrollment.seed(), enrollmentAad(user, enrollment.id()));
            String secret;
            try { secret = Totp.base32(seed); } finally { Arrays.fill(seed, (byte) 0); }
            return BeginTotpEnrollmentResponse.newBuilder().setEnrollmentId(enrollment.id().toString()).setBase32Secret(secret)
                    .setOtpauthUri("otpauth://totp/" + url("OBS:" + enrollment.account()) + "?secret=" + secret
                            + "&issuer=OBS&algorithm=SHA1&digits=6&period=30")
                    .setExpiresAt(Validation.timestamp(enrollment.expiry())).build();
        });
    }

    public ConfirmTotpEnrollmentResponse confirmEnrollment(String caller, ConfirmTotpEnrollmentRequest request) {
        UUID user = Validation.uuid(request.getUserId()), id = Validation.uuid(request.getEnrollmentId()); Validation.proof(request.getProof());
        identities.requireUser(user, false);
        return operation(caller, "ConfirmTotpEnrollment", request.getIdempotencyKey(), request,
                ConfirmTotpEnrollmentResponse.parser(), () -> {
            lockUser(user); Instant now = now();
            Enrollment enrollment = jdbc.sql("SELECT * FROM mfa.enrollments WHERE id=:id FOR UPDATE").param("id", id)
                    .query(this::enrollment).optional().orElseThrow(() -> Validation.failure(Status.NOT_FOUND, "ENROLLMENT_NOT_FOUND"));
            if (!enrollment.user().equals(user)) throw Validation.failure(Status.PERMISSION_DENIED, "ENROLLMENT_BINDING_MISMATCH");
            boolean active = false; String outcome;
            if (!enrollment.state().equals("PENDING")) outcome = enrollment.state();
            else if (!now.isBefore(enrollment.expiry())) { enrollmentState(id, "EXPIRED"); outcome = "EXPIRED"; }
            else {
                byte[] seed = crypto.open(enrollment.seed(), enrollmentAad(user, id));
                try {
                    long step = Totp.matchedStep(seed, request.getProof(), now, -1);
                    if (step >= 0 && factor(user) == null) {
                        jdbc.sql("INSERT INTO mfa.factors(user_id,encrypted_seed,last_used_step,enrolled_at) VALUES(:user,:seed,:step,:now)")
                                .param("user", user).param("seed", crypto.seal(seed, factorAad(user))).param("step", step).param("now", java.sql.Timestamp.from(now)).update();
                        enrollmentState(id, "CONFIRMED"); active = true; outcome = "CONFIRMED";
                        // A new factor is a takeover sign worth knowing about; recorded in this same transaction.
                        riskEvents.secondFactorEnrolled(user, now);
                    } else {
                        int attempts = enrollment.attempts() + 1; outcome = attempts >= 5 ? "EXHAUSTED" : "INVALID_PROOF";
                        jdbc.sql("UPDATE mfa.enrollments SET attempts=:attempts,state=:state WHERE id=:id")
                                .param("attempts", attempts).param("state", attempts >= 5 ? "EXHAUSTED" : "PENDING").param("id", id).update();
                    }
                } finally { Arrays.fill(seed, (byte) 0); }
            }
            if (active || !outcome.equals("CONFIRMED")) audit(caller, user, "CONFIRM_ENROLLMENT", outcome, user);
            return ConfirmTotpEnrollmentResponse.newBuilder().setActive(active).build();
        });
    }

    public BeginAuthenticationChallengeResponse beginChallenge(String caller, BeginAuthenticationChallengeRequest request) {
        UUID user = Validation.uuid(request.getUserId()), attempt = Validation.uuid(request.getAuthenticationAttemptId());
        if (!POLICY.equals(request.getRequiredAssurancePolicy())) throw Validation.failure(Status.FAILED_PRECONDITION, "UNSUPPORTED_ASSURANCE_POLICY");
        if (!request.hasAttemptExpiresAt()) throw Validation.failure(Status.INVALID_ARGUMENT, "ATTEMPT_EXPIRY_REQUIRED");
        Instant attemptExpiry = Validation.instant(request.getAttemptExpiresAt());
        identities.requireUser(user, true);
        return operation(caller, "BeginAuthenticationChallenge", request.getIdempotencyKey(), request,
                BeginAuthenticationChallengeResponse.parser(), () -> {
            lockUser(user); Instant now = now(); Factor factor = factor(user);
            if (!attemptExpiry.isAfter(now) || attemptExpiry.isAfter(now.plusSeconds(600)))
                throw Validation.failure(Status.INVALID_ARGUMENT, "INVALID_ATTEMPT_EXPIRY");
            if (factor == null) throw Validation.failure(Status.FAILED_PRECONDITION, "FACTOR_NOT_ENROLLED");
            if (factor.lockedUntil() != null && factor.lockedUntil().isAfter(now))
                throw Validation.failure(Status.RESOURCE_EXHAUSTED, "FACTOR_TEMPORARILY_LOCKED");
            Challenge challenge = jdbc.sql("SELECT * FROM mfa.challenges WHERE user_id=:user AND authentication_attempt_id=:attempt")
                    .param("user", user).param("attempt", attempt).query(this::challenge).optional().orElse(null);
            if (challenge == null) {
                Instant expiry = attemptExpiry.isBefore(now.plusSeconds(120)) ? attemptExpiry : now.plusSeconds(120);
                challenge = new Challenge(ids.nextId(), user, attempt, POLICY, "PENDING", 0, expiry);
                jdbc.sql("INSERT INTO mfa.challenges(id,user_id,authentication_attempt_id,policy,state,expires_at,created_at) VALUES(:id,:user,:attempt,:policy,'PENDING',:expiry,:now)")
                        .param("id", challenge.id()).param("user", user).param("attempt", attempt).param("policy", POLICY)
                        .param("expiry", java.sql.Timestamp.from(expiry)).param("now", java.sql.Timestamp.from(now)).update();
                audit(caller, user, "BEGIN_CHALLENGE", "PENDING", challenge.id());
            } else if (!challenge.policy().equals(POLICY) || challenge.expiry().isAfter(attemptExpiry))
                throw Validation.failure(Status.ALREADY_EXISTS, "ATTEMPT_BINDING_CONFLICT");
            return BeginAuthenticationChallengeResponse.newBuilder().setChallengeId(challenge.id().toString())
                    .setFactor(AuthenticationFactor.AUTHENTICATION_FACTOR_TOTP).setExpiresAt(Validation.timestamp(challenge.expiry()))
                    .setMaskedDestination("Authenticator app").build();
        });
    }

    public VerifyAuthenticationChallengeResponse verifyChallenge(String caller, VerifyAuthenticationChallengeRequest request) {
        UUID user = Validation.uuid(request.getUserId()), attempt = Validation.uuid(request.getAuthenticationAttemptId()), id = Validation.uuid(request.getChallengeId());
        Validation.proof(request.getProof()); identities.requireUser(user, true);
        return operation(caller, "VerifyAuthenticationChallenge", request.getIdempotencyKey(), request,
                VerifyAuthenticationChallengeResponse.parser(), () -> {
            lockUser(user); Instant now = now();
            Challenge challenge = jdbc.sql("SELECT * FROM mfa.challenges WHERE id=:id FOR UPDATE").param("id", id)
                    .query(this::challenge).optional().orElseThrow(() -> Validation.failure(Status.NOT_FOUND, "CHALLENGE_NOT_FOUND"));
            if (!challenge.user().equals(user) || !challenge.attempt().equals(attempt))
                throw Validation.failure(Status.PERMISSION_DENIED, "CHALLENGE_BINDING_MISMATCH");
            var response = VerifyAuthenticationChallengeResponse.newBuilder().setUserId(user.toString())
                    .setAuthenticationAttemptId(attempt.toString()).setChallengeId(id.toString());
            AuthenticationVerificationOutcome outcome;
            if (challenge.state().equals("VERIFIED")) outcome = AuthenticationVerificationOutcome.AUTHENTICATION_VERIFICATION_OUTCOME_ALREADY_USED;
            else if (challenge.state().equals("EXHAUSTED")) outcome = AuthenticationVerificationOutcome.AUTHENTICATION_VERIFICATION_OUTCOME_ATTEMPTS_EXHAUSTED;
            else if (!now.isBefore(challenge.expiry()) || challenge.state().equals("EXPIRED")) {
                challengeState(id, "EXPIRED"); outcome = AuthenticationVerificationOutcome.AUTHENTICATION_VERIFICATION_OUTCOME_EXPIRED;
            } else {
                Factor factor = factor(user);
                if (factor == null) throw Validation.failure(Status.FAILED_PRECONDITION, "FACTOR_NOT_ENROLLED");
                if (factor.lockedUntil() != null && factor.lockedUntil().isAfter(now)) {
                    outcome = AuthenticationVerificationOutcome.AUTHENTICATION_VERIFICATION_OUTCOME_ATTEMPTS_EXHAUSTED;
                } else {
                    byte[] seed = crypto.open(factor.seed(), factorAad(user)); long step;
                    try { step = Totp.matchedStep(seed, request.getProof(), now, factor.lastStep()); }
                    finally { Arrays.fill(seed, (byte) 0); }
                    if (step >= 0) {
                        consumeStep(user, step);
                        jdbc.sql("UPDATE mfa.challenges SET state='VERIFIED',verified_at=:now WHERE id=:id").param("now", java.sql.Timestamp.from(now)).param("id", id).update();
                        outcome = AuthenticationVerificationOutcome.AUTHENTICATION_VERIFICATION_OUTCOME_VERIFIED;
                        response.setVerifiedAt(Validation.timestamp(now)).setValidUntil(Validation.timestamp(challenge.expiry()))
                                .setSatisfiedAssurancePolicy(challenge.policy()).setFactor(AuthenticationFactor.AUTHENTICATION_FACTOR_TOTP);
                    } else {
                        int attempts = challenge.attempts() + 1, failures = wrongCode(user, factor, now);
                        jdbc.sql("UPDATE mfa.challenges SET attempts=:attempts,state=:state WHERE id=:id")
                                .param("attempts", attempts).param("state", attempts >= 5 ? "EXHAUSTED" : "PENDING").param("id", id).update();
                        outcome = attempts >= 5 || failures >= 10 ? AuthenticationVerificationOutcome.AUTHENTICATION_VERIFICATION_OUTCOME_ATTEMPTS_EXHAUSTED
                                : AuthenticationVerificationOutcome.AUTHENTICATION_VERIFICATION_OUTCOME_INVALID_PROOF;
                    }
                }
            }
            audit(caller, user, "VERIFY_CHALLENGE", outcome.name().replace("AUTHENTICATION_VERIFICATION_OUTCOME_", ""), id);
            return response.setOutcome(outcome).build();
        });
    }

    /** Login and signing share the consumed step and the failure counter, so a code works once and guessing is limited overall. */
    public ConfirmSigningResponse confirmSigning(String caller, ConfirmSigningRequest request) {
        UUID user = Validation.uuid(request.getUserId()), client = Validation.uuid(request.getClientId());
        var binding = binding(request.getSessionId(), request.getGroupId(), request.getSigningPayloadHash(), request.hasSessionExpiresAt(), request.getSessionExpiresAt());
        Validation.proof(request.getCode()); identities.requireUser(user, true);
        return operation(caller, "ConfirmSigning", request.getIdempotencyKey(), request, ConfirmSigningResponse.parser(), () -> {
            var decision = confirm(caller, user, client, java.util.List.of(binding), request.getCode());
            var response = ConfirmSigningResponse.newBuilder().setOutcome(decision.outcome());
            for (var value : decision.confirmations()) response.setVerificationId(value.getVerificationId()).setExpiresAt(value.getExpiresAt());
            return response.build();
        });
    }
    public ConfirmSigningsResponse confirmSignings(String caller, ConfirmSigningsRequest request) {
        UUID user = Validation.uuid(request.getUserId()), client = Validation.uuid(request.getClientId());
        if (request.getSignaturesCount() < 1 || request.getSignaturesCount() > 50) throw Validation.failure(Status.INVALID_ARGUMENT, "INVALID_SIGNATURE_COUNT");
        var bindings = request.getSignaturesList().stream().map(value -> binding(value.getSessionId(), value.getGroupId(), value.getSigningPayloadHash(),
                value.hasSessionExpiresAt(), value.getSessionExpiresAt())).toList();
        if (bindings.stream().map(Binding::hash).distinct().count() != bindings.size()) throw Validation.failure(Status.INVALID_ARGUMENT, "DUPLICATE_SIGNATURE");
        Validation.proof(request.getCode()); identities.requireUser(user, true);
        return operation(caller, "ConfirmSignings", request.getIdempotencyKey(), request, ConfirmSigningsResponse.parser(), () -> {
            var decision = confirm(caller, user, client, bindings, request.getCode());
            return ConfirmSigningsResponse.newBuilder().setOutcome(decision.outcome()).addAllConfirmations(decision.confirmations()).build();
        });
    }
    private record Binding(UUID session, UUID group, String hash, Instant expiry) { }
    private record Decision(SigningConfirmationOutcome outcome, java.util.List<SigningConfirmation> confirmations) { }
    private static Binding binding(String session, String group, String hash, boolean hasExpiry, com.google.protobuf.Timestamp expiry) {
        if (!hash.matches("[0-9a-f]{64}")) throw Validation.failure(Status.INVALID_ARGUMENT, "INVALID_PAYLOAD_HASH");
        if (!hasExpiry) throw Validation.failure(Status.INVALID_ARGUMENT, "SESSION_EXPIRY_REQUIRED");
        return new Binding(Validation.reference(session), Validation.reference(group), hash, Validation.instant(expiry));
    }
    private Decision confirm(String caller, UUID user, UUID client, java.util.List<Binding> bindings, String code) {
        lockUser(user); Instant now = now(); Factor factor = factor(user);
        if (factor == null) throw Validation.failure(Status.FAILED_PRECONDITION, "FACTOR_NOT_ENROLLED");
        if (bindings.stream().anyMatch(binding -> !binding.expiry().isAfter(now))) throw Validation.failure(Status.FAILED_PRECONDITION, "SIGNING_SESSION_REFUSED");
        var confirmations = new java.util.ArrayList<SigningConfirmation>(); String outcome;
        if (factor.lockedUntil() != null && factor.lockedUntil().isAfter(now)) outcome = "LOCKED";
        else {
            byte[] seed = crypto.open(factor.seed(), factorAad(user)); long step;
            try { step = Totp.matchedStep(seed, code, now, factor.lastStep()); }
            finally { Arrays.fill(seed, (byte) 0); }
            if (step >= 0) {
                consumeStep(user, step); outcome = "CONFIRMED";
                for (var binding : bindings) {
                    UUID id = ids.nextId();
                    Instant expiry = binding.expiry().isBefore(now.plusSeconds(120)) ? binding.expiry() : now.plusSeconds(120);
                    jdbc.sql("INSERT INTO mfa.signing_confirmations(id,user_id,client_id,session_id,group_id,payload_hash,verified_at,expires_at) VALUES(:id,:user,:client,:session,:group,:hash,:now,:expiry)")
                            .param("id", id).param("user", user).param("client", client).param("session", binding.session()).param("group", binding.group())
                            .param("hash", binding.hash()).param("now", java.sql.Timestamp.from(now)).param("expiry", java.sql.Timestamp.from(expiry)).update();
                    confirmations.add(SigningConfirmation.newBuilder().setVerificationId(id.toString()).setExpiresAt(Validation.timestamp(expiry)).build());
                }
            } else outcome = wrongCode(user, factor, now) >= 10 ? "LOCKED" : "INVALID_CODE";
        }
        if (outcome.equals("CONFIRMED")) for (var binding : bindings) audit(caller, user, "CONFIRM_SIGNING", outcome, binding.session());
        else audit(caller, user, "CONFIRM_SIGNING", outcome, bindings.getFirst().session());
        return new Decision(SigningConfirmationOutcome.valueOf("SIGNING_CONFIRMATION_OUTCOME_" + outcome), confirmations);
    }
    private void consumeStep(UUID user, long step) {
        jdbc.sql("UPDATE mfa.factors SET last_used_step=:step,failed_attempts=0,locked_until=NULL WHERE user_id=:user")
                .param("step", step).param("user", user).update();
    }
    private int wrongCode(UUID user, Factor factor, Instant now) {
        int failures = factor.lockedUntil() != null && !factor.lockedUntil().isAfter(now) ? 1 : factor.failures() + 1;
        Instant lock = failures >= 10 ? now.plusSeconds(300) : null;
        jdbc.sql("UPDATE mfa.factors SET failed_attempts=:failures,locked_until=:locked WHERE user_id=:user")
                .param("failures", failures).param("locked", lock == null ? null : java.sql.Timestamp.from(lock), java.sql.Types.TIMESTAMP).param("user", user).update();
        return failures;
    }

    private <T extends MessageLite> T operation(String caller, String operation, String key, MessageLite request, Parser<T> parser, Supplier<T> action) {
        Validation.text(caller, 512); Validation.text(key, 128);
        String aad = caller + "\n" + operation + "\n" + key;
        byte[] fingerprint = crypto.fingerprint(request.toByteArray());
        return tx.execute(status -> {
            advisory("idempotency:" + aad);
            var existing = jdbc.sql("SELECT request_fingerprint,encrypted_response FROM mfa.idempotency_records WHERE caller=:caller AND operation=:operation AND idempotency_key=:key")
                    .param("caller", caller).param("operation", operation).param("key", key)
                    .query((rs, row) -> new byte[][]{rs.getBytes(1), rs.getBytes(2)}).optional();
            if (existing.isPresent()) {
                if (!MessageDigest.isEqual(existing.get()[0], fingerprint)) throw Validation.failure(Status.ALREADY_EXISTS, "IDEMPOTENCY_CONFLICT");
                byte[] response = crypto.open(existing.get()[1], aad);
                try { return parser.parseFrom(response); }
                catch (com.google.protobuf.InvalidProtocolBufferException ex) { throw new IllegalStateException("Invalid recorded response", ex); }
                finally { Arrays.fill(response, (byte) 0); }
            }
            T result = action.get();
            jdbc.sql("INSERT INTO mfa.idempotency_records(caller,operation,idempotency_key,request_fingerprint,encrypted_response,created_at) VALUES(:caller,:operation,:key,:fingerprint,:response,:now)")
                    .param("caller", caller).param("operation", operation).param("key", key).param("fingerprint", fingerprint)
                    .param("response", crypto.seal(result.toByteArray(), aad)).param("now", java.sql.Timestamp.from(now())).update();
            return result;
        });
    }
    private void lockUser(UUID user) { advisory("user:" + user); }
    private void advisory(String input) {
        try {
            long key = ByteBuffer.wrap(MessageDigest.getInstance("SHA-256").digest(input.getBytes(StandardCharsets.UTF_8))).getLong();
            jdbc.sql("SELECT 1 FROM pg_advisory_xact_lock(:key)").param("key", key).query(Integer.class).single();
        } catch (java.security.NoSuchAlgorithmException ex) { throw new IllegalStateException(ex); }
    }
    private Factor factor(UUID user) {
        return jdbc.sql("SELECT encrypted_seed,last_used_step,failed_attempts,locked_until FROM mfa.factors WHERE user_id=:user FOR UPDATE")
                .param("user", user).query((rs, row) -> new Factor(rs.getBytes(1), rs.getLong(2), rs.getInt(3), instant(rs.getTimestamp(4)))).optional().orElse(null);
    }
    private Enrollment enrollment(java.sql.ResultSet rs, int row) throws java.sql.SQLException {
        return new Enrollment(rs.getObject("id", UUID.class), rs.getObject("user_id", UUID.class), rs.getString("account_name"),
                rs.getBytes("encrypted_seed"), rs.getString("state"), rs.getInt("attempts"), instant(rs.getTimestamp("expires_at")));
    }
    private Challenge challenge(java.sql.ResultSet rs, int row) throws java.sql.SQLException {
        return new Challenge(rs.getObject("id", UUID.class), rs.getObject("user_id", UUID.class), rs.getObject("authentication_attempt_id", UUID.class),
                rs.getString("policy"), rs.getString("state"), rs.getInt("attempts"), instant(rs.getTimestamp("expires_at")));
    }
    private void enrollmentState(UUID id, String state) { jdbc.sql("UPDATE mfa.enrollments SET state=:state WHERE id=:id").param("state", state).param("id", id).update(); }
    private void challengeState(UUID id, String state) { jdbc.sql("UPDATE mfa.challenges SET state=:state WHERE id=:id").param("state", state).param("id", id).update(); }
    private void audit(String caller, UUID user, String operation, String outcome, UUID resourceId) {
        boolean success = outcome.equals("PENDING") || outcome.equals("CONFIRMED") || outcome.equals("VERIFIED");
        String action = switch (operation) {
            case "BEGIN_ENROLLMENT" -> "MFA_ENROLLMENT_STARTED";
            case "CONFIRM_ENROLLMENT" -> "MFA_ENROLLED";
            case "BEGIN_CHALLENGE" -> "MFA_CHALLENGE_CREATED";
            case "CONFIRM_SIGNING" -> "MFA_SIGNING_CONFIRMED";
            default -> "MFA_CHALLENGE_VERIFIED";
        };
        auditTrail.outcome(AuditContext.workload(caller), action, operation.equals("VERIFY_CHALLENGE") ? "UPDATE" : "CREATE",
                operation.equals("BEGIN_ENROLLMENT") ? "MFA_ENROLLMENT" : operation.equals("CONFIRM_ENROLLMENT") ? "MFA_FACTOR" : operation.equals("CONFIRM_SIGNING") ? "SIGNING_SESSION" : "MFA_CHALLENGE", resourceId.toString(), null,
                success ? "SUCCESS" : "DENIED", success ? null : "MFA_" + outcome);
        jdbc.sql("INSERT INTO mfa.audit_events(id,caller,user_id,operation,outcome,recorded_at) VALUES(:id,:caller,:user,:operation,:outcome,:now)")
                .param("id", ids.nextId()).param("caller", caller).param("user", user).param("operation", operation).param("outcome", outcome).param("now", java.sql.Timestamp.from(now())).update();
    }
    private Instant now() { return clock.instant().truncatedTo(ChronoUnit.MICROS); }
    private static Instant instant(java.sql.Timestamp ts) { return ts == null ? null : ts.toInstant(); }
    private static String enrollmentAad(UUID user, UUID id) { return "enrollment:" + user + ":" + id; }
    private static String factorAad(UUID user) { return "factor:" + user; }
    private static String url(String value) { return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20"); }
}
