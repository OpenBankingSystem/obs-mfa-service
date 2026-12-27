package ua.obs.mfa;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;
import io.grpc.ManagedChannel;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.netty.GrpcSslContexts;
import io.grpc.netty.NettyChannelBuilder;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.grpc.server.lifecycle.GrpcServerLifecycle;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.testcontainers.postgresql.PostgreSQLContainer;
import ua.obs.mfa.api.v1.*;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE)
class MfaIntegrationTest {
    static final String USER = "01900000-0000-7000-8000-000000000001";
    static final String OTHER = "01900000-0000-7000-8000-000000000002";
    static final String ATTEMPT = "01900000-0000-7000-8000-000000000011";
    static final String ADMIN = "spiffe://obs.test/customer-provisioning";
    static final String AUTH = "spiffe://obs.test/auth";
    static final PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:18-alpine");
    static final TlsTestMaterial tls;
    static { try { tls = new TlsTestMaterial(); postgres.start(); } catch (Exception ex) { throw new ExceptionInInitializerError(ex); } }
    @DynamicPropertySource static void properties(DynamicPropertyRegistry p) {
        p.add("spring.datasource.url", postgres::getJdbcUrl); p.add("spring.datasource.username", postgres::getUsername); p.add("spring.datasource.password", postgres::getPassword);
        p.add("spring.grpc.server.port", () -> 0);
        for (String bundle : List.of("mfa-server", "mfa-client")) {
            p.add("spring.ssl.bundle.pem." + bundle + ".keystore.certificate", () -> tls.authorized.certificate().toString());
            p.add("spring.ssl.bundle.pem." + bundle + ".keystore.private-key", () -> tls.authorized.key().toString());
            p.add("spring.ssl.bundle.pem." + bundle + ".truststore.certificate", () -> tls.caCertificate.toString());
        }
        p.add("mfa.workloads.administrators", () -> ADMIN); p.add("mfa.workloads.auth-callers", () -> AUTH); p.add("mfa.workloads.signing-callers", () -> "spiffe://obs.test/esign");
        p.add("mfa.seed-key", () -> Base64.getEncoder().encodeToString(new byte[32]));
        p.add("mfa.risk-events.dispatch-enabled", () -> false);
    }
    @Autowired GrpcServerLifecycle server;
    @Autowired JdbcTemplate jdbc;
    @Autowired MfaRegistry registry;
    @MockitoBean IdentityDirectory identities;
    @MockitoBean Clock clock;
    @MockitoBean ua.obs.antifraud.api.v1.SecurityEventServiceGrpc.SecurityEventServiceBlockingStub securityEvents;
    @Autowired RiskEventDispatcher riskEventDispatcher;
    @MockitoBean ua.obs.mfa.matrixwire.SignatureMatrixServiceGrpc.SignatureMatrixServiceBlockingStub matrix;
    private final AtomicReference<Instant> time = new AtomicReference<>();
    private ManagedChannel adminChannel, authChannel, signingChannel;
    @BeforeEach void reset() throws Exception {
        jdbc.execute("TRUNCATE mfa.signing_confirmations,mfa.challenges,mfa.factors,mfa.enrollments,mfa.idempotency_records,mfa.audit_events,mfa.risk_event_outbox,mfa.audit_outbox CASCADE");
        when(securityEvents.withDeadlineAfter(anyLong(), any())).thenReturn(securityEvents);
        time.set(Instant.ofEpochSecond(2_000_000_010));
        when(clock.instant()).thenAnswer(i -> time.get()); when(clock.millis()).thenAnswer(i -> time.get().toEpochMilli());
        adminChannel = channel(tls.authorized); authChannel = channel(tls.auth); signingChannel = channel(tls.signing);
        when(matrix.withDeadlineAfter(anyLong(), any())).thenReturn(matrix);
    }
    @AfterEach void close() throws Exception { close(adminChannel); close(authChannel); close(signingChannel); }
    @AfterAll static void cleanup() throws Exception {
        postgres.stop(); try (var files = java.nio.file.Files.walk(tls.directory)) {
            for (var path : files.sorted(java.util.Comparator.reverseOrder()).toList()) java.nio.file.Files.deleteIfExists(path);
        }
    }
    @Test void confirmedEnrollmentIsReportedToAntiFraudOnceThroughTheOutbox() {
        var enrollment = admin().beginTotpEnrollment(enrollment("begin", USER)); byte[] seed = decode(enrollment.getBase32Secret());
        assertThat(admin().confirmTotpEnrollment(confirmation("wrong", USER, enrollment, invalid(seed))).getActive()).isFalse();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM mfa.risk_event_outbox", Integer.class)).isZero();
        var confirm = confirmation("confirm", USER, enrollment, proof(seed));
        assertThat(admin().confirmTotpEnrollment(confirm).getActive()).isTrue();
        assertThat(admin().confirmTotpEnrollment(confirm).getActive()).isTrue();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM mfa.risk_event_outbox", Integer.class)).isEqualTo(1);

        var sent = org.mockito.ArgumentCaptor.forClass(ua.obs.antifraud.api.v1.RecordSecurityEventRequest.class);
        when(securityEvents.recordSecurityEvent(sent.capture())).thenThrow(Status.UNAVAILABLE.asRuntimeException())
                .thenReturn(ua.obs.antifraud.api.v1.RecordSecurityEventResponse.getDefaultInstance());
        assertThat(riskEventDispatcher.dispatchDue()).isZero();
        assertThat(jdbc.queryForObject("SELECT last_error FROM mfa.risk_event_outbox", String.class)).isEqualTo("UNAVAILABLE");
        time.set(time.get().plusSeconds(10));
        assertThat(riskEventDispatcher.dispatchDue()).isEqualTo(1);
        assertThat(sent.getValue().getType()).isEqualTo(ua.obs.antifraud.api.v1.SecurityEventType.SECURITY_EVENT_TYPE_SECOND_FACTOR_ENROLLED);
        assertThat(sent.getValue().getUserId()).isEqualTo(USER);
        assertThat(sent.getAllValues()).extracting(request -> request.getEventId()).containsOnly(sent.getValue().getEventId());
        assertThat(riskEventDispatcher.dispatchDue()).isZero();
    }

    @Test void enrollmentAndAuthenticationArePersistedEncryptedAndTransportBound() {
        var enrollment = admin().beginTotpEnrollment(enrollment("begin", USER));
        assertThat(enrollment.getOtpauthUri()).contains("otpauth://totp/OBS%3Auser").contains("algorithm=SHA1&digits=6&period=30");
        assertThat(admin().beginTotpEnrollment(enrollment("begin", USER))).isEqualTo(enrollment);
        byte[] seed = decode(enrollment.getBase32Secret());
        var confirmation = confirmation("confirm", USER, enrollment, proof(seed));
        assertThat(admin().confirmTotpEnrollment(confirmation).getActive()).isTrue();
        assertThat(admin().confirmTotpEnrollment(confirmation).getActive()).isTrue();
        assertThat(admin().confirmTotpEnrollment(confirmation.toBuilder().setIdempotencyKey("second-confirm").build()).getActive()).isFalse();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM mfa.audit_outbox WHERE payload::jsonb->>'action'='MFA_ENROLLED'", Integer.class)).isEqualTo(1);
        String enrollmentAudit = jdbc.queryForObject("SELECT payload FROM mfa.audit_outbox WHERE payload::jsonb->>'action'='MFA_ENROLLED'", String.class);
        assertThat(enrollmentAudit).contains("AUDIT_ACTOR_TYPE_WORKLOAD", USER).doesNotContain(enrollment.getBase32Secret(), enrollment.getOtpauthUri(), "\"proof\"");
        assertThat(jdbc.queryForObject("SELECT encrypted_seed FROM mfa.factors", byte[].class)).isNotEqualTo(seed);
        assertThat(new String(jdbc.queryForObject("SELECT encrypted_response FROM mfa.idempotency_records WHERE operation='BeginTotpEnrollment'", byte[].class), java.nio.charset.StandardCharsets.ISO_8859_1))
                .doesNotContain(enrollment.getBase32Secret());
        time.set(time.get().plusSeconds(30));
        var challenge = auth().beginAuthenticationChallenge(begin("challenge", ATTEMPT));
        assertThat(challenge.getFactor()).isEqualTo(AuthenticationFactor.AUTHENTICATION_FACTOR_TOTP);
        assertThat(Validation.instant(challenge.getExpiresAt())).isEqualTo(time.get().plusSeconds(120));
        var verify = verify("proof", USER, ATTEMPT, challenge, proof(seed));
        var verified = auth().verifyAuthenticationChallenge(verify);
        assertThat(verified.getOutcome()).isEqualTo(AuthenticationVerificationOutcome.AUTHENTICATION_VERIFICATION_OUTCOME_VERIFIED);
        assertThat(verified.getUserId()).isEqualTo(USER); assertThat(verified.getAuthenticationAttemptId()).isEqualTo(ATTEMPT);
        assertThat(verified.getSatisfiedAssurancePolicy()).isEqualTo(MfaRegistry.POLICY);
        assertThat(verified.getValidUntil()).isEqualTo(challenge.getExpiresAt());
        assertThat(auth().verifyAuthenticationChallenge(verify)).isEqualTo(verified);
        assertThat(auth().verifyAuthenticationChallenge(verify.toBuilder().setIdempotencyKey("another-proof").build()).getOutcome())
                .isEqualTo(AuthenticationVerificationOutcome.AUTHENTICATION_VERIFICATION_OUTCOME_ALREADY_USED);
        org.mockito.Mockito.verify(identities, atLeastOnce()).requireUser(UUID.fromString(USER), true);
    }
    @Test void rejectsCrossUserAttemptAndIdempotencyPayloadChangesWithoutConsumingProof() {
        byte[] seed = enroll(); var challenge = auth().beginAuthenticationChallenge(begin("bind", ATTEMPT));
        failure(() -> auth().verifyAuthenticationChallenge(verify("wrong-user", OTHER, ATTEMPT, challenge, proof(seed))), Status.Code.PERMISSION_DENIED);
        failure(() -> auth().verifyAuthenticationChallenge(verify("wrong-attempt", USER, OTHER, challenge, proof(seed))), Status.Code.PERMISSION_DENIED);
        var valid = verify("correct", USER, ATTEMPT, challenge, proof(seed));
        assertThat(auth().verifyAuthenticationChallenge(valid).getOutcome()).isEqualTo(AuthenticationVerificationOutcome.AUTHENTICATION_VERIFICATION_OUTCOME_VERIFIED);
        failure(() -> auth().verifyAuthenticationChallenge(valid.toBuilder().setProof("000000").build()), Status.Code.ALREADY_EXISTS);
        failure(() -> admin().beginTotpEnrollment(enrollment("begin", USER).toBuilder().setUserId(OTHER).build()), Status.Code.ALREADY_EXISTS);
    }
    @Test void consumedStepCannotBeReusedAcrossAuthenticationChallenges() {
        byte[] seed = enroll(); var first = auth().beginAuthenticationChallenge(begin("first", ATTEMPT));
        assertThat(auth().verifyAuthenticationChallenge(verify("first-proof", USER, ATTEMPT, first, proof(seed))).getOutcome())
                .isEqualTo(AuthenticationVerificationOutcome.AUTHENTICATION_VERIFICATION_OUTCOME_VERIFIED);
        var second = auth().beginAuthenticationChallenge(begin("second", OTHER));
        assertThat(auth().verifyAuthenticationChallenge(verify("replay", USER, OTHER, second, proof(seed))).getOutcome())
                .isEqualTo(AuthenticationVerificationOutcome.AUTHENTICATION_VERIFICATION_OUTCOME_INVALID_PROOF);
        time.set(time.get().plusSeconds(30));
        assertThat(auth().verifyAuthenticationChallenge(verify("next", USER, OTHER, second, proof(seed))).getOutcome())
                .isEqualTo(AuthenticationVerificationOutcome.AUTHENTICATION_VERIFICATION_OUTCOME_VERIFIED);
    }
    @Test void expiryAndAttemptLimitsCommitAndPreventRetryWithNewKeys() {
        byte[] seed = enroll(); var challenge = auth().beginAuthenticationChallenge(begin("limit", ATTEMPT));
        String bad = invalid(seed);
        for (int i = 0; i < 5; i++) {
            var outcome = auth().verifyAuthenticationChallenge(verify("invalid-" + i, USER, ATTEMPT, challenge, bad)).getOutcome();
            assertThat(outcome).isEqualTo(i == 4 ? AuthenticationVerificationOutcome.AUTHENTICATION_VERIFICATION_OUTCOME_ATTEMPTS_EXHAUSTED
                    : AuthenticationVerificationOutcome.AUTHENTICATION_VERIFICATION_OUTCOME_INVALID_PROOF);
        }
        assertThat(auth().verifyAuthenticationChallenge(verify("late-valid", USER, ATTEMPT, challenge, proof(seed))).getOutcome())
                .isEqualTo(AuthenticationVerificationOutcome.AUTHENTICATION_VERIFICATION_OUTCOME_ATTEMPTS_EXHAUSTED);
        assertThat(jdbc.queryForObject("SELECT attempts FROM mfa.challenges WHERE id=?::uuid", Integer.class, challenge.getChallengeId())).isEqualTo(5);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM mfa.audit_outbox WHERE payload::jsonb->>'action'='MFA_CHALLENGE_VERIFIED' AND payload::jsonb->>'outcome'='AUDIT_OUTCOME_DENIED'", Integer.class)).isEqualTo(6);
        assertThat(jdbc.queryForList("SELECT payload FROM mfa.audit_outbox", String.class)).allSatisfy(payload -> assertThat(payload).doesNotContain("\"proof\"", "base32Secret", "otpauthUri"));
        var expires = auth().beginAuthenticationChallenge(begin("expires", OTHER));
        time.set(Validation.instant(expires.getExpiresAt()));
        assertThat(auth().verifyAuthenticationChallenge(verify("at-expiry", USER, OTHER, expires, proof(seed))).getOutcome())
                .isEqualTo(AuthenticationVerificationOutcome.AUTHENTICATION_VERIFICATION_OUTCOME_EXPIRED);
    }
    @Test void failuresAcrossChallengesTriggerUserWideLockoutAndRecoverAfterTtl() {
        byte[] seed = enroll(); String bad = invalid(seed);
        for (String attempt : List.of(ATTEMPT, OTHER)) {
            var challenge = auth().beginAuthenticationChallenge(begin("fail-" + attempt, attempt));
            for (int i = 0; i < 5; i++) auth().verifyAuthenticationChallenge(verify("fail-" + attempt + i, USER, attempt, challenge, bad));
        }
        failure(() -> auth().beginAuthenticationChallenge(begin("locked", "01900000-0000-7000-8000-000000000099")), Status.Code.RESOURCE_EXHAUSTED);
        time.set(time.get().plusSeconds(300));
        var recovered = auth().beginAuthenticationChallenge(begin("unlocked", "01900000-0000-7000-8000-000000000099"));
        assertThat(auth().verifyAuthenticationChallenge(verify("recovered", USER, "01900000-0000-7000-8000-000000000099", recovered, proof(seed))).getOutcome())
                .isEqualTo(AuthenticationVerificationOutcome.AUTHENTICATION_VERIFICATION_OUTCOME_VERIFIED);
    }
    @Test void expiredAndExhaustedEnrollmentsDoNotCreateFactors() {
        var enrollment = admin().beginTotpEnrollment(enrollment("expiring", USER));
        time.set(Validation.instant(enrollment.getExpiresAt()));
        assertThat(admin().confirmTotpEnrollment(confirmation("expired", USER, enrollment, proof(decode(enrollment.getBase32Secret())))).getActive()).isFalse();
        var next = admin().beginTotpEnrollment(enrollment("restart", USER)); byte[] seed = decode(next.getBase32Secret());
        for (int i = 0; i < 5; i++) assertThat(admin().confirmTotpEnrollment(confirmation("bad" + i, USER, next, invalid(seed))).getActive()).isFalse();
        assertThat(admin().confirmTotpEnrollment(confirmation("valid-after-five", USER, next, proof(seed))).getActive()).isFalse();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM mfa.factors", Integer.class)).isZero();
    }
    @Test void concurrencySerializesIdenticalKeysAndGlobalStepConsumption() throws Exception {
        byte[] seed = enroll(); var first = auth().beginAuthenticationChallenge(begin("parallel", ATTEMPT));
        var same = verify("parallel-proof", USER, ATTEMPT, first, proof(seed));
        try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            var futures = new ArrayList<java.util.concurrent.Future<VerifyAuthenticationChallengeResponse>>();
            for (int i = 0; i < 10; i++) futures.add(executor.submit(() -> auth().verifyAuthenticationChallenge(same)));
            for (var future : futures) assertThat(future.get(10, TimeUnit.SECONDS).getOutcome())
                    .isEqualTo(AuthenticationVerificationOutcome.AUTHENTICATION_VERIFICATION_OUTCOME_VERIFIED);
        }
        assertThat(jdbc.queryForObject("SELECT count(*) FROM mfa.audit_events WHERE operation='VERIFY_CHALLENGE'", Integer.class)).isEqualTo(1);
        time.set(time.get().plusSeconds(30));
        var second = auth().beginAuthenticationChallenge(begin("two", OTHER));
        var third = auth().beginAuthenticationChallenge(begin("three", "01900000-0000-7000-8000-000000000099"));
        try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            var a = executor.submit(() -> auth().verifyAuthenticationChallenge(verify("two-proof", USER, OTHER, second, proof(seed))));
            var b = executor.submit(() -> auth().verifyAuthenticationChallenge(verify("three-proof", USER, "01900000-0000-7000-8000-000000000099", third, proof(seed))));
            assertThat(List.of(a.get(10, TimeUnit.SECONDS).getOutcome(), b.get(10, TimeUnit.SECONDS).getOutcome()))
                    .containsExactlyInAnyOrder(AuthenticationVerificationOutcome.AUTHENTICATION_VERIFICATION_OUTCOME_VERIFIED,
                            AuthenticationVerificationOutcome.AUTHENTICATION_VERIFICATION_OUTCOME_INVALID_PROOF);
        }
    }
    @Test void mTlsMethodPermissionsDoNotTrustCallerHeadersOrAllowRoleCrossover() throws Exception {
        failure(() -> FactorAdministrationServiceGrpc.newBlockingStub(authChannel).beginTotpEnrollment(enrollment("forbidden", USER)), Status.Code.PERMISSION_DENIED);
        failure(() -> AuthenticationChallengeServiceGrpc.newBlockingStub(adminChannel).beginAuthenticationChallenge(begin("forbidden", ATTEMPT)), Status.Code.PERMISSION_DENIED);
        var denied = channel(tls.denied);
        try { failure(() -> FactorAdministrationServiceGrpc.newBlockingStub(denied).beginTotpEnrollment(enrollment("denied", USER)), Status.Code.PERMISSION_DENIED); }
        finally { close(denied); }
        assertThat(jdbc.queryForObject("SELECT count(*) FROM mfa.audit_outbox WHERE payload::jsonb->>'outcome'='AUDIT_OUTCOME_DENIED'", Integer.class)).isEqualTo(3);
        assertThat(jdbc.queryForList("SELECT payload FROM mfa.audit_outbox", String.class))
                .allSatisfy(payload -> assertThat(payload).contains("AUDIT_ACTOR_TYPE_WORKLOAD", "PERMISSION_DENIED"));
        var noCertificate = NettyChannelBuilder.forAddress("localhost", server.getPort())
                .sslContext(GrpcSslContexts.forClient().trustManager(tls.caCertificate.toFile()).build()).build();
        try { assertThatThrownBy(() -> FactorAdministrationServiceGrpc.newBlockingStub(noCertificate).withDeadlineAfter(3, TimeUnit.SECONDS)
                .beginTotpEnrollment(enrollment("no-cert", USER))).isInstanceOf(StatusRuntimeException.class); }
        finally { close(noCertificate); }
        assertThatThrownBy(() -> new WorkloadPermissions(java.util.Set.of(AUTH), java.util.Set.of(), java.util.Set.of(AUTH))).isInstanceOf(IllegalArgumentException.class);
    }
    @Test void unsupportedPoliciesInactiveUsersAndDirectoryOutagesFailClosed() {
        failure(() -> auth().beginAuthenticationChallenge(begin("not-enrolled", ATTEMPT)), Status.Code.FAILED_PRECONDITION);
        failure(() -> auth().beginAuthenticationChallenge(begin("unknown", ATTEMPT).toBuilder().setRequiredAssurancePolicy("sms").build()), Status.Code.FAILED_PRECONDITION);
        failure(() -> auth().beginAuthenticationChallenge(begin("over-long", ATTEMPT).toBuilder().setAttemptExpiresAt(Validation.timestamp(time.get().plusSeconds(601))).build()), Status.Code.INVALID_ARGUMENT);
        doThrow(Validation.failure(Status.FAILED_PRECONDITION, "IDENTITY_INACTIVE")).when(identities).requireUser(UUID.fromString(USER), false);
        failure(() -> admin().beginTotpEnrollment(enrollment("blocked", USER)), Status.Code.FAILED_PRECONDITION);
        doThrow(Validation.failure(Status.UNAVAILABLE, "AUTH_UNAVAILABLE")).when(identities).requireUser(UUID.fromString(OTHER), false);
        failure(() -> admin().beginTotpEnrollment(enrollment("outage", OTHER)), Status.Code.UNAVAILABLE);
    }
    private SigningConfirmationServiceGrpc.SigningConfirmationServiceBlockingStub signing() { return SigningConfirmationServiceGrpc.newBlockingStub(signingChannel).withDeadlineAfter(5, TimeUnit.SECONDS); }
    private ConfirmSigningRequest confirm(String key, String code) {
        return ConfirmSigningRequest.newBuilder().setIdempotencyKey(key).setUserId(USER).setClientId(OTHER).setSessionId("7a1c2d3e-4f50-4a61-8b72-9c83ad94be05")
                .setGroupId("00000000-0000-4000-8000-000000000001").setSigningPayloadHash("a".repeat(64))
                .setSessionExpiresAt(Validation.timestamp(time.get().plusSeconds(3600))).setCode(code).build();
    }
    @Test void signingCodeIsReportedToTheMatrixAndWorksOnlyOnce() {
        byte[] seed = enroll(); var request = confirm("sign", proof(seed));
        var sent = org.mockito.ArgumentCaptor.forClass(ua.obs.mfa.matrixwire.RecordOtpVerificationRequest.class);
        when(matrix.recordOtpVerification(sent.capture())).thenThrow(Status.UNAVAILABLE.asRuntimeException())
                .thenReturn(ua.obs.mfa.matrixwire.SigningSession.getDefaultInstance());
        failure(() -> signing().confirmSigning(request), Status.Code.UNAVAILABLE);
        var confirmed = signing().confirmSigning(request);
        assertThat(confirmed.getOutcome()).isEqualTo(SigningConfirmationOutcome.SIGNING_CONFIRMATION_OUTCOME_CONFIRMED);
        assertThat(signing().confirmSigning(request)).isEqualTo(confirmed);
        assertThat(sent.getAllValues()).hasSize(2).allSatisfy(value -> assertThat(value.getVerificationId()).isEqualTo(confirmed.getVerificationId()));
        assertThat(sent.getValue().getSigningPayloadHash()).isEqualTo("a".repeat(64));
        assertThat(Validation.instant(confirmed.getExpiresAt())).isEqualTo(time.get().plusSeconds(120));
        // The same code neither signs again nor logs in.
        assertThat(signing().confirmSigning(confirm("again", proof(seed))).getOutcome()).isEqualTo(SigningConfirmationOutcome.SIGNING_CONFIRMATION_OUTCOME_INVALID_CODE);
        var challenge = auth().beginAuthenticationChallenge(begin("login", ATTEMPT));
        assertThat(auth().verifyAuthenticationChallenge(verify("login-proof", USER, ATTEMPT, challenge, proof(seed))).getOutcome())
                .isEqualTo(AuthenticationVerificationOutcome.AUTHENTICATION_VERIFICATION_OUTCOME_INVALID_PROOF);
        assertThat(jdbc.queryForList("SELECT payload FROM mfa.audit_outbox", String.class)).anySatisfy(payload -> assertThat(payload).contains("MFA_SIGNING_CONFIRMED"))
                .allSatisfy(payload -> assertThat(payload).doesNotContain("\"code\""));
    }
    @Test void oneCodeConfirmsSeveralSignaturesAndARefusedOneDoesNotStopTheRest() {
        byte[] seed = enroll();
        var request = ConfirmSigningsRequest.newBuilder().setIdempotencyKey("batch").setUserId(USER).setClientId(OTHER).setCode(proof(seed));
        for (String hash : List.of("a", "b", "c")) request.addSignatures(SigningBinding.newBuilder().setSessionId("7a1c2d3e-4f50-4a61-8b72-9c83ad94be05").setGroupId("00000000-0000-4000-8000-000000000001")
                .setSigningPayloadHash(hash.repeat(64)).setSessionExpiresAt(Validation.timestamp(time.get().plusSeconds(3600))));
        when(matrix.recordOtpVerification(any())).thenAnswer(call -> {
            if (((ua.obs.mfa.matrixwire.RecordOtpVerificationRequest) call.getArgument(0)).getSigningPayloadHash().startsWith("b")) throw Status.ABORTED.withDescription("GROUP_COMPLETED").asRuntimeException();
            return ua.obs.mfa.matrixwire.SigningSession.getDefaultInstance();
        });
        var confirmed = signing().confirmSignings(request.build());
        assertThat(confirmed.getOutcome()).isEqualTo(SigningConfirmationOutcome.SIGNING_CONFIRMATION_OUTCOME_CONFIRMED);
        assertThat(confirmed.getConfirmationsList()).extracting(SigningConfirmation::getRefused).containsExactly(false, true, false);
        assertThat(signing().confirmSignings(request.build())).isEqualTo(confirmed);
        org.mockito.Mockito.verify(matrix, times(4)).recordOtpVerification(any());
        assertThat(signing().confirmSignings(request.clone().setIdempotencyKey("reuse").build()).getOutcome()).isEqualTo(SigningConfirmationOutcome.SIGNING_CONFIRMATION_OUTCOME_INVALID_CODE);
        failure(() -> signing().confirmSignings(request.clone().setIdempotencyKey("double").addSignatures(request.getSignatures(0)).build()), Status.Code.INVALID_ARGUMENT);
        failure(() -> signing().confirmSignings(request.clone().setIdempotencyKey("none").clearSignatures().build()), Status.Code.INVALID_ARGUMENT);
        failure(() -> SigningConfirmationServiceGrpc.newBlockingStub(authChannel).confirmSignings(request.build()), Status.Code.PERMISSION_DENIED);
    }
    @Test void loginCodeCannotSignAndWrongSigningCodesLockTheFactor() {
        byte[] seed = enroll(); var challenge = auth().beginAuthenticationChallenge(begin("login", ATTEMPT));
        auth().verifyAuthenticationChallenge(verify("login-proof", USER, ATTEMPT, challenge, proof(seed)));
        assertThat(signing().confirmSigning(confirm("login-code", proof(seed))).getOutcome()).isEqualTo(SigningConfirmationOutcome.SIGNING_CONFIRMATION_OUTCOME_INVALID_CODE);
        for (int i = 2; i <= 10; i++) assertThat(signing().confirmSigning(confirm("bad" + i, invalid(seed))).getOutcome())
                .isEqualTo(i == 10 ? SigningConfirmationOutcome.SIGNING_CONFIRMATION_OUTCOME_LOCKED : SigningConfirmationOutcome.SIGNING_CONFIRMATION_OUTCOME_INVALID_CODE);
        time.set(time.get().plusSeconds(30));
        assertThat(signing().confirmSigning(confirm("locked", proof(seed))).getOutcome()).isEqualTo(SigningConfirmationOutcome.SIGNING_CONFIRMATION_OUTCOME_LOCKED);
        verifyNoInteractions(ignoreStubs(matrix));
        time.set(time.get().plusSeconds(300));
        assertThat(signing().confirmSigning(confirm("recovered", proof(seed))).getOutcome()).isEqualTo(SigningConfirmationOutcome.SIGNING_CONFIRMATION_OUTCOME_CONFIRMED);
    }
    @Test void signingRequiresItsOwnWorkloadAndAFactorAndReportsRefusals() {
        failure(() -> signing().confirmSigning(confirm("no-factor", "123456")), Status.Code.FAILED_PRECONDITION);
        failure(() -> SigningConfirmationServiceGrpc.newBlockingStub(authChannel).confirmSigning(confirm("auth", "123456")), Status.Code.PERMISSION_DENIED);
        failure(() -> AuthenticationChallengeServiceGrpc.newBlockingStub(signingChannel).beginAuthenticationChallenge(begin("x", ATTEMPT)), Status.Code.PERMISSION_DENIED);
        byte[] seed = enroll();
        when(matrix.recordOtpVerification(any())).thenThrow(Status.ABORTED.withDescription("GROUP_COMPLETED").asRuntimeException());
        failure(() -> signing().confirmSigning(confirm("late", proof(seed))), Status.Code.FAILED_PRECONDITION);
    }
    private byte[] enroll() {
        var enrollment = admin().beginTotpEnrollment(enrollment("begin", USER)); byte[] seed = decode(enrollment.getBase32Secret());
        assertThat(admin().confirmTotpEnrollment(confirmation("confirm", USER, enrollment, proof(seed))).getActive()).isTrue();
        time.set(time.get().plusSeconds(30)); return seed;
    }
    private BeginTotpEnrollmentRequest enrollment(String key, String user) { return BeginTotpEnrollmentRequest.newBuilder().setIdempotencyKey(key).setUserId(user).setAccountName("user").build(); }
    private ConfirmTotpEnrollmentRequest confirmation(String key, String user, BeginTotpEnrollmentResponse e, String proof) { return ConfirmTotpEnrollmentRequest.newBuilder().setIdempotencyKey(key).setUserId(user).setEnrollmentId(e.getEnrollmentId()).setProof(proof).build(); }
    private BeginAuthenticationChallengeRequest begin(String key, String attempt) { return BeginAuthenticationChallengeRequest.newBuilder().setIdempotencyKey(key).setUserId(USER).setAuthenticationAttemptId(attempt).setRequiredAssurancePolicy(MfaRegistry.POLICY).setAttemptExpiresAt(Validation.timestamp(time.get().plusSeconds(300))).build(); }
    private VerifyAuthenticationChallengeRequest verify(String key, String user, String attempt, BeginAuthenticationChallengeResponse challenge, String proof) { return VerifyAuthenticationChallengeRequest.newBuilder().setIdempotencyKey(key).setUserId(user).setAuthenticationAttemptId(attempt).setChallengeId(challenge.getChallengeId()).setProof(proof).build(); }
    private String proof(byte[] seed) { return Totp.code(seed, time.get().getEpochSecond() / 30); }
    private String invalid(byte[] seed) { String bad = "000000"; while (Totp.matchedStep(seed, bad, time.get(), -1) >= 0) bad = String.format("%06d", Integer.parseInt(bad) + 1); return bad; }
    private FactorAdministrationServiceGrpc.FactorAdministrationServiceBlockingStub admin() { return FactorAdministrationServiceGrpc.newBlockingStub(adminChannel).withDeadlineAfter(5, TimeUnit.SECONDS); }
    private AuthenticationChallengeServiceGrpc.AuthenticationChallengeServiceBlockingStub auth() { return AuthenticationChallengeServiceGrpc.newBlockingStub(authChannel).withDeadlineAfter(5, TimeUnit.SECONDS); }
    private ManagedChannel channel(TlsTestMaterial.Leaf leaf) throws Exception { return NettyChannelBuilder.forAddress("localhost", server.getPort()).sslContext(GrpcSslContexts.forClient().trustManager(tls.caCertificate.toFile()).keyManager(leaf.certificate().toFile(), leaf.key().toFile()).build()).build(); }
    private static void close(ManagedChannel channel) throws Exception { if (channel != null) channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS); }
    private static void failure(Runnable action, Status.Code expected) { assertThatThrownBy(action::run).isInstanceOfSatisfying(StatusRuntimeException.class, ex -> assertThat(ex.getStatus().getCode()).isEqualTo(expected)); }
    private static byte[] decode(String encoded) {
        var out = new java.io.ByteArrayOutputStream(); int buffer = 0, bits = 0;
        for (char c : encoded.toCharArray()) { buffer = (buffer << 5) | "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c); bits += 5;
            if (bits >= 8) { bits -= 8; out.write((buffer >>> bits) & 255); } }
        return out.toByteArray();
    }
}
