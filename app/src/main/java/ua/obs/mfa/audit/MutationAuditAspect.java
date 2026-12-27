package ua.obs.mfa.audit;

import org.aspectj.lang.ProceedingJoinPoint;
import org.aspectj.lang.annotation.Around;
import org.aspectj.lang.annotation.Aspect;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

/** Failure boundary outside transaction advice; successes are inserted at explicit mutation hooks. */
@Aspect
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 40)
public class MutationAuditAspect {
    private final AuditTrail trail;
    public MutationAuditAspect(AuditTrail trail) { this.trail = trail; }
    @Around("execution(* ua.obs.mfa.MfaRegistry.beginEnrollment(..)) || execution(* ua.obs.mfa.MfaRegistry.confirmEnrollment(..)) || execution(* ua.obs.mfa.MfaRegistry.beginChallenge(..)) || execution(* ua.obs.mfa.MfaRegistry.verifyChallenge(..)) || execution(* ua.obs.mfa.MfaRegistry.confirmSigning*(..))")
    public Object attempt(ProceedingJoinPoint join) throws Throwable {
        Object[] args = join.getArgs();
        String method = join.getSignature().getName();
        Spec spec = specification(method, args);
        try { return join.proceed(); }
        catch (RuntimeException error) {
            
            if (!(error instanceof org.springframework.transaction.TransactionSystemException)
                    && !(error instanceof org.springframework.transaction.HeuristicCompletionException)) record(spec, error);
            else AuditAttemptMarker.uncertainCompletion();
            throw error;
        }
    }
    private Spec specification(String method, Object[] args) {
        String action = switch (method) {
            case "beginEnrollment" -> "MFA_ENROLLMENT_STARTED";
            case "confirmEnrollment" -> "MFA_ENROLLED";
            case "beginChallenge" -> "MFA_CHALLENGE_CREATED";
            case "confirmSigning", "confirmSignings" -> "MFA_SIGNING_CONFIRMED";
            default -> "MFA_CHALLENGE_VERIFIED";
        };
        String resource = field(args[1], method.equals("verifyChallenge") ? "getChallengeId" : method.equals("confirmSigning") ? "getSessionId" : method.equals("confirmEnrollment") ? "getUserId" : "getEnrollmentId");
        return new Spec(caller(args[0]), action, method.equals("verifyChallenge") ? "UPDATE" : "CREATE",
                resource == null ? null : method.contains("Enrollment") ? "MFA_FACTOR" : method.equals("confirmSigning") ? "SIGNING_SESSION" : "MFA_CHALLENGE", resource);
    }
    private void record(Spec spec, RuntimeException error) {
        String reason = reason(error);
        AuditAttemptMarker.mark();
        try { trail.failure(spec.context(), spec.action(), spec.operation(), spec.type(), spec.id(), reason, denied(error)); }
        catch (RuntimeException auditError) { error.addSuppressed(auditError); }
    }
    private static String reason(Throwable error) {
        var status = io.grpc.protobuf.StatusProto.fromThrowable(error);
        if (status != null) for (var detail : status.getDetailsList()) {
            if (detail.is(com.google.rpc.ErrorInfo.class)) try {
                String reason = detail.unpack(com.google.rpc.ErrorInfo.class).getReason();
                if (reason.matches("[A-Z][A-Z0-9_]{1,63}")) return reason;
            } catch (com.google.protobuf.InvalidProtocolBufferException ignored) { }
        }
        for (String getter : new String[] {"reason", "code"}) try {
            var method = error.getClass().getDeclaredMethod(getter); method.setAccessible(true);
            Object value = method.invoke(error);
            if (value instanceof String code && code.matches("[A-Z][A-Z0-9_]{1,63}")) return code;
        } catch (ReflectiveOperationException ignored) { }
        String domainReason = switch (error.getClass().getSimpleName()) {
            case "LoginRejectedException" -> "AUTHENTICATION_REJECTED";
            case "AuthenticationRejectedException" -> "AUTHENTICATION_REQUIRED";
            case "EmployeeConflictException" -> "EMPLOYEE_CONFLICT";
            case "EmployeeNotFoundException" -> "EMPLOYEE_NOT_FOUND";
            case "ProvisioningConflict" -> "IDEMPOTENCY_CONFLICT";
            default -> null;
        };
        if (domainReason != null) return domainReason;
        if (error instanceof org.springframework.security.access.AccessDeniedException) return "ACCESS_DENIED";
        if (error instanceof IllegalArgumentException) return "INVALID_ARGUMENT";
        var grpc = io.grpc.Status.fromThrowable(error).getCode();
        if (grpc != io.grpc.Status.Code.UNKNOWN) return grpc.name();
        return "BUSINESS_OPERATION_FAILED";
    }
    private static boolean denied(Throwable error) {
        for (String getter : new String[] {"status", "statusCode"}) try {
            var method = error.getClass().getDeclaredMethod(getter); method.setAccessible(true);
            Object value = method.invoke(error);
            if (value instanceof Integer status) return status >= 400 && status < 500;
        } catch (ReflectiveOperationException ignored) { }

        if (error instanceof IllegalArgumentException || error instanceof org.springframework.security.access.AccessDeniedException) return true;
        String reason = reason(error);
        if (!reason.equals("BUSINESS_OPERATION_FAILED") && !reason.contains("UNAVAILABLE") && !reason.contains("INTERNAL")) return true;
        return switch (io.grpc.Status.fromThrowable(error).getCode()) {
            case UNAUTHENTICATED, PERMISSION_DENIED, INVALID_ARGUMENT, FAILED_PRECONDITION, ALREADY_EXISTS, NOT_FOUND, ABORTED, RESOURCE_EXHAUSTED -> true;
            default -> false;
        };
    }
    private static String field(Object value, String getter) {
        if (value == null) return null;
        try {
            Object result = value.getClass().getMethod(getter).invoke(value);
            if (getter.equals("getName")) {
                return result instanceof String name && name.matches("[A-Z][A-Z0-9_]{0,63}") ? name : null;
            }
            if (result instanceof java.util.UUID uuid) return uuid.toString();
            if (result instanceof String text) try {
                var uuid = java.util.UUID.fromString(text);
                return uuid.toString().equals(text) && uuid.variant() == 2 ? text : null;
            } catch (IllegalArgumentException invalid) { return null; }
            return null;
        } catch (ReflectiveOperationException ignored) { return null; }
    }
    private static String id(Object value) {
        String result = value == null ? null : value.toString();
        return result != null && result.matches("[A-Za-z0-9._:-]{1,128}") ? result : null;
    }
    private static AuditContext caller(Object value) {
        if (value instanceof String name && name.startsWith("spiffe://")) {
            try { return AuditContext.workload(name); } catch (IllegalArgumentException ignored) { }
        }
        return AuditContext.anonymous("API");
    }
    private record Spec(AuditContext context, String action, String operation, String type, String id) { }
}
