package ua.obs.mfa;

import io.grpc.stub.StreamObserver;
import org.springframework.stereotype.Component;
import ua.obs.mfa.api.v1.*;

@Component
public class SigningConfirmationEndpoint extends SigningConfirmationServiceGrpc.SigningConfirmationServiceImplBase {
    private final MfaRegistry registry;
    private final SigningConfirmationReporter reporter;
    public SigningConfirmationEndpoint(MfaRegistry registry, SigningConfirmationReporter reporter) { this.registry = registry; this.reporter = reporter; }
    @Override public void confirmSigning(ConfirmSigningRequest request, StreamObserver<ConfirmSigningResponse> observer) {
        GrpcResponses.complete(observer, () -> {
            var response = registry.confirmSigning(GrpcResponses.caller(), request);
            if (response.getOutcome() == SigningConfirmationOutcome.SIGNING_CONFIRMATION_OUTCOME_CONFIRMED)
                reporter.report(java.util.UUID.fromString(response.getVerificationId()));
            return response;
        });
    }
    @Override public void confirmSignings(ConfirmSigningsRequest request, StreamObserver<ConfirmSigningsResponse> observer) {
        GrpcResponses.complete(observer, () -> {
            var response = registry.confirmSignings(GrpcResponses.caller(), request).toBuilder();
            for (var confirmation : response.getConfirmationsBuilderList()) {
                try { reporter.report(java.util.UUID.fromString(confirmation.getVerificationId())); }
                catch (io.grpc.StatusRuntimeException refused) {
                    // One finished session must not stop the rest; an unknown outcome is retried as a whole.
                    if (refused.getStatus().getCode() != io.grpc.Status.Code.FAILED_PRECONDITION) throw refused;
                    confirmation.setRefused(true);
                }
            }
            return response.build();
        });
    }
}
