package ua.obs.mfa;

import io.grpc.stub.StreamObserver;
import org.springframework.stereotype.Component;
import ua.obs.mfa.api.v1.*;

@Component
public class FactorAdministrationEndpoint extends FactorAdministrationServiceGrpc.FactorAdministrationServiceImplBase {
    private final MfaRegistry registry;
    public FactorAdministrationEndpoint(MfaRegistry registry) { this.registry = registry; }
    @Override public void beginTotpEnrollment(BeginTotpEnrollmentRequest request, StreamObserver<BeginTotpEnrollmentResponse> observer) {
        GrpcResponses.complete(observer, () -> registry.beginEnrollment(GrpcResponses.caller(), request));
    }
    @Override public void confirmTotpEnrollment(ConfirmTotpEnrollmentRequest request, StreamObserver<ConfirmTotpEnrollmentResponse> observer) {
        GrpcResponses.complete(observer, () -> registry.confirmEnrollment(GrpcResponses.caller(), request));
    }
}
