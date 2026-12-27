package ua.obs.mfa;

import io.grpc.stub.StreamObserver;
import org.springframework.stereotype.Component;
import ua.obs.mfa.api.v1.*;

@Component
public class AuthenticationChallengeEndpoint extends AuthenticationChallengeServiceGrpc.AuthenticationChallengeServiceImplBase {
    private final MfaRegistry registry;
    public AuthenticationChallengeEndpoint(MfaRegistry registry) { this.registry = registry; }
    @Override public void beginAuthenticationChallenge(BeginAuthenticationChallengeRequest request, StreamObserver<BeginAuthenticationChallengeResponse> observer) {
        GrpcResponses.complete(observer, () -> registry.beginChallenge(GrpcResponses.caller(), request));
    }
    @Override public void verifyAuthenticationChallenge(VerifyAuthenticationChallengeRequest request, StreamObserver<VerifyAuthenticationChallengeResponse> observer) {
        GrpcResponses.complete(observer, () -> registry.verifyChallenge(GrpcResponses.caller(), request));
    }
}
