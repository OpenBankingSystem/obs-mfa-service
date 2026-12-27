package ua.obs.mfa;

import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import org.springframework.stereotype.Component;
import ua.obs.auth.api.v1.*;

@Component
public class GrpcIdentityDirectory implements IdentityDirectory {
    private final CustomerIdentityServiceGrpc.CustomerIdentityServiceBlockingStub identities;
    public GrpcIdentityDirectory(CustomerIdentityServiceGrpc.CustomerIdentityServiceBlockingStub identities) { this.identities = identities; }
    @Override public void requireUser(UUID user, boolean activeOnly) {
        GetIdentityStatusResponse result;
        try { result = identities.withDeadlineAfter(1500, TimeUnit.MILLISECONDS).getIdentityStatus(
                GetIdentityStatusRequest.newBuilder().setUserId(user.toString()).build()); }
        catch (StatusRuntimeException ex) {
            if (ex.getStatus().getCode() == Status.Code.NOT_FOUND) throw Validation.failure(Status.NOT_FOUND, "USER_NOT_FOUND");
            throw Validation.failure(Status.UNAVAILABLE, "AUTH_UNAVAILABLE");
        }
        if (!user.toString().equals(result.getUserId()) || result.getStatus() == IdentityStatus.UNRECOGNIZED
                || result.getStatus() == IdentityStatus.IDENTITY_STATUS_UNSPECIFIED)
            throw Validation.failure(Status.UNAVAILABLE, "INVALID_IDENTITY_RESPONSE");
        if (result.getStatus() != IdentityStatus.IDENTITY_STATUS_ACTIVE
                && (activeOnly || result.getStatus() != IdentityStatus.IDENTITY_STATUS_PENDING_ACTIVATION))
            throw Validation.failure(Status.FAILED_PRECONDITION, "IDENTITY_INACTIVE");
    }
}
