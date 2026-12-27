package ua.obs.mfa;

import static org.assertj.core.api.Assertions.*;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.inprocess.InProcessChannelBuilder;
import io.grpc.inprocess.InProcessServerBuilder;
import io.grpc.stub.StreamObserver;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import ua.obs.auth.api.v1.*;

class GrpcIdentityDirectoryTest {
    @Test void validatesIdentityEchoStatusAndFailsClosedOnUnavailableAuth() throws Exception {
        UUID user = UUID.fromString("01900000-0000-7000-8000-000000000001");
        var response = new AtomicReference<>(GetIdentityStatusResponse.newBuilder().setUserId(user.toString()).setStatus(IdentityStatus.IDENTITY_STATUS_PENDING_ACTIVATION).build());
        var error = new AtomicReference<Status>();
        String name = InProcessServerBuilder.generateName();
        var server = InProcessServerBuilder.forName(name).directExecutor().addService(new CustomerIdentityServiceGrpc.CustomerIdentityServiceImplBase() {
            @Override public void getIdentityStatus(GetIdentityStatusRequest request, StreamObserver<GetIdentityStatusResponse> observer) {
                if (error.get() != null) observer.onError(error.get().asRuntimeException());
                else { observer.onNext(response.get()); observer.onCompleted(); }
            }
        }).build().start();
        var channel = InProcessChannelBuilder.forName(name).directExecutor().build();
        try {
            var directory = new GrpcIdentityDirectory(CustomerIdentityServiceGrpc.newBlockingStub(channel));
            directory.requireUser(user, false);
            failure(() -> directory.requireUser(user, true), Status.Code.FAILED_PRECONDITION);
            response.set(response.get().toBuilder().setStatus(IdentityStatus.IDENTITY_STATUS_ACTIVE).build());
            directory.requireUser(user, true);
            response.set(response.get().toBuilder().setUserId("01900000-0000-7000-8000-000000000002").build());
            failure(() -> directory.requireUser(user, false), Status.Code.UNAVAILABLE);
            response.set(response.get().toBuilder().setUserId(user.toString()).setStatusValue(1000).build());
            failure(() -> directory.requireUser(user, false), Status.Code.UNAVAILABLE);
            response.set(response.get().toBuilder().setStatus(IdentityStatus.IDENTITY_STATUS_BLOCKED).build());
            failure(() -> directory.requireUser(user, false), Status.Code.FAILED_PRECONDITION);
            error.set(Status.NOT_FOUND); failure(() -> directory.requireUser(user, false), Status.Code.NOT_FOUND);
            error.set(Status.UNAVAILABLE); failure(() -> directory.requireUser(user, false), Status.Code.UNAVAILABLE);
        } finally { channel.shutdownNow(); server.shutdownNow(); }
    }
    private static void failure(Runnable action, Status.Code expected) { assertThatThrownBy(action::run).isInstanceOfSatisfying(StatusRuntimeException.class, ex -> assertThat(ex.getStatus().getCode()).isEqualTo(expected)); }
}
