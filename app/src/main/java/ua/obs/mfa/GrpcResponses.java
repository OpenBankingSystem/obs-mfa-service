package ua.obs.mfa;

import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.stub.StreamObserver;
import java.util.function.Supplier;

final class GrpcResponses {
    static <T> void complete(StreamObserver<T> observer, Supplier<T> action) {
        try { observer.onNext(action.get()); observer.onCompleted(); }
        catch (StatusRuntimeException ex) { observer.onError(ex); }
        catch (org.springframework.dao.DataAccessException ex) { observer.onError(Validation.failure(Status.UNAVAILABLE, "MFA_STORAGE_UNAVAILABLE")); }
        catch (RuntimeException ex) { observer.onError(Validation.failure(Status.INTERNAL, "MFA_FAILED")); }
    }
    static String caller() {
        String caller = WorkloadAuthorizationInterceptor.CALLER.get();
        if (caller == null) throw Validation.failure(Status.UNAUTHENTICATED, "WORKLOAD_REQUIRED");
        return caller;
    }
}
