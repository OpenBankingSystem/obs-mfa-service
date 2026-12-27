package ua.obs.mfa;

import com.google.protobuf.Any;
import com.google.rpc.ErrorInfo;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.protobuf.StatusProto;

public final class GrpcErrors {
    private GrpcErrors() { }

    public static StatusRuntimeException failure(Status status, String reason, String message) {
        var details = ErrorInfo.newBuilder().setDomain("obs.mfa.v1").setReason(reason).build();
        return StatusProto.toStatusRuntimeException(com.google.rpc.Status.newBuilder()
                .setCode(status.getCode().value()).setMessage(message).addDetails(Any.pack(details)).build());
    }
}
