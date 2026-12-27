package ua.obs.mfa;

import com.google.protobuf.Timestamp;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import java.time.Instant;
import java.util.UUID;

final class Validation {
    static UUID uuid(String value) {
        try {
            UUID id = UUID.fromString(value);
            if (!id.toString().equals(value) || id.version() != 7 || id.variant() != 2) throw new IllegalArgumentException();
            return id;
        } catch (IllegalArgumentException ex) { throw failure(Status.INVALID_ARGUMENT, "INVALID_ID"); }
    }
    /** Session and group identifiers are owned by the signature matrix and may be of any UUID version. */
    static UUID reference(String value) {
        try {
            UUID id = UUID.fromString(value);
            if (!id.toString().equals(value) || id.variant() != 2) throw new IllegalArgumentException();
            return id;
        } catch (IllegalArgumentException ex) { throw failure(Status.INVALID_ARGUMENT, "INVALID_ID"); }
    }
    static String text(String value, int max) {
        if (value == null || value.isBlank() || value.length() > max || value.chars().anyMatch(Character::isISOControl))
            throw failure(Status.INVALID_ARGUMENT, "INVALID_TEXT");
        return value;
    }
    static String proof(String value) {
        if (!value.matches("[0-9]{6}")) throw failure(Status.INVALID_ARGUMENT, "INVALID_PROOF_FORMAT");
        return value;
    }
    static Instant instant(Timestamp ts) {
        if (ts.getSeconds() < -62135596800L || ts.getSeconds() > 253402300799L || ts.getNanos() < 0 || ts.getNanos() > 999999999)
            throw failure(Status.INVALID_ARGUMENT, "INVALID_TIMESTAMP");
        return Instant.ofEpochSecond(ts.getSeconds(), ts.getNanos()).truncatedTo(java.time.temporal.ChronoUnit.MICROS);
    }
    static Timestamp timestamp(Instant time) { return Timestamp.newBuilder().setSeconds(time.getEpochSecond()).setNanos(time.getNano()).build(); }
    static StatusRuntimeException failure(Status code, String reason) { return GrpcErrors.failure(code, reason, reason); }
}
