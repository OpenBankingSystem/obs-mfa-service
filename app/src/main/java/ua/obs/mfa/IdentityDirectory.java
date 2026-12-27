package ua.obs.mfa;

import java.util.UUID;

public interface IdentityDirectory {
    void requireUser(UUID user, boolean activeOnly);
}
