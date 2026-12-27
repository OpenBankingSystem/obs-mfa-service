package ua.obs.mfa;

import java.util.Set;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("mfa.workloads")
public record WorkloadPermissions(Set<String> authCallers, Set<String> administrators, Set<String> signingCallers) {
    public WorkloadPermissions {
        authCallers = authCallers == null ? Set.of() : Set.copyOf(authCallers);
        administrators = administrators == null ? Set.of() : Set.copyOf(administrators);
        signingCallers = signingCallers == null ? Set.of() : Set.copyOf(signingCallers);
        var all = java.util.stream.Stream.of(authCallers, administrators, signingCallers).flatMap(Set::stream).toList();
        if (Set.copyOf(all).size() != all.size())
            throw new IllegalArgumentException("Auth, enrollment administrator and signing identities must be disjoint");
        for (String id : all) {
            if (!id.startsWith("spiffe://") || id.length() > 512 || id.chars().anyMatch(Character::isWhitespace))
                throw new IllegalArgumentException("Exact SPIFFE workload identities required");
        }
    }
}
