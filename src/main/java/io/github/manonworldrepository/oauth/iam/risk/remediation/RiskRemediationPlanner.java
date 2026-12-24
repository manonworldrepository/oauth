package io.github.manonworldrepository.oauth.iam.risk.remediation;

import io.github.manonworldrepository.oauth.iam.risk.RiskDecision;
import io.github.manonworldrepository.oauth.iam.risk.RiskDecision.Threat;
import java.util.Collections;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.springframework.stereotype.Component;

@Component
public class RiskRemediationPlanner {

    private final Map<Threat, RiskRemediationStrategy> strategies;

    public RiskRemediationPlanner(List<RiskRemediationStrategy> strategies) {
        EnumMap<Threat, RiskRemediationStrategy> strategiesByThreat = new EnumMap<>(Threat.class);
        for (RiskRemediationStrategy strategy : strategies) {
            Objects.requireNonNull(strategy, "strategy");
            RiskRemediationStrategy previous = strategiesByThreat.putIfAbsent(strategy.threat(), strategy);
            if (previous != null) {
                throw new IllegalArgumentException("Multiple remediation strategies registered for " + strategy.threat());
            }
        }

        EnumSet<Threat> missingStrategies = EnumSet.allOf(Threat.class);
        missingStrategies.removeAll(strategiesByThreat.keySet());
        if (!missingStrategies.isEmpty()) {
            throw new IllegalArgumentException("Missing remediation strategies for threats: " + missingStrategies);
        }
        this.strategies = Collections.unmodifiableMap(strategiesByThreat);
    }

    public List<Remediation> plan(RiskDecision decision) {
        return decision.findings().stream()
                .map(finding -> new Remediation(finding.threat(), actionFor(finding.threat())))
                .distinct()
                .toList();
    }

    private Action actionFor(Threat threat) {
        RiskRemediationStrategy strategy = strategies.get(threat);
        if (strategy == null) {
            throw new IllegalArgumentException("No remediation strategy registered for threat: " + threat);
        }
        return strategy.action();
    }

    public record Remediation(RiskDecision.Threat threat, Action action) {}

    public enum Action {
        BLOCK_SOURCE_ON_PROTECTED_APIS_WITHOUT_ACCOUNT_LOCKOUT,
        REQUIRE_MFA_FOR_SUSPICIOUS_SESSION,
        DENY_RUNAWAY_WORKLOAD_REQUESTS,
        DENY_PRIVILEGED_REQUEST_PENDING_HUMAN_REVIEW,
        REQUIRE_ALTERNATE_FACTOR
    }
}