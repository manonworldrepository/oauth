package io.github.manonworldrepository.iamrisk.core;

import io.github.manonworldrepository.iamrisk.core.RiskDecision.Threat;
import java.util.Collections;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;

public final class RiskRemediationPlanner {

    private final Map<Threat, RiskRemediationStrategy> strategies;

    public RiskRemediationPlanner(List<RiskRemediationStrategy> strategies) {
        EnumMap<Threat, RiskRemediationStrategy> byThreat = new EnumMap<>(Threat.class);
        for (RiskRemediationStrategy strategy : Objects.requireNonNull(strategies, "strategies")) {
            Objects.requireNonNull(strategy, "strategy");
            if (byThreat.putIfAbsent(Objects.requireNonNull(strategy.threat(), "strategy threat"), strategy) != null) {
                throw new IllegalArgumentException("Multiple remediation strategies registered for " + strategy.threat());
            }
        }
        EnumSet<Threat> missing = EnumSet.allOf(Threat.class);
        missing.removeAll(byThreat.keySet());
        if (!missing.isEmpty()) {
            throw new IllegalArgumentException("Missing remediation strategies for threats: " + missing);
        }
        this.strategies = Collections.unmodifiableMap(byThreat);
    }

    public List<Remediation> plan(RiskDecision decision) {
        Objects.requireNonNull(decision, "decision");
        return decision.findings().stream()
                .map(finding -> new Remediation(finding.threat(), strategies.get(finding.threat()).action()))
                .distinct()
                .toList();
    }

    public static RiskRemediationPlanner defaults() {
        return new RiskRemediationPlanner(List.of(
                strategy(Threat.CREDENTIAL_STUFFING, Action.BLOCK_SOURCE_ON_PROTECTED_APIS_WITHOUT_ACCOUNT_LOCKOUT),
                strategy(Threat.SESSION_HIJACKING, Action.REQUIRE_MFA_FOR_SUSPICIOUS_SESSION),
                strategy(Threat.NHI_RUNAWAY, Action.DENY_RUNAWAY_WORKLOAD_REQUESTS),
                strategy(Threat.PRIVILEGE_ESCALATION, Action.DENY_PRIVILEGED_REQUEST_PENDING_HUMAN_REVIEW),
                strategy(Threat.MFA_FATIGUE, Action.REQUIRE_ALTERNATE_FACTOR)));
    }

    private static RiskRemediationStrategy strategy(Threat threat, Action action) {
        return new RiskRemediationStrategy() {
            @Override
            public Threat threat() {
                return threat;
            }

            @Override
            public Action action() {
                return action;
            }
        };
    }

    public record Remediation(Threat threat, Action action) {}

    public enum Action {
        BLOCK_SOURCE_ON_PROTECTED_APIS_WITHOUT_ACCOUNT_LOCKOUT,
        REQUIRE_MFA_FOR_SUSPICIOUS_SESSION,
        DENY_RUNAWAY_WORKLOAD_REQUESTS,
        DENY_PRIVILEGED_REQUEST_PENDING_HUMAN_REVIEW,
        REQUIRE_ALTERNATE_FACTOR
    }
}