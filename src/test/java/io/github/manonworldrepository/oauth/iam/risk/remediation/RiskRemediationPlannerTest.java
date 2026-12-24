package io.github.manonworldrepository.oauth.iam.risk.remediation;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.github.manonworldrepository.oauth.iam.risk.IamRiskDecisionAgent;
import io.github.manonworldrepository.oauth.iam.risk.RiskDecision;
import io.github.manonworldrepository.oauth.iam.risk.RiskDecision.Finding;
import io.github.manonworldrepository.oauth.iam.risk.RiskDecision.Recommendation;
import io.github.manonworldrepository.oauth.iam.risk.RiskDecision.Threat;
import io.github.manonworldrepository.oauth.iam.risk.RiskSignals;
import io.github.manonworldrepository.oauth.iam.risk.remediation.credentialstuffing.CredentialStuffingRemediationStrategy;
import io.github.manonworldrepository.oauth.iam.risk.remediation.mfafatigue.MfaFatigueRemediationStrategy;
import io.github.manonworldrepository.oauth.iam.risk.remediation.nhi.NhiRunawayRemediationStrategy;
import io.github.manonworldrepository.oauth.iam.risk.remediation.privilegeescalation.PrivilegeEscalationRemediationStrategy;
import io.github.manonworldrepository.oauth.iam.risk.remediation.sessionhijacking.SessionHijackingRemediationStrategy;
import io.github.manonworldrepository.oauth.iam.security.StepUpAuthenticationPolicy;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;

class RiskRemediationPlannerTest {

    private final RiskRemediationPlanner planner = new RiskRemediationPlanner(strategies());

    @Test
    void plansDeterministicControlsForAllFiveThreats() {
        RiskDecision decision = new RiskDecision(
                0.97,
                true,
                List.of(
                        finding(Threat.CREDENTIAL_STUFFING, Recommendation.RATE_LIMIT_SOURCE_AND_SUPPRESS_ACCOUNT_LOCKOUT),
                        finding(Threat.SESSION_HIJACKING, Recommendation.STEP_UP_AND_REVIEW_SESSION),
                        finding(Threat.NHI_RUNAWAY, Recommendation.THROTTLE_CLIENT_AND_ALERT_OWNER),
                        finding(Threat.PRIVILEGE_ESCALATION, Recommendation.HOLD_PRIVILEGE_CHANGE_FOR_APPROVAL),
                        finding(Threat.MFA_FATIGUE, Recommendation.STOP_PUSHES_AND_USE_ALTERNATE_FACTOR)),
                "test-agent",
                "test-features");

        assertEquals(
                List.of(
                        new RiskRemediationPlanner.Remediation(
                                Threat.CREDENTIAL_STUFFING,
                                RiskRemediationPlanner.Action.BLOCK_SOURCE_ON_PROTECTED_APIS_WITHOUT_ACCOUNT_LOCKOUT),
                        new RiskRemediationPlanner.Remediation(
                                Threat.SESSION_HIJACKING,
                                RiskRemediationPlanner.Action.REQUIRE_MFA_FOR_SUSPICIOUS_SESSION),
                        new RiskRemediationPlanner.Remediation(
                                Threat.NHI_RUNAWAY,
                                RiskRemediationPlanner.Action.DENY_RUNAWAY_WORKLOAD_REQUESTS),
                        new RiskRemediationPlanner.Remediation(
                                Threat.PRIVILEGE_ESCALATION,
                                RiskRemediationPlanner.Action.DENY_PRIVILEGED_REQUEST_PENDING_HUMAN_REVIEW),
                        new RiskRemediationPlanner.Remediation(
                                Threat.MFA_FATIGUE,
                                RiskRemediationPlanner.Action.REQUIRE_ALTERNATE_FACTOR)),
                planner.plan(decision));
    }

    @Test
    void returnsNoRemediationForBaseline() {
        assertEquals(List.of(), planner.plan(new IamRiskDecisionAgent((authentication, request) -> RiskSignals.baseline())
                .evaluate(RiskSignals.baseline())));
    }

    @Test
    void requiresExactlyOneStrategyForEveryThreat() {
        assertThrows(IllegalArgumentException.class,
                () -> new RiskRemediationPlanner(List.of(new CredentialStuffingRemediationStrategy())));
        assertThrows(IllegalArgumentException.class,
                () -> new RiskRemediationPlanner(List.of(
                        new CredentialStuffingRemediationStrategy(),
                        new CredentialStuffingRemediationStrategy(),
                        new SessionHijackingRemediationStrategy(stepUpPolicy()),
                        new NhiRunawayRemediationStrategy(),
                        new PrivilegeEscalationRemediationStrategy(),
                        new MfaFatigueRemediationStrategy(stepUpPolicy()))));
    }

    private static List<RiskRemediationStrategy> strategies() {
        return List.of(
                new CredentialStuffingRemediationStrategy(),
                new SessionHijackingRemediationStrategy(stepUpPolicy()),
                new NhiRunawayRemediationStrategy(),
                new PrivilegeEscalationRemediationStrategy(),
                new MfaFatigueRemediationStrategy(stepUpPolicy()));
    }

    private static StepUpAuthenticationPolicy stepUpPolicy() {
        return new StepUpAuthenticationPolicy("gold", Duration.ofMinutes(5), Clock.systemUTC());
    }

    private static Finding finding(Threat threat, Recommendation recommendation) {
        return new Finding(threat, 0.9, recommendation, "test-reason");
    }
}