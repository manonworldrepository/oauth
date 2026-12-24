package io.github.manonworldrepository.iamrisk.core;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.github.manonworldrepository.iamrisk.core.RiskDecision.Finding;
import io.github.manonworldrepository.iamrisk.core.RiskDecision.Recommendation;
import io.github.manonworldrepository.iamrisk.core.RiskDecision.Threat;
import java.util.List;
import org.junit.jupiter.api.Test;

class RiskRemediationPlannerTest {

    @Test
    void plansActionsForDetectedThreats() {
        RiskDecision decision = new IamRiskDecisionAgent().evaluate(new RiskSignals(
                10, 5, false, false, false, 0, false, 0, 0, 0, 0));

        assertEquals(List.of(new RiskRemediationPlanner.Remediation(Threat.CREDENTIAL_STUFFING,
                        RiskRemediationPlanner.Action.BLOCK_SOURCE_ON_PROTECTED_APIS_WITHOUT_ACCOUNT_LOCKOUT)),
                RiskRemediationPlanner.defaults().plan(decision));
    }

    @Test
    void deduplicatesActionsByThreat() {
        RiskDecision decision = new RiskDecision(0.95, true, List.of(
                new Finding(Threat.MFA_FATIGUE, 0.95, Recommendation.STOP_PUSHES_AND_USE_ALTERNATE_FACTOR, "first"),
                new Finding(Threat.MFA_FATIGUE, 0.90, Recommendation.STOP_PUSHES_AND_USE_ALTERNATE_FACTOR, "second")),
                "test", "v1");

        assertEquals(1, RiskRemediationPlanner.defaults().plan(decision).size());
    }
}