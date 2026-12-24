package io.github.manonworldrepository.iamrisk.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.manonworldrepository.iamrisk.core.RiskDecision.Threat;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

class IamRiskDecisionAgentTest {

    private final IamRiskDecisionAgent agent = new IamRiskDecisionAgent();

    @Test
    void evaluatesAllFiveThreatPatternsAndRequiresStepUp() {
        RiskSignals signals = new RiskSignals(12, 6, true, true, true, 55, true, 4, 1, 6, 4);

        RiskDecision decision = agent.evaluate(signals);

        assertEquals(0.97, decision.score());
        assertTrue(decision.stepUpRequired());
        assertEquals(Set.of(Threat.values()), decision.findings().stream()
                .map(RiskDecision.Finding::threat).collect(Collectors.toSet()));
    }

    @Test
    void baselineProducesNoFindingAndDoesNotRequireStepUp() {
        RiskDecision decision = agent.evaluate(RiskSignals.baseline());

        assertEquals(0.0, decision.score());
        assertTrue(decision.findings().isEmpty());
        assertFalse(decision.stepUpRequired());
    }
}