package io.github.manonworldrepository.oauth.iam.risk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class OpenAiCompatibleRiskAdvisorTest {

    @Test
    void adaptsSdkAdvisoryAndKeepsItsRecommendationAllowlisted() {
        io.github.manonworldrepository.iamrisk.core.RiskAdvisor sdkAdvisor = (signals, decision) -> {
            assertEquals(12, signals.failedLoginsFromSource5m());
            assertTrue(decision.stepUpRequired());
            return new io.github.manonworldrepository.iamrisk.core.RiskAdvisory("Normal activity", "MONITOR");
        };
        OpenAiCompatibleRiskAdvisor advisor = new OpenAiCompatibleRiskAdvisor(sdkAdvisor);

        RiskAdvisory result = advisor.advise(
                new RiskSignals(12, 6, false, false, false, 0, false, 0, 0, 0, 0),
                new RiskDecision(0.92, true, java.util.List.of(), "test-agent", "test-features"));

        assertEquals("MONITOR", result.recommendation());
    }

    @Test
    void rejectsUnsupportedModelRecommendation() {
        io.github.manonworldrepository.iamrisk.core.RiskAdvisor sdkAdvisor = (signals, decision) ->
                new io.github.manonworldrepository.iamrisk.core.RiskAdvisory("Apply the change", "GRANT_ADMIN");
        OpenAiCompatibleRiskAdvisor advisor = new OpenAiCompatibleRiskAdvisor(sdkAdvisor);

        assertThrows(IllegalStateException.class, () -> advisor.advise(
                RiskSignals.baseline(),
                new RiskDecision(0, false, java.util.List.of(), "test-agent", "test-features")));
    }
}