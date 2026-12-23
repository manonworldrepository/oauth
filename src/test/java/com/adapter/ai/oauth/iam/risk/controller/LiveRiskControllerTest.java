package com.adapter.ai.oauth.iam.risk.controller;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.same;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.adapter.ai.oauth.iam.risk.IamRiskDecisionAgent;
import com.adapter.ai.oauth.iam.risk.IamRiskMetrics;
import com.adapter.ai.oauth.iam.risk.RiskAdvisor;
import com.adapter.ai.oauth.iam.risk.RiskAdvisory;
import com.adapter.ai.oauth.iam.risk.RiskDecision;
import com.adapter.ai.oauth.iam.risk.RiskDecision.Finding;
import com.adapter.ai.oauth.iam.risk.RiskDecision.Recommendation;
import com.adapter.ai.oauth.iam.risk.RiskDecision.Threat;
import com.adapter.ai.oauth.iam.risk.RiskSignals;
import com.adapter.ai.oauth.iam.risk.RiskSignalsProvider;
import com.adapter.ai.oauth.iam.risk.RiskTelemetryEventService;
import com.adapter.ai.oauth.iam.risk.remediation.RiskRemediationPlanner;
import com.adapter.ai.oauth.iam.risk.remediation.credentialstuffing.CredentialStuffingRemediationStrategy;
import com.adapter.ai.oauth.iam.risk.remediation.mfafatigue.MfaFatigueRemediationStrategy;
import com.adapter.ai.oauth.iam.risk.remediation.nhi.NhiRunawayRemediationStrategy;
import com.adapter.ai.oauth.iam.risk.remediation.privilegeescalation.PrivilegeEscalationRemediationStrategy;
import com.adapter.ai.oauth.iam.risk.remediation.sessionhijacking.SessionHijackingRemediationStrategy;
import com.adapter.ai.oauth.iam.security.StepUpAuthenticationPolicy;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import jakarta.servlet.http.HttpServletRequest;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;

class LiveRiskControllerTest {

    private final RiskTelemetryEventService eventService = mock(RiskTelemetryEventService.class);
    private final RiskSignalsProvider signalsProvider = mock(RiskSignalsProvider.class);
    private final IamRiskDecisionAgent decisionAgent = mock(IamRiskDecisionAgent.class);
    private final RiskAdvisor riskAdvisor = mock(RiskAdvisor.class);
    private final StepUpAuthenticationPolicy stepUpPolicy =
            new StepUpAuthenticationPolicy("gold", java.time.Duration.ofMinutes(5), java.time.Clock.systemUTC());
    private final RiskRemediationPlanner remediationPlanner = new RiskRemediationPlanner(List.of(
            new CredentialStuffingRemediationStrategy(),
            new SessionHijackingRemediationStrategy(stepUpPolicy),
            new NhiRunawayRemediationStrategy(),
            new PrivilegeEscalationRemediationStrategy(),
            new MfaFatigueRemediationStrategy(stepUpPolicy)));
    private final SimpleMeterRegistry meterRegistry = new SimpleMeterRegistry();
    private final LiveRiskController controller = new LiveRiskController(
            eventService,
            signalsProvider,
            decisionAgent,
            riskAdvisor,
            remediationPlanner,
            new IamRiskMetrics(meterRegistry));

    @Test
    void aiRecommendationCannotCancelDeterministicRemediation() {
        Authentication authentication = UsernamePasswordAuthenticationToken.authenticated("alice", "n/a", List.of());
        HttpServletRequest request = mock(HttpServletRequest.class);
        RiskSignals signals = RiskSignals.baseline();
        RiskDecision decision = decisionFor(Threat.MFA_FATIGUE, Recommendation.STOP_PUSHES_AND_USE_ALTERNATE_FACTOR);
        when(signalsProvider.getSignals(authentication, request)).thenReturn(signals);
        when(decisionAgent.evaluate(signals)).thenReturn(decision);
        when(riskAdvisor.advise(signals, decision))
                .thenReturn(new RiskAdvisory("No action needed", "MONITOR"));

        LiveRiskController.RiskAdvisoryResponse response = controller.advisory(authentication, request);

        assertEquals("MONITOR", response.aiAdvisory().recommendation());
        assertEquals(RiskRemediationPlanner.Action.REQUIRE_ALTERNATE_FACTOR,
                response.deterministicRemediations().getFirst().action());
    }

    @Test
    void aiProviderOutageDoesNotRemoveTheDeterministicRemediationPlan() {
        Authentication authentication = UsernamePasswordAuthenticationToken.authenticated("alice", "n/a", List.of());
        HttpServletRequest request = mock(HttpServletRequest.class);
        RiskSignals signals = RiskSignals.baseline();
        RiskDecision decision = decisionFor(
                Threat.SESSION_HIJACKING,
                Recommendation.STEP_UP_AND_REVIEW_SESSION);
        when(signalsProvider.getSignals(authentication, request)).thenReturn(signals);
        when(decisionAgent.evaluate(signals)).thenReturn(decision);
        when(riskAdvisor.advise(same(signals), same(decision)))
                .thenThrow(new IllegalStateException("model unavailable"));

        LiveRiskController.RiskAdvisoryResponse response = controller.advisory(authentication, request);

        assertEquals("unavailable", response.aiStatus());
        assertNotNull(response.deterministicRemediations());
        assertEquals(RiskRemediationPlanner.Action.REQUIRE_MFA_FOR_SUSPICIOUS_SESSION,
                response.deterministicRemediations().getFirst().action());
        verify(riskAdvisor).advise(signals, decision);
    }

    private static RiskDecision decisionFor(Threat threat, Recommendation recommendation) {
        return new RiskDecision(
                0.95,
                true,
                List.of(new Finding(threat, 0.95, recommendation, "test-reason")),
                "test-agent",
                "test-features");
    }
}