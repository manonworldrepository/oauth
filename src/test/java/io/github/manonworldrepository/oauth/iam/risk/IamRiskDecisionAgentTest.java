package io.github.manonworldrepository.oauth.iam.risk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import io.github.manonworldrepository.oauth.iam.risk.RiskDecision.Recommendation;
import io.github.manonworldrepository.oauth.iam.risk.RiskDecision.Threat;
import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;

class IamRiskDecisionAgentTest {

    private final RiskSignalsProvider signalsProvider = mock(RiskSignalsProvider.class);
    private final IamRiskDecisionAgent agent = new IamRiskDecisionAgent(signalsProvider);

    @Test
    void cleanBaselineHasNoFindingsOrStepUp() {
        RiskDecision decision = agent.evaluate(RiskSignals.baseline());

        assertEquals(0.0, decision.score());
        assertFalse(decision.stepUpRequired());
        assertTrue(decision.findings().isEmpty());
    }

    @Test
    void recommendsSourceRateLimitAndAccountLockoutSuppressionForCredentialStuffing() {
        RiskDecision decision = agent.evaluate(signals(12, 6, false, false, false, 0, false, 0, 0, 0, 0));

        assertFinding(decision, Threat.CREDENTIAL_STUFFING,
                Recommendation.RATE_LIMIT_SOURCE_AND_SUPPRESS_ACCOUNT_LOCKOUT);
        assertTrue(decision.stepUpRequired());
    }

    @Test
    void recommendsStepUpAndSessionReviewForImpossibleTravel() {
        RiskDecision decision = agent.evaluate(signals(0, 0, true, false, false, 0, false, 0, 0, 0, 0));

        assertFinding(decision, Threat.SESSION_HIJACKING, Recommendation.STEP_UP_AND_REVIEW_SESSION);
        assertEquals("impossible-travel", decision.findings().getFirst().reasonCode());
    }

    @Test
    void recommendsClientThrottlingForRunawayOrUnusualScopeUse() {
        RiskDecision decision = agent.evaluate(signals(0, 0, false, false, false, 75, true, 0, 0, 0, 0));

        assertFinding(decision, Threat.NHI_RUNAWAY, Recommendation.THROTTLE_CLIENT_AND_ALERT_OWNER);
        assertEquals(0.97, decision.score());
    }

    @Test
    void holdsRapidPrivilegeChangesForApproval() {
        RiskDecision decision = agent.evaluate(signals(0, 0, false, false, false, 0, false, 3, 0, 0, 0));

        assertFinding(decision, Threat.PRIVILEGE_ESCALATION,
                Recommendation.HOLD_PRIVILEGE_CHANGE_FOR_APPROVAL);
    }

    @Test
    void recommendsStoppingRepeatedPushesAfterMfaDenials() {
        RiskDecision decision = agent.evaluate(signals(0, 0, false, false, false, 0, false, 0, 0, 6, 4));

        assertFinding(decision, Threat.MFA_FATIGUE, Recommendation.STOP_PUSHES_AND_USE_ALTERNATE_FACTOR);
    }

    @Test
    void combinesFindingsAndUsesTheHighestRiskScore() {
        RiskDecision decision = agent.evaluate(signals(15, 8, true, false, false, 0, false, 0, 0, 0, 0));

        assertEquals(2, decision.findings().size());
        assertEquals(0.96, decision.score());
        assertTrue(decision.stepUpRequired());
    }

    @Test
    void mapsAgentDecisionIntoExistingRiskScoringClientContract() {
        Authentication authentication = UsernamePasswordAuthenticationToken.authenticated(
                "user", "n/a", java.util.List.of());
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(signalsProvider.getSignals(authentication, request))
                .thenReturn(signals(0, 0, false, false, false, 0, false, 0, 0, 6, 4));

        RiskAssessment assessment = agent.score(authentication, request);

        assertEquals(0.95, assessment.score());
        assertTrue(assessment.stepUpRequired());
        assertEquals("repeated-mfa-push-denials", assessment.reasonCode());
        assertEquals("iam-risk-agent-v2", assessment.modelVersion());
        verify(signalsProvider).getSignals(authentication, request);
    }

    @Test
    void rejectsImpossibleMfaCounters() {
        assertThrows(IllegalArgumentException.class,
                () -> signals(0, 0, false, false, false, 0, false, 0, 0, 2, 3));
    }

    private static void assertFinding(
            RiskDecision decision,
            Threat threat,
            Recommendation recommendation) {
        assertTrue(decision.findings().stream().anyMatch(finding ->
                finding.threat() == threat && finding.recommendation() == recommendation));
    }

    private static RiskSignals signals(
            int failedLogins,
            int distinctAccounts,
            boolean impossibleTravel,
            boolean newAsn,
            boolean newDevice,
            int oauthExchanges,
            boolean unusualScopes,
            int privilegedActions,
            int sensitiveGrants,
            int mfaPushAttempts,
            int mfaPushDenials) {
        return new RiskSignals(
                failedLogins,
                distinctAccounts,
                impossibleTravel,
                newAsn,
                newDevice,
                oauthExchanges,
                unusualScopes,
                privilegedActions,
                sensitiveGrants,
                mfaPushAttempts,
                mfaPushDenials);
    }
}