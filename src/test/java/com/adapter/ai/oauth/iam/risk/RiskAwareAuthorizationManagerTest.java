package com.adapter.ai.oauth.iam.risk;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.same;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

class RiskAwareAuthorizationManagerTest {

    private final RiskScoringClient riskScoringClient = mock(RiskScoringClient.class);
    private final RiskAwareAuthorizationManager authorizationManager =
            new RiskAwareAuthorizationManager(riskScoringClient, 0.75);

    @Test
    void deniesUnauthenticatedRequestWithoutCallingRiskScorer() {
        Authentication authentication = new UsernamePasswordAuthenticationToken("user", "password");

        assertFalse(authorize(authentication, "/sensitive").isGranted());
        verifyNoInteractions(riskScoringClient);
    }

    @Test
    void permitsLowRiskAuthenticatedRequest() {
        Authentication authentication = authenticated();
        when(riskScoringClient.score(same(authentication), any()))
                .thenReturn(assessment(0.2, false));

        assertTrue(authorize(authentication, "/sensitive").isGranted());
    }

    @Test
    void requiresMfaForHighRiskAndExplicitStepUpSignals() {
        Authentication withoutMfa = authenticated();
        when(riskScoringClient.score(same(withoutMfa), any()))
                .thenReturn(assessment(0.9, false));
        assertFalse(authorize(withoutMfa, "/sensitive").isGranted());

        Authentication withMfa = authenticated("AMR_MFA");
        when(riskScoringClient.score(same(withMfa), any()))
                .thenReturn(assessment(0.2, true));
        assertTrue(authorize(withMfa, "/sensitive").isGranted());
    }

    @Test
    void scorerFailureFallsBackForStandardRoutesButDeniesAdminRoutes() {
        Authentication authentication = authenticated();
        when(riskScoringClient.score(same(authentication), any()))
                .thenThrow(new IllegalStateException("scorer timed out"));

        assertTrue(authorize(authentication, "/profile").isGranted());
        assertFalse(authorize(authentication, "/admin/users").isGranted());
    }

    @Test
    void rejectsInvalidRiskScores() {
        assertThrows(IllegalArgumentException.class, () -> assessment(1.1, false));
    }

    private AuthorizationDecision authorize(Authentication authentication, String path) {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", path);
        return authorizationManager.authorize(
                () -> authentication,
                new RequestAuthorizationContext(request));
    }

    private static Authentication authenticated(String... authorities) {
        return UsernamePasswordAuthenticationToken.authenticated(
                "user",
                "n/a",
                java.util.Arrays.stream(authorities)
                        .map(SimpleGrantedAuthority::new)
                        .toList());
    }

    private static RiskAssessment assessment(double score, boolean stepUpRequired) {
        return new RiskAssessment(score, stepUpRequired, "test-signal", "model-1", "features-1");
    }
}