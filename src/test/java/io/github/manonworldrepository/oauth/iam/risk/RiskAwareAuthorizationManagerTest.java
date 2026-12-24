package io.github.manonworldrepository.oauth.iam.risk;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.same;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import io.github.manonworldrepository.oauth.iam.risk.remediation.RiskRemediationStrategy;
import io.github.manonworldrepository.oauth.iam.risk.remediation.credentialstuffing.CredentialStuffingRemediationStrategy;
import io.github.manonworldrepository.oauth.iam.risk.remediation.mfafatigue.MfaFatigueRemediationStrategy;
import io.github.manonworldrepository.oauth.iam.risk.remediation.nhi.NhiRunawayRemediationStrategy;
import io.github.manonworldrepository.oauth.iam.risk.remediation.privilegeescalation.PrivilegeEscalationRemediationStrategy;
import io.github.manonworldrepository.oauth.iam.risk.remediation.sessionhijacking.SessionHijackingRemediationStrategy;
import io.github.manonworldrepository.oauth.iam.security.StepUpAuthenticationPolicy;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

class RiskAwareAuthorizationManagerTest {

    private final RiskScoringClient riskScoringClient = mock(RiskScoringClient.class);
    private final StepUpAuthenticationPolicy stepUpPolicy = stepUpPolicy();
    private final RiskAwareAuthorizationManager authorizationManager =
            new RiskAwareAuthorizationManager(riskScoringClient, remediationStrategies(stepUpPolicy), stepUpPolicy, 0.75);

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

        Authentication withMfa = stepUpAuthenticated();
        assertTrue(withMfa.isAuthenticated());
        assertTrue(stepUpPolicy.isSatisfied(withMfa));
        when(riskScoringClient.score(same(withMfa), any()))
                .thenReturn(assessment(0.2, true));
        assertTrue(authorize(withMfa, "/sensitive").isGranted());
    }

    @Test
    void marksHighRiskDenialsForAnInteractiveStepUpChallenge() {
        Authentication authentication = authenticated();
        when(riskScoringClient.score(same(authentication), any()))
                .thenReturn(assessment(0.9, false));
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/protected/check");

        AuthorizationDecision decision = authorizationManager.authorize(
                () -> authentication,
                new RequestAuthorizationContext(request));

        assertFalse(decision.isGranted());
        assertTrue(Boolean.TRUE.equals(request.getAttribute("iam.step-up.required")));
    }

    @Test
    void hardDenialsTakePrecedenceOverStepUpRegardlessOfStrategyOrder() {
        Authentication authentication = authenticated();
        RiskAwareAuthorizationManager manager = new RiskAwareAuthorizationManager(
                riskScoringClient,
                List.of(
                        new SessionHijackingRemediationStrategy(stepUpPolicy),
                        new CredentialStuffingRemediationStrategy()),
                stepUpPolicy,
                0.75);
        when(riskScoringClient.score(same(authentication), any()))
                .thenReturn(assessment(
                        0.95,
                        true,
                        RiskDecision.Threat.SESSION_HIJACKING,
                        RiskDecision.Threat.CREDENTIAL_STUFFING));
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/protected/check");

        AuthorizationDecision decision = manager.authorize(
                () -> authentication,
                new RequestAuthorizationContext(request));

        assertFalse(decision.isGranted());
        assertFalse(Boolean.TRUE.equals(request.getAttribute(StepUpAuthenticationPolicy.REQUEST_ATTRIBUTE)));
    }

    @Test
    void scorerFailureFallsBackForStandardRoutesButDeniesAdminRoutes() {
        Authentication authentication = authenticated();
        when(riskScoringClient.score(same(authentication), any()))
                .thenThrow(new IllegalStateException("scorer timed out"));

        assertTrue(authorize(authentication, "/profile").isGranted());
        assertFalse(authorize(authentication, "/admin/users").isGranted());
        assertFalse(authorize(authentication, "/api/profile").isGranted());
    }

    @Test
    void credentialStuffingAndRunawayWorkloadsAreBlockedEvenWithMfa() {
        Authentication authentication = stepUpAuthenticated();
        when(riskScoringClient.score(same(authentication), any()))
                .thenReturn(assessment(0.92, true, RiskDecision.Threat.CREDENTIAL_STUFFING));
        assertFalse(authorize(authentication, "/api/profile").isGranted());

        when(riskScoringClient.score(same(authentication), any()))
                .thenReturn(assessment(0.97, true, RiskDecision.Threat.NHI_RUNAWAY));
        assertFalse(authorize(authentication, "/api/client/data").isGranted());
    }

    @Test
    void sessionHijackingRequiresMfa() {
        Authentication withoutMfa = authenticated();
        when(riskScoringClient.score(same(withoutMfa), any()))
                .thenReturn(assessment(0.96, true, RiskDecision.Threat.SESSION_HIJACKING));
        assertFalse(authorize(withoutMfa, "/api/profile").isGranted());

        Authentication withMfa = stepUpAuthenticated();
        when(riskScoringClient.score(same(withMfa), any()))
                .thenReturn(assessment(0.96, true, RiskDecision.Threat.SESSION_HIJACKING));
        assertTrue(authorize(withMfa, "/api/profile").isGranted());
    }

    @Test
    void privilegeEscalationHoldsPrivilegedRequestsEvenAfterMfa() {
        Authentication withMfa = stepUpAuthenticated();
        when(riskScoringClient.score(same(withMfa), any()))
                .thenReturn(assessment(0.95, true, RiskDecision.Threat.PRIVILEGE_ESCALATION));

        assertFalse(authorize(withMfa, "/api/roles/grant").isGranted());
        assertTrue(authorize(withMfa, "/api/profile").isGranted());
    }

    @Test
    void mfaFatigueRequiresAnAlternateFactorRatherThanPushMfa() {
        Authentication pushMfa = authenticated("AMR_MFA");
        when(riskScoringClient.score(same(pushMfa), any()))
                .thenReturn(assessment(0.95, true, RiskDecision.Threat.MFA_FATIGUE));
        assertFalse(authorize(pushMfa, "/api/profile").isGranted());

        Authentication alternateFactor = stepUpAuthenticated();
        when(riskScoringClient.score(same(alternateFactor), any()))
                .thenReturn(assessment(0.95, true, RiskDecision.Threat.MFA_FATIGUE));
        assertTrue(authorize(alternateFactor, "/api/profile").isGranted());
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

    private static RiskAssessment assessment(
            double score,
            boolean stepUpRequired,
            RiskDecision.Threat... threats) {
        return new RiskAssessment(
                score,
                stepUpRequired,
                "test-signal",
                "model-1",
                "features-1",
                List.of(threats));
    }

    private static Authentication stepUpAuthenticated() {
        Jwt jwt = Jwt.withTokenValue("test-token")
                .header("alg", "RS256")
                .subject("user")
                .claim("acr", "gold")
                .claim("auth_time", Instant.now())
                .build();
        return new JwtAuthenticationToken(jwt, List.of(new SimpleGrantedAuthority("ROLE_USER")));
    }

    private static StepUpAuthenticationPolicy stepUpPolicy() {
        return new StepUpAuthenticationPolicy("gold", Duration.ofMinutes(5), Clock.systemUTC());
    }

    private static java.util.List<RiskRemediationStrategy> remediationStrategies(
            StepUpAuthenticationPolicy stepUpPolicy) {
        return java.util.List.of(
                new CredentialStuffingRemediationStrategy(),
                new SessionHijackingRemediationStrategy(stepUpPolicy),
                new NhiRunawayRemediationStrategy(),
                new PrivilegeEscalationRemediationStrategy(),
                new MfaFatigueRemediationStrategy(stepUpPolicy));
    }
}