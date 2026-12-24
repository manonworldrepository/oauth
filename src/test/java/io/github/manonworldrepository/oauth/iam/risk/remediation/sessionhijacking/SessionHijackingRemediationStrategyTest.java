package io.github.manonworldrepository.oauth.iam.risk.remediation.sessionhijacking;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.manonworldrepository.oauth.iam.risk.RiskDecision.Threat;
import io.github.manonworldrepository.oauth.iam.risk.remediation.RiskRemediationPlanner.Action;
import io.github.manonworldrepository.oauth.iam.security.StepUpAuthenticationPolicy;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

class SessionHijackingRemediationStrategyTest {

    private final SessionHijackingRemediationStrategy strategy = new SessionHijackingRemediationStrategy(
            new StepUpAuthenticationPolicy("gold", Duration.ofMinutes(5), Clock.systemUTC()));

    @Test
    void identifiesThreatAndSelectsMfaStepUp() {
        assertEquals(Threat.SESSION_HIJACKING, strategy.threat());
        assertEquals(Action.REQUIRE_MFA_FOR_SUSPICIOUS_SESSION, strategy.action());
    }

    @Test
    void requiresARecentConfiguredAcrRatherThanAnAmrHint() {
        var context = context();
        assertFalse(strategy.allows(authentication(), context));
        assertFalse(strategy.allows(authentication("AMR_MFA"), context));
        assertTrue(strategy.allows(stepUpAuthentication(), context));
    }

    private static RequestAuthorizationContext context() {
        return new RequestAuthorizationContext(new MockHttpServletRequest("GET", "/api/profile"));
    }

    private static UsernamePasswordAuthenticationToken authentication(String... authorities) {
        return UsernamePasswordAuthenticationToken.authenticated(
                "user",
                "n/a",
                java.util.Arrays.stream(authorities).map(SimpleGrantedAuthority::new).toList());
    }

    private static JwtAuthenticationToken stepUpAuthentication() {
        Jwt jwt = Jwt.withTokenValue("test-token")
                .header("alg", "RS256")
                .subject("user")
                .claim("acr", "gold")
                .claim("auth_time", Instant.now())
                .build();
        return new JwtAuthenticationToken(jwt, List.of(new SimpleGrantedAuthority("ROLE_USER")));
    }
}