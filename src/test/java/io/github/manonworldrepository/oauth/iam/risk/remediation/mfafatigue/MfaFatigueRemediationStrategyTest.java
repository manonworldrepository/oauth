package io.github.manonworldrepository.oauth.iam.risk.remediation.mfafatigue;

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

class MfaFatigueRemediationStrategyTest {

    private final MfaFatigueRemediationStrategy strategy = new MfaFatigueRemediationStrategy(
            new StepUpAuthenticationPolicy("gold", Duration.ofMinutes(5), Clock.systemUTC()));

    @Test
    void identifiesThreatAndSelectsAlternateFactorRequirement() {
        assertEquals(Threat.MFA_FATIGUE, strategy.threat());
        assertEquals(Action.REQUIRE_ALTERNATE_FACTOR, strategy.action());
    }

    @Test
    void requiresRecentConfiguredAcrInsteadOfAnAmrHint() {
        var context = new RequestAuthorizationContext(new MockHttpServletRequest("GET", "/api/profile"));

        assertFalse(strategy.allows(authentication(), context));
        assertFalse(strategy.allows(authentication("AMR_MFA"), context));
        assertTrue(strategy.allows(stepUpAuthentication(), context));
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