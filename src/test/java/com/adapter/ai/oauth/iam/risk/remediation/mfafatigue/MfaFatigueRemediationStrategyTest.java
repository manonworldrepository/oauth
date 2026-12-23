package com.adapter.ai.oauth.iam.risk.remediation.mfafatigue;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.adapter.ai.oauth.iam.risk.RiskDecision.Threat;
import com.adapter.ai.oauth.iam.risk.remediation.RiskRemediationPlanner.Action;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

class MfaFatigueRemediationStrategyTest {

    private final MfaFatigueRemediationStrategy strategy = new MfaFatigueRemediationStrategy();

    @Test
    void identifiesThreatAndSelectsAlternateFactorRequirement() {
        assertEquals(Threat.MFA_FATIGUE, strategy.threat());
        assertEquals(Action.REQUIRE_ALTERNATE_FACTOR, strategy.action());
    }

    @Test
    void requiresAlternateFactorInsteadOfPushMfa() {
        var context = new RequestAuthorizationContext(new MockHttpServletRequest("GET", "/api/profile"));

        assertFalse(strategy.allows(authentication(), context));
        assertFalse(strategy.allows(authentication("AMR_MFA"), context));
        assertTrue(strategy.allows(authentication("AMR_ALTERNATE_FACTOR"), context));
    }

    private static UsernamePasswordAuthenticationToken authentication(String... authorities) {
        return UsernamePasswordAuthenticationToken.authenticated(
                "user",
                "n/a",
                java.util.Arrays.stream(authorities).map(SimpleGrantedAuthority::new).toList());
    }
}