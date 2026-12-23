package com.adapter.ai.oauth.iam.risk.remediation.sessionhijacking;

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

class SessionHijackingRemediationStrategyTest {

    private final SessionHijackingRemediationStrategy strategy = new SessionHijackingRemediationStrategy();

    @Test
    void identifiesThreatAndSelectsMfaStepUp() {
        assertEquals(Threat.SESSION_HIJACKING, strategy.threat());
        assertEquals(Action.REQUIRE_MFA_FOR_SUSPICIOUS_SESSION, strategy.action());
    }

    @Test
    void requiresMfaOrAnAlternateFactor() {
        var context = context();
        assertFalse(strategy.allows(authentication(), context));
        assertTrue(strategy.allows(authentication("AMR_MFA"), context));
        assertTrue(strategy.allows(authentication("AMR_ALTERNATE_FACTOR"), context));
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
}