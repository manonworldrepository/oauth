package io.github.manonworldrepository.oauth.iam.risk.remediation.privilegeescalation;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.manonworldrepository.oauth.iam.risk.RiskDecision.Threat;
import io.github.manonworldrepository.oauth.iam.risk.remediation.RiskRemediationPlanner.Action;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

class PrivilegeEscalationRemediationStrategyTest {

    private final PrivilegeEscalationRemediationStrategy strategy = new PrivilegeEscalationRemediationStrategy();

    @Test
    void identifiesThreatAndHoldsPrivilegedChangesForReview() {
        assertEquals(Threat.PRIVILEGE_ESCALATION, strategy.threat());
        assertEquals(Action.DENY_PRIVILEGED_REQUEST_PENDING_HUMAN_REVIEW, strategy.action());
    }

    @Test
    void deniesPrivilegedPathsButAllowsOrdinaryAndNonmatchingPrefixPaths() {
        var authentication = UsernamePasswordAuthenticationToken.authenticated("user", "n/a", List.of());

        assertFalse(strategy.allows(authentication, context("/api/roles/grant")));
        assertFalse(strategy.allows(authentication, context("/admin")));
        assertTrue(strategy.allows(authentication, context("/api/profile")));
        assertTrue(strategy.allows(authentication, context("/api/rolesX")));
    }

    private static RequestAuthorizationContext context(String path) {
        return new RequestAuthorizationContext(new MockHttpServletRequest("POST", path));
    }
}