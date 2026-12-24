package io.github.manonworldrepository.oauth.iam.risk.remediation.credentialstuffing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import io.github.manonworldrepository.oauth.iam.risk.RiskDecision.Threat;
import io.github.manonworldrepository.oauth.iam.risk.remediation.RiskRemediationPlanner.Action;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

class CredentialStuffingRemediationStrategyTest {

    private final CredentialStuffingRemediationStrategy strategy = new CredentialStuffingRemediationStrategy();

    @Test
    void identifiesThreatAndSelectsSourceBlockingWithoutAccountLockout() {
        assertEquals(Threat.CREDENTIAL_STUFFING, strategy.threat());
        assertEquals(Action.BLOCK_SOURCE_ON_PROTECTED_APIS_WITHOUT_ACCOUNT_LOCKOUT, strategy.action());
    }

    @Test
    void deniesRequestsWhenCredentialStuffingIsDetected() {
        var authentication = UsernamePasswordAuthenticationToken.authenticated("user", "n/a", List.of());
        var context = new RequestAuthorizationContext(new MockHttpServletRequest("GET", "/api/profile"));

        assertFalse(strategy.allows(authentication, context));
    }
}