package io.github.manonworldrepository.iamrisk.spring;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.manonworldrepository.iamrisk.core.IamRiskDecisionAgent;
import io.github.manonworldrepository.iamrisk.core.RiskContext;
import io.github.manonworldrepository.iamrisk.core.RiskSignals;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

class RiskAwareAuthorizationManagerTest {

    private final RiskAwareAuthorizationManager manager = new RiskAwareAuthorizationManager(
            context -> new RiskSignals(12, 6, false, false, false, 0, false, 0, 0, 0, 0),
            (authentication, request) -> new RiskContext("tenant-a", authentication.getName()),
            new IamRiskDecisionAgent(),
            "AMR_MFA");

    @Test
    void deniesHighRiskWithoutMfaAndAllowsWithMfa() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        RequestAuthorizationContext context = new RequestAuthorizationContext(request);
        var noMfa = UsernamePasswordAuthenticationToken.authenticated("subject", "n/a", List.of());
        var withMfa = UsernamePasswordAuthenticationToken.authenticated("subject", "n/a",
                List.of(new SimpleGrantedAuthority("AMR_MFA")));

        assertFalse(manager.authorize(() -> noMfa, context).isGranted());
        assertTrue(manager.authorize(() -> withMfa, context).isGranted());
    }

    @Test
    void failsClosedWhenSignalProviderFails() {
        RiskAwareAuthorizationManager failingManager = new RiskAwareAuthorizationManager(
                context -> { throw new IllegalStateException("unavailable"); },
                (authentication, request) -> new RiskContext("tenant-a", authentication.getName()),
                new IamRiskDecisionAgent(), "AMR_MFA");
        var authentication = UsernamePasswordAuthenticationToken.authenticated("subject", "n/a", List.of());

        assertFalse(failingManager.authorize(() -> authentication,
                new RequestAuthorizationContext(new MockHttpServletRequest())).isGranted());
    }
}