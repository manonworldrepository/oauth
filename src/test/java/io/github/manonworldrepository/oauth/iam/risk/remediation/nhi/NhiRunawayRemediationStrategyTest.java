package io.github.manonworldrepository.oauth.iam.risk.remediation.nhi;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import io.github.manonworldrepository.oauth.iam.risk.RiskDecision.Threat;
import io.github.manonworldrepository.oauth.iam.risk.remediation.RiskRemediationPlanner.Action;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

class NhiRunawayRemediationStrategyTest {

    private final NhiRunawayRemediationStrategy strategy = new NhiRunawayRemediationStrategy();

    @Test
    void identifiesThreatAndSelectsWorkloadRequestDenial() {
        assertEquals(Threat.NHI_RUNAWAY, strategy.threat());
        assertEquals(Action.DENY_RUNAWAY_WORKLOAD_REQUESTS, strategy.action());
    }

    @Test
    void deniesRequestsWhenWorkloadRunawayIsDetected() {
        var authentication = UsernamePasswordAuthenticationToken.authenticated("client", "n/a", List.of());
        var context = new RequestAuthorizationContext(new MockHttpServletRequest("GET", "/api/client/data"));

        assertFalse(strategy.allows(authentication, context));
    }
}