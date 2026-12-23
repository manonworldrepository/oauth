package com.adapter.ai.oauth.iam.risk.remediation.sessionhijacking;

import com.adapter.ai.oauth.iam.risk.RiskDecision.Threat;
import com.adapter.ai.oauth.iam.risk.remediation.RiskRemediationPlanner;
import com.adapter.ai.oauth.iam.risk.remediation.RiskRemediationStrategy;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.stereotype.Component;

@Component
public class SessionHijackingRemediationStrategy implements RiskRemediationStrategy {

    @Override
    public Threat threat() {
        return Threat.SESSION_HIJACKING;
    }

    @Override
    public RiskRemediationPlanner.Action action() {
        return RiskRemediationPlanner.Action.REQUIRE_MFA_FOR_SUSPICIOUS_SESSION;
    }

    @Override
    public boolean allows(Authentication authentication, RequestAuthorizationContext context) {
        return authentication.getAuthorities().stream()
                .anyMatch(authority -> authority.getAuthority().equals("AMR_MFA")
                        || authority.getAuthority().equals("AMR_ALTERNATE_FACTOR"));
    }
}