package io.github.manonworldrepository.oauth.iam.risk.remediation.nhi;

import io.github.manonworldrepository.oauth.iam.risk.RiskDecision.Threat;
import io.github.manonworldrepository.oauth.iam.risk.remediation.RiskRemediationPlanner;
import io.github.manonworldrepository.oauth.iam.risk.remediation.RiskRemediationStrategy;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.stereotype.Component;

@Component
public class NhiRunawayRemediationStrategy implements RiskRemediationStrategy {

    @Override
    public Threat threat() {
        return Threat.NHI_RUNAWAY;
    }

    @Override
    public RiskRemediationPlanner.Action action() {
        return RiskRemediationPlanner.Action.DENY_RUNAWAY_WORKLOAD_REQUESTS;
    }

    @Override
    public boolean allows(Authentication authentication, RequestAuthorizationContext context) {
        return false;
    }
}