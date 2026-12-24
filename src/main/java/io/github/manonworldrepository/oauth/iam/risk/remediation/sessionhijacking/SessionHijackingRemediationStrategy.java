package io.github.manonworldrepository.oauth.iam.risk.remediation.sessionhijacking;

import io.github.manonworldrepository.oauth.iam.risk.RiskDecision.Threat;
import io.github.manonworldrepository.oauth.iam.risk.remediation.RiskRemediationPlanner;
import io.github.manonworldrepository.oauth.iam.risk.remediation.RiskRemediationStrategy;
import io.github.manonworldrepository.oauth.iam.security.StepUpAuthenticationPolicy;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.stereotype.Component;

@Component
public class SessionHijackingRemediationStrategy implements RiskRemediationStrategy {

    private final StepUpAuthenticationPolicy stepUpPolicy;

    public SessionHijackingRemediationStrategy(StepUpAuthenticationPolicy stepUpPolicy) {
        this.stepUpPolicy = stepUpPolicy;
    }

    @Override
    public Threat threat() {
        return Threat.SESSION_HIJACKING;
    }

    @Override
    public RiskRemediationPlanner.Action action() {
        return RiskRemediationPlanner.Action.REQUIRE_MFA_FOR_SUSPICIOUS_SESSION;
    }

    @Override
    public boolean requiresStepUp() {
        return true;
    }

    @Override
    public boolean allows(Authentication authentication, RequestAuthorizationContext context) {
        return stepUpPolicy.isSatisfied(authentication);
    }
}