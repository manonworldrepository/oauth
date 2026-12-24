package io.github.manonworldrepository.oauth.iam.risk.remediation.mfafatigue;

import io.github.manonworldrepository.oauth.iam.risk.RiskDecision.Threat;
import io.github.manonworldrepository.oauth.iam.risk.remediation.RiskRemediationPlanner;
import io.github.manonworldrepository.oauth.iam.risk.remediation.RiskRemediationStrategy;
import io.github.manonworldrepository.oauth.iam.security.StepUpAuthenticationPolicy;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.stereotype.Component;

@Component
public class MfaFatigueRemediationStrategy implements RiskRemediationStrategy {

    private final StepUpAuthenticationPolicy stepUpPolicy;

    public MfaFatigueRemediationStrategy(StepUpAuthenticationPolicy stepUpPolicy) {
        this.stepUpPolicy = stepUpPolicy;
    }

    @Override
    public Threat threat() {
        return Threat.MFA_FATIGUE;
    }

    @Override
    public RiskRemediationPlanner.Action action() {
        return RiskRemediationPlanner.Action.REQUIRE_ALTERNATE_FACTOR;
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