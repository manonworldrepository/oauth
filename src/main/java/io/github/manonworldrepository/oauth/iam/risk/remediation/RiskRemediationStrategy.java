package io.github.manonworldrepository.oauth.iam.risk.remediation;

import io.github.manonworldrepository.oauth.iam.risk.RiskDecision.Threat;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

public interface RiskRemediationStrategy {

    Threat threat();

    RiskRemediationPlanner.Action action();

    default boolean requiresStepUp() {
        return false;
    }

    boolean allows(Authentication authentication, RequestAuthorizationContext context);
}