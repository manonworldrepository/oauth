package com.adapter.ai.oauth.iam.risk.remediation;

import com.adapter.ai.oauth.iam.risk.RiskDecision.Threat;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

public interface RiskRemediationStrategy {

    Threat threat();

    RiskRemediationPlanner.Action action();

    boolean allows(Authentication authentication, RequestAuthorizationContext context);
}