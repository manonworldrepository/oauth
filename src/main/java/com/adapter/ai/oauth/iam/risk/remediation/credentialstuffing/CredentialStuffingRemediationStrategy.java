package com.adapter.ai.oauth.iam.risk.remediation.credentialstuffing;

import com.adapter.ai.oauth.iam.risk.RiskDecision.Threat;
import com.adapter.ai.oauth.iam.risk.remediation.RiskRemediationPlanner;
import com.adapter.ai.oauth.iam.risk.remediation.RiskRemediationStrategy;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.stereotype.Component;

@Component
public class CredentialStuffingRemediationStrategy implements RiskRemediationStrategy {

    @Override
    public Threat threat() {
        return Threat.CREDENTIAL_STUFFING;
    }

    @Override
    public RiskRemediationPlanner.Action action() {
        return RiskRemediationPlanner.Action.BLOCK_SOURCE_ON_PROTECTED_APIS_WITHOUT_ACCOUNT_LOCKOUT;
    }

    @Override
    public boolean allows(Authentication authentication, RequestAuthorizationContext context) {
        return false;
    }
}