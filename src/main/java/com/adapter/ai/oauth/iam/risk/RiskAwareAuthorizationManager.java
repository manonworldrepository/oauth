package com.adapter.ai.oauth.iam.risk;

import java.util.function.Supplier;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnBean(RiskScoringClient.class)
public class RiskAwareAuthorizationManager implements AuthorizationManager<RequestAuthorizationContext> {

    private static final String MFA_AUTHORITY = "AMR_MFA";
    private static final RiskAssessment LOW_RISK_FALLBACK =
            new RiskAssessment(0.0, false, "scorer-unavailable", "fallback", "fallback");

    private final RiskScoringClient riskScoringClient;
    private final double stepUpThreshold;

    public RiskAwareAuthorizationManager(
            RiskScoringClient riskScoringClient,
            @org.springframework.beans.factory.annotation.Value("${iam.risk.step-up-threshold:0.75}")
                    double stepUpThreshold) {
        if (!Double.isFinite(stepUpThreshold) || stepUpThreshold < 0.0 || stepUpThreshold > 1.0) {
            throw new IllegalArgumentException("Step-up threshold must be between 0 and 1");
        }
        this.riskScoringClient = riskScoringClient;
        this.stepUpThreshold = stepUpThreshold;
    }

    @Override
    public AuthorizationDecision authorize(
            Supplier<? extends Authentication> authentication,
            RequestAuthorizationContext context) {
        Authentication auth = authentication.get();
        if (auth == null || !auth.isAuthenticated()) {
            return new AuthorizationDecision(false);
        }

        RiskAssessment assessment;
        try {
            assessment = riskScoringClient.score(auth, context.getRequest());
            if (assessment == null) {
                throw new IllegalStateException("Risk scorer returned no assessment");
            }
        } catch (RuntimeException exception) {
            if (isPrivilegedRequest(context)) {
                return new AuthorizationDecision(false);
            }
            assessment = LOW_RISK_FALLBACK;
        }

        boolean hasMfa = auth.getAuthorities().stream()
                .anyMatch(authority -> MFA_AUTHORITY.equals(authority.getAuthority()));
        boolean requiresStepUp = assessment.stepUpRequired() || assessment.score() >= stepUpThreshold;
        return new AuthorizationDecision(!requiresStepUp || hasMfa);
    }

    private boolean isPrivilegedRequest(RequestAuthorizationContext context) {
        String path = context.getRequest().getRequestURI();
        return path.equals("/admin") || path.startsWith("/admin/");
    }
}