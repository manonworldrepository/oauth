package io.github.manonworldrepository.oauth.iam.risk;

import io.github.manonworldrepository.oauth.iam.risk.remediation.RiskRemediationStrategy;
import io.github.manonworldrepository.oauth.iam.risk.remediation.privilegeescalation.PrivilegeEscalationRemediationStrategy;
import io.github.manonworldrepository.oauth.iam.security.StepUpAuthenticationPolicy;
import java.util.List;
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

    private static final RiskAssessment LOW_RISK_FALLBACK =
            new RiskAssessment(0.0, false, "scorer-unavailable", "fallback", "fallback");

    private final RiskScoringClient riskScoringClient;
    private final double stepUpThreshold;
    private final List<RiskRemediationStrategy> remediationStrategies;
    private final StepUpAuthenticationPolicy stepUpPolicy;

    public RiskAwareAuthorizationManager(
            RiskScoringClient riskScoringClient,
            List<RiskRemediationStrategy> remediationStrategies,
            StepUpAuthenticationPolicy stepUpPolicy,
            @org.springframework.beans.factory.annotation.Value("${iam.risk.step-up-threshold:0.75}")
                    double stepUpThreshold) {
        if (!Double.isFinite(stepUpThreshold) || stepUpThreshold < 0.0 || stepUpThreshold > 1.0) {
            throw new IllegalArgumentException("Step-up threshold must be between 0 and 1");
        }
        this.riskScoringClient = riskScoringClient;
        this.stepUpThreshold = stepUpThreshold;
        this.remediationStrategies = List.copyOf(remediationStrategies);
        this.stepUpPolicy = stepUpPolicy;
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
            if (isProtectedRequest(context)) {
                return new AuthorizationDecision(false);
            }
            assessment = LOW_RISK_FALLBACK;
        }

        List<RiskDecision.Threat> threats = assessment.threats();
        for (RiskRemediationStrategy strategy : remediationStrategies) {
            if (threats.contains(strategy.threat())
                    && !strategy.requiresStepUp()
                    && !strategy.allows(auth, context)) {
                return new AuthorizationDecision(false);
            }
        }

        for (RiskRemediationStrategy strategy : remediationStrategies) {
            if (threats.contains(strategy.threat()) && strategy.requiresStepUp()) {
                if (!stepUpPolicy.isSatisfied(auth)) {
                    stepUpPolicy.markRequired(context.getRequest());
                    return new AuthorizationDecision(false);
                }
                if (!strategy.allows(auth, context)) {
                    return new AuthorizationDecision(false);
                }
            }
        }

        boolean requiresStepUp = assessment.stepUpRequired() || assessment.score() >= stepUpThreshold;
        if (requiresStepUp && !stepUpPolicy.isSatisfied(auth)) {
            stepUpPolicy.markRequired(context.getRequest());
            return new AuthorizationDecision(false);
        }
        return new AuthorizationDecision(true);
    }

    private boolean isProtectedRequest(RequestAuthorizationContext context) {
        String path = context.getRequest().getRequestURI();
        return path.startsWith("/api/") || isPrivilegedRequest(context);
    }

    private boolean isPrivilegedRequest(RequestAuthorizationContext context) {
        return PrivilegeEscalationRemediationStrategy.isPrivilegedRequest(context);
    }
}
