package io.github.manonworldrepository.iamrisk.spring;

import io.github.manonworldrepository.iamrisk.core.IamRiskDecisionAgent;
import io.github.manonworldrepository.iamrisk.core.RiskContext;
import io.github.manonworldrepository.iamrisk.core.RiskDecision;
import io.github.manonworldrepository.iamrisk.core.RiskSignalsProvider;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Objects;
import java.util.function.Supplier;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

public final class RiskAwareAuthorizationManager implements AuthorizationManager<RequestAuthorizationContext> {

    private final RiskSignalsProvider signalsProvider;
    private final RiskContextResolver contextResolver;
    private final IamRiskDecisionAgent decisionAgent;
    private final String mfaAuthority;

    public RiskAwareAuthorizationManager(
            RiskSignalsProvider signalsProvider,
            RiskContextResolver contextResolver,
            IamRiskDecisionAgent decisionAgent,
            String mfaAuthority) {
        this.signalsProvider = Objects.requireNonNull(signalsProvider, "signalsProvider");
        this.contextResolver = Objects.requireNonNull(contextResolver, "contextResolver");
        this.decisionAgent = Objects.requireNonNull(decisionAgent, "decisionAgent");
        if (mfaAuthority == null || mfaAuthority.isBlank()) {
            throw new IllegalArgumentException("mfaAuthority must not be blank");
        }
        this.mfaAuthority = mfaAuthority;
    }

    @Override
    public AuthorizationDecision authorize(
            Supplier<? extends Authentication> authenticationSupplier,
            RequestAuthorizationContext context) {
        Authentication authentication = authenticationSupplier == null ? null : authenticationSupplier.get();
        if (authentication == null || !authentication.isAuthenticated()) {
            return new AuthorizationDecision(false);
        }

        try {
            HttpServletRequest request = context.getRequest();
            RiskContext riskContext = Objects.requireNonNull(
                    contextResolver.resolve(authentication, request), "resolved risk context");
            RiskDecision decision = decisionAgent.evaluate(
                    Objects.requireNonNull(signalsProvider.getSignals(riskContext), "risk signals"));
            if (!decision.stepUpRequired()) {
                return new AuthorizationDecision(true);
            }
            boolean hasMfa = authentication.getAuthorities().stream()
                    .anyMatch(authority -> mfaAuthority.equals(authority.getAuthority()));
            return new AuthorizationDecision(hasMfa);
        } catch (RuntimeException exception) {
            return new AuthorizationDecision(false);
        }
    }
}