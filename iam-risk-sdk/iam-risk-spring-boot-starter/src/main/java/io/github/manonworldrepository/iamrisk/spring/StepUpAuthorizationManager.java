package io.github.manonworldrepository.iamrisk.spring;

import java.util.Objects;
import java.util.function.Supplier;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

public final class StepUpAuthorizationManager implements AuthorizationManager<RequestAuthorizationContext> {

    public static final String REQUEST_ATTRIBUTE = "iam.risk.step-up.required";

    private final StepUpAuthenticationEvaluator evaluator;

    public StepUpAuthorizationManager(StepUpAuthenticationEvaluator evaluator) {
        this.evaluator = Objects.requireNonNull(evaluator, "evaluator");
    }

    @Override
    public AuthorizationDecision authorize(
            Supplier<? extends Authentication> authenticationSupplier,
            RequestAuthorizationContext context) {
        Authentication authentication = authenticationSupplier == null ? null : authenticationSupplier.get();
        if (authentication == null
                || !authentication.isAuthenticated()
                || authentication instanceof AnonymousAuthenticationToken) {
            return new AuthorizationDecision(false);
        }

        try {
            if (evaluator.isSatisfied(authentication, context.getRequest())) {
                return new AuthorizationDecision(true);
            }
        } catch (RuntimeException exception) {
            return new AuthorizationDecision(false);
        }

        context.getRequest().setAttribute(REQUEST_ATTRIBUTE, Boolean.TRUE);
        return new AuthorizationDecision(false);
    }
}