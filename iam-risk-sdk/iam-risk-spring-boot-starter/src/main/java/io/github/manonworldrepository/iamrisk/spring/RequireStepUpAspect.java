package io.github.manonworldrepository.iamrisk.spring;

import jakarta.servlet.http.HttpServletRequest;
import java.util.Objects;
import org.aspectj.lang.ProceedingJoinPoint;
import org.aspectj.lang.annotation.Around;
import org.aspectj.lang.annotation.Aspect;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.AuthenticationCredentialsNotFoundException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

@Aspect
public final class RequireStepUpAspect {

    private final StepUpAuthenticationEvaluator evaluator;

    public RequireStepUpAspect(StepUpAuthenticationEvaluator evaluator) {
        this.evaluator = Objects.requireNonNull(evaluator, "evaluator");
    }

    @Around("@annotation(io.github.manonworldrepository.iamrisk.spring.RequireStepUp)")
    public Object requireStepUp(ProceedingJoinPoint joinPoint) throws Throwable {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null
                || !authentication.isAuthenticated()
                || authentication instanceof AnonymousAuthenticationToken) {
            throw new AuthenticationCredentialsNotFoundException(
                    "Authentication is required for a step-up-protected method");
        }

        RequestAttributes attributes = RequestContextHolder.getRequestAttributes();
        if (!(attributes instanceof ServletRequestAttributes servletAttributes)) {
            throw new AccessDeniedException("Step-up-protected methods require an HTTP request context");
        }

        HttpServletRequest request = servletAttributes.getRequest();
        boolean satisfied;
        try {
            satisfied = evaluator.isSatisfied(authentication, request);
        } catch (RuntimeException exception) {
            throw new AccessDeniedException("Unable to verify step-up authentication", exception);
        }

        if (!satisfied) {
            request.setAttribute(StepUpAuthorizationManager.REQUEST_ATTRIBUTE, Boolean.TRUE);
            throw new AccessDeniedException("Step-up authentication is required");
        }

        return joinPoint.proceed();
    }
}