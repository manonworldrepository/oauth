package io.github.manonworldrepository.oauth.iam.security;

import io.github.manonworldrepository.oauth.iam.risk.IamRiskMetrics;
import io.github.manonworldrepository.iamrisk.spring.StepUpAuthorizationManager;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.http.HttpHeaders;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.web.access.AccessDeniedHandler;

public class StepUpAccessDeniedHandler implements AccessDeniedHandler {

    private final IamRiskMetrics metrics;
    private final StepUpAuthenticationPolicy stepUpPolicy;

    public StepUpAccessDeniedHandler(IamRiskMetrics metrics, StepUpAuthenticationPolicy stepUpPolicy) {
        this.metrics = metrics;
        this.stepUpPolicy = stepUpPolicy;
    }

    @Override
    public void handle(
            HttpServletRequest request,
            HttpServletResponse response,
            AccessDeniedException accessDeniedException) throws IOException, ServletException {
        if (Boolean.TRUE.equals(request.getAttribute(StepUpAuthenticationPolicy.REQUEST_ATTRIBUTE))
                || Boolean.TRUE.equals(request.getAttribute(StepUpAuthorizationManager.REQUEST_ATTRIBUTE))) {
            metrics.recordStepUpChallenge();
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            response.setHeader(
                    HttpHeaders.WWW_AUTHENTICATE,
                    "Bearer error=\"insufficient_user_authentication\", acr_values=\""
                            + stepUpPolicy.requiredAcr() + "\", max_age=\""
                            + stepUpPolicy.maxAgeSeconds() + "\"");
            response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
            return;
        }

        metrics.recordAuthorizationDenial();
        response.sendError(HttpServletResponse.SC_FORBIDDEN);
    }
}