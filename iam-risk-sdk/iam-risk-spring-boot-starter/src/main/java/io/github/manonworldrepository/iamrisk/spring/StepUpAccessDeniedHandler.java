package io.github.manonworldrepository.iamrisk.spring;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Objects;
import org.springframework.http.HttpHeaders;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.web.access.AccessDeniedHandler;

public final class StepUpAccessDeniedHandler implements AccessDeniedHandler {

    private final String requiredAcr;
    private final long maxAgeSeconds;

    public StepUpAccessDeniedHandler(IamRiskProperties properties) {
        Objects.requireNonNull(properties, "properties");
        this.requiredAcr = properties.getStepUpAcr();
        this.maxAgeSeconds = properties.getStepUpMaxAge().toSeconds();
    }

    @Override
    public void handle(
            HttpServletRequest request,
            HttpServletResponse response,
            AccessDeniedException accessDeniedException) throws IOException, ServletException {
        if (Boolean.TRUE.equals(request.getAttribute(StepUpAuthorizationManager.REQUEST_ATTRIBUTE))) {
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            response.setHeader(
                    HttpHeaders.WWW_AUTHENTICATE,
                    "Bearer error=\"insufficient_user_authentication\", acr_values=\""
                            + requiredAcr + "\", max_age=\"" + maxAgeSeconds + "\"");
            response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
            return;
        }

        response.sendError(HttpServletResponse.SC_FORBIDDEN);
    }
}