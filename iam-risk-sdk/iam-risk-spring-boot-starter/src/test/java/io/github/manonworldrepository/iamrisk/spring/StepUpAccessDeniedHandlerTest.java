package io.github.manonworldrepository.iamrisk.spring;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.access.AccessDeniedException;

class StepUpAccessDeniedHandlerTest {

    @Test
    void returnsConfiguredAcrAndMaxAgeChallengeForMarkedRequest() throws Exception {
        IamRiskProperties properties = new IamRiskProperties();
        properties.setStepUpAcr("gold");
        properties.setStepUpMaxAge(Duration.ofMinutes(5));
        StepUpAccessDeniedHandler handler = new StepUpAccessDeniedHandler(properties);
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(StepUpAuthorizationManager.REQUEST_ATTRIBUTE, Boolean.TRUE);
        MockHttpServletResponse response = new MockHttpServletResponse();

        handler.handle(request, response, new AccessDeniedException("Step-up required"));

        assertEquals(401, response.getStatus());
        assertEquals(
                "Bearer error=\"insufficient_user_authentication\", acr_values=\"gold\", max_age=\"300\"",
                response.getHeader(HttpHeaders.WWW_AUTHENTICATE));
        assertEquals("no-store", response.getHeader(HttpHeaders.CACHE_CONTROL));
    }

    @Test
    void preservesOrdinaryForbiddenResponseForUnmarkedRequest() throws Exception {
        StepUpAccessDeniedHandler handler = new StepUpAccessDeniedHandler(new IamRiskProperties());
        MockHttpServletResponse response = new MockHttpServletResponse();

        handler.handle(new MockHttpServletRequest(), response, new AccessDeniedException("Forbidden"));

        assertEquals(403, response.getStatus());
    }
}