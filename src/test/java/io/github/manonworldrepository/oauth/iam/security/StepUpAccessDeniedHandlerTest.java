package io.github.manonworldrepository.oauth.iam.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import io.github.manonworldrepository.oauth.iam.risk.IamRiskMetrics;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.time.Clock;
import java.time.Duration;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.access.AccessDeniedException;

class StepUpAccessDeniedHandlerTest {

    private final SimpleMeterRegistry meterRegistry = new SimpleMeterRegistry();
    private final IamRiskMetrics metrics = new IamRiskMetrics(meterRegistry);
    private final StepUpAccessDeniedHandler handler = new StepUpAccessDeniedHandler(
            metrics,
            new StepUpAuthenticationPolicy("gold", Duration.ofMinutes(5), Clock.systemUTC()));

    @Test
    void registersStepUpCounterBeforeTheFirstChallenge() {
        assertNotNull(meterRegistry.find("iam_step_up_challenges").counter());
        assertEquals(0.0, meterRegistry.find("iam_step_up_challenges").counter().count());
    }

    @Test
    void returnsRfc9470ChallengeForARequestMarkedForStepUp() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(StepUpAuthenticationPolicy.REQUEST_ATTRIBUTE, Boolean.TRUE);
        MockHttpServletResponse response = new MockHttpServletResponse();

        handler.handle(request, response, new AccessDeniedException("Step-up required"));

        assertEquals(HttpServletResponse.SC_UNAUTHORIZED, response.getStatus());
        assertEquals(
                "Bearer error=\"insufficient_user_authentication\", acr_values=\"gold\", max_age=\"300\"",
                response.getHeader("WWW-Authenticate"));
        assertEquals("no-store", response.getHeader("Cache-Control"));
        assertEquals(1.0, meterRegistry.counter("iam_step_up_challenges").count());
    }

    @Test
    void keepsNonStepUpDenialsAsForbidden() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        handler.handle(
                new MockHttpServletRequest(),
                response,
                new AccessDeniedException("Forbidden"));

        assertEquals(HttpServletResponse.SC_FORBIDDEN, response.getStatus());
        assertEquals(1.0, meterRegistry.counter("iam_authorization_denials").count());
    }
}