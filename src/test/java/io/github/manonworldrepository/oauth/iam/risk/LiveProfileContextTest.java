package io.github.manonworldrepository.oauth.iam.risk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import io.github.manonworldrepository.oauth.iam.risk.controller.IamRiskDemoController;
import io.github.manonworldrepository.oauth.iam.risk.controller.LiveProtectedResourceController;
import io.github.manonworldrepository.oauth.iam.risk.controller.LiveRiskController;
import io.github.manonworldrepository.iamrisk.spring.StepUpAuthorizationManager;
import io.micrometer.core.instrument.MeterRegistry;
import java.time.Instant;
import org.springframework.http.HttpHeaders;
import org.springframework.security.core.Authentication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.ApplicationContext;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest(properties = {
        "iam.risk.redis.hmac-secret=local-test-secret-with-at-least-thirty-two-bytes",
        "spring.security.oauth2.resourceserver.jwt.issuer-uri=http://keycloak:8080/realms/iam-live",
        "spring.security.oauth2.resourceserver.jwt.jwk-set-uri=http://keycloak:8080/realms/iam-live/protocol/openid-connect/certs",
        "iam.ai.base-url=http://localhost:11434"
})
@ActiveProfiles("live")
@AutoConfigureMockMvc
class LiveProfileContextTest {

    @Autowired
    private ApplicationContext applicationContext;

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private MeterRegistry meterRegistry;

    @MockitoBean
    private IamRiskDecisionAgent riskScoringClient;

    @Test
    void wiresLiveServicesWithoutEnablingTheSyntheticDemoController() {
        assertNotNull(applicationContext.getBean(LiveRiskController.class));
        assertNotNull(applicationContext.getBean(LiveProtectedResourceController.class));
        assertNotNull(applicationContext.getBean(RiskAwareAuthorizationManager.class));
        assertNotNull(applicationContext.getBean(StepUpAuthorizationManager.class));
        assertNotNull(applicationContext.getBean(RedisRiskSignalsProvider.class));
        assertNotNull(applicationContext.getBean(RiskAdvisor.class));
        assertTrue(applicationContext.getBeansOfType(IamRiskDemoController.class).isEmpty());
    }

    @Test
    void exposesPrometheusMetricsAndCountsUnauthenticatedRequests() throws Exception {
        double before = meterRegistry.counter("iam_authentication_failures").count();

        mockMvc.perform(get("/api/risk/advisory")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/actuator/prometheus")).andExpect(status().isOk());

        assertEquals(before + 1, meterRegistry.counter("iam_authentication_failures").count());
    }

    @Test
    void challengesForStepUpThenAllowsARecentGoldAcrToken() throws Exception {
        double challengesBefore = meterRegistry.counter("iam_step_up_challenges").count();
        when(riskScoringClient.score(any(Authentication.class), any()))
                .thenReturn(new RiskAssessment(0.9, false, "test-risk", "test-model", "test-features"));

        mockMvc.perform(get("/api/protected/check")
                        .with(jwt().jwt(token -> token
                                .subject("alice")
                                .claim("acr", "basic")
                                .claim("auth_time", Instant.now()))))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(
                        HttpHeaders.WWW_AUTHENTICATE,
                        "Bearer error=\"insufficient_user_authentication\", acr_values=\"gold\", max_age=\"300\""));

        mockMvc.perform(get("/api/protected/check")
                        .with(jwt().jwt(token -> token
                                .subject("alice")
                                .claim("acr", "gold")
                                .claim("auth_time", Instant.now()))))
                .andExpect(status().isOk());

        assertEquals(challengesBefore + 1, meterRegistry.counter("iam_step_up_challenges").count());
    }

    @Test
    void manuallySelectedResourceAlwaysRequiresFreshGoldAcr() throws Exception {
        mockMvc.perform(get("/api/protected/manual-step-up/check")
                        .with(jwt().jwt(token -> token
                                .subject("alice")
                                .claim("acr", "basic")
                                .claim("auth_time", Instant.now()))))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(
                        HttpHeaders.WWW_AUTHENTICATE,
                        "Bearer error=\"insufficient_user_authentication\", acr_values=\"gold\", max_age=\"300\""));

        mockMvc.perform(get("/api/protected/manual-step-up/check")
                        .with(jwt().jwt(token -> token
                                .subject("alice")
                                .claim("acr", "gold")
                                .claim("auth_time", Instant.now()))))
                .andExpect(status().isOk());
    }

    @Test
    void methodAnnotationRequiresFreshGoldAcrBeforeExecutingSensitiveOperation() throws Exception {
        double challengesBefore = meterRegistry.counter("iam_step_up_challenges").count();

        mockMvc.perform(get("/api/protected/method-step-up/check")
                        .with(jwt().jwt(token -> token
                                .subject("alice")
                                .claim("acr", "basic")
                                .claim("auth_time", Instant.now()))))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(
                        HttpHeaders.WWW_AUTHENTICATE,
                        "Bearer error=\"insufficient_user_authentication\", acr_values=\"gold\", max_age=\"300\""));

        mockMvc.perform(get("/api/protected/method-step-up/check")
                        .with(jwt().jwt(token -> token
                                .subject("alice")
                                .claim("acr", "gold")
                                .claim("auth_time", Instant.now()))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.note").value("Method-level step-up accepted."));

        assertEquals(challengesBefore + 1, meterRegistry.counter("iam_step_up_challenges").count());
    }
}