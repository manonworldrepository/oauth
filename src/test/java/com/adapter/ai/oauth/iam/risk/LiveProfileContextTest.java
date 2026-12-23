package com.adapter.ai.oauth.iam.risk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.adapter.ai.oauth.iam.risk.controller.IamRiskDemoController;
import com.adapter.ai.oauth.iam.risk.controller.LiveProtectedResourceController;
import com.adapter.ai.oauth.iam.risk.controller.LiveRiskController;
import io.micrometer.core.instrument.MeterRegistry;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.ApplicationContext;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest(properties = {
        "iam.velocity.hmac-secret=local-test-secret-with-at-least-thirty-two-bytes",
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

    @Test
    void wiresLiveServicesWithoutEnablingTheSyntheticDemoController() {
        assertNotNull(applicationContext.getBean(LiveRiskController.class));
        assertNotNull(applicationContext.getBean(LiveProtectedResourceController.class));
        assertNotNull(applicationContext.getBean(RiskAwareAuthorizationManager.class));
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
}