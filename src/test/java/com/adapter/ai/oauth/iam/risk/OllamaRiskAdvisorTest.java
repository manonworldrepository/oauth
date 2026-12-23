package com.adapter.ai.oauth.iam.risk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.content;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.ObjectMapper;

class OllamaRiskAdvisorTest {

    @Test
    void requestsJsonAdvisoryAndAcceptsOnlyAnAllowlistedRecommendation() {
        RestClient.Builder builder = RestClient.builder().baseUrl("http://ollama.test");
        MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
        server.expect(requestTo("http://ollama.test/api/chat"))
                .andExpect(method(HttpMethod.POST))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("\"format\":\"json\"")))
                .andExpect(content().string(org.hamcrest.Matchers.not(org.hamcrest.Matchers.containsString("access-token"))))
                .andRespond(withSuccess(
                        """
                        {"message":{"role":"assistant","content":"{\\"summary\\":\\"Normal activity\\",\\"recommendation\\":\\"MONITOR\\"}"}}
                        """,
                        MediaType.APPLICATION_JSON));
        OllamaRiskAdvisor advisor = new OllamaRiskAdvisor(builder.build(), new ObjectMapper(), "test-model");

        OllamaRiskAdvisor.OllamaAdvisory result = advisor.advise(
                RiskSignals.baseline(),
                new IamRiskDecisionAgent((authentication, request) -> RiskSignals.baseline())
                        .evaluate(RiskSignals.baseline()));

        assertEquals("MONITOR", result.recommendation());
        server.verify();
    }

    @Test
    void rejectsUnsupportedModelRecommendation() {
        RestClient.Builder builder = RestClient.builder().baseUrl("http://ollama.test");
        MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
        server.expect(requestTo("http://ollama.test/api/chat"))
                .andRespond(withSuccess(
                        """
                        {"message":{"role":"assistant","content":"{\\"summary\\":\\"Apply the change\\",\\"recommendation\\":\\"GRANT_ADMIN\\"}"}}
                        """,
                        MediaType.APPLICATION_JSON));
        OllamaRiskAdvisor advisor = new OllamaRiskAdvisor(builder.build(), new ObjectMapper(), "test-model");

        assertThrows(IllegalStateException.class, () -> advisor.advise(
                RiskSignals.baseline(),
                new IamRiskDecisionAgent((authentication, request) -> RiskSignals.baseline())
                        .evaluate(RiskSignals.baseline())));
        server.verify();
    }
}