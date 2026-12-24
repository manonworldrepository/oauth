package io.github.manonworldrepository.oauth.iam.risk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.content;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.ObjectMapper;

class OpenAiCompatibleRiskAdvisorTest {

    @Test
    void requestsJsonAdvisoryAndAcceptsOnlyAnAllowlistedRecommendation() {
        RestClient.Builder builder = RestClient.builder()
                .baseUrl("http://provider.test")
                .defaultHeader("Authorization", "Bearer test-api-key");
        MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
        server.expect(requestTo("http://provider.test/v1/chat/completions"))
                .andExpect(method(HttpMethod.POST))
                .andExpect(header("Authorization", "Bearer test-api-key"))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("\"model\":\"test-model\"")))
                .andExpect(content().string(org.hamcrest.Matchers.not(org.hamcrest.Matchers.containsString("test-token"))))
                .andRespond(withSuccess(
                        """
                        {"choices":[{"message":{"role":"assistant","content":"{\\"summary\\":\\"Normal activity\\",\\"recommendation\\":\\"MONITOR\\"}"}}]}
                        """,
                        MediaType.APPLICATION_JSON));
        OpenAiCompatibleRiskAdvisor advisor = new OpenAiCompatibleRiskAdvisor(
                builder.build(), new ObjectMapper(), "test-model", "/v1/chat/completions");

        RiskAdvisory result = advisor.advise(
                RiskSignals.baseline(),
                new IamRiskDecisionAgent((authentication, request) -> RiskSignals.baseline())
                        .evaluate(RiskSignals.baseline()));

        assertEquals("MONITOR", result.recommendation());
        server.verify();
    }

    @Test
    void rejectsUnsupportedModelRecommendation() {
        RestClient.Builder builder = RestClient.builder().baseUrl("http://provider.test");
        MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
        server.expect(requestTo("http://provider.test/v1/chat/completions"))
                .andRespond(withSuccess(
                        """
                        {"choices":[{"message":{"role":"assistant","content":"{\\"summary\\":\\"Apply the change\\",\\"recommendation\\":\\"GRANT_ADMIN\\"}"}}]}
                        """,
                        MediaType.APPLICATION_JSON));
        OpenAiCompatibleRiskAdvisor advisor = new OpenAiCompatibleRiskAdvisor(
                builder.build(), new ObjectMapper(), "test-model", "/v1/chat/completions");

        assertThrows(IllegalStateException.class, () -> advisor.advise(
                RiskSignals.baseline(),
                new IamRiskDecisionAgent((authentication, request) -> RiskSignals.baseline())
                        .evaluate(RiskSignals.baseline())));
        server.verify();
    }
}