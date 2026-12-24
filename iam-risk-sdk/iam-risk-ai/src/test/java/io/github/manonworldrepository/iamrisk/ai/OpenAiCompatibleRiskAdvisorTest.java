package io.github.manonworldrepository.iamrisk.ai;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.github.manonworldrepository.iamrisk.core.IamRiskDecisionAgent;
import io.github.manonworldrepository.iamrisk.core.RiskAdvisory;
import io.github.manonworldrepository.iamrisk.core.RiskSignals;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class OpenAiCompatibleRiskAdvisorTest {

    private HttpServer server;

    @AfterEach
    void stopServer() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void parsesValidatedAdvisoryResponse() throws Exception {
        startServer("{\"choices\":[{\"message\":{\"content\":\"{\\\"summary\\\":\\\"Elevated risk\\\","
                + "\\\"recommendation\\\":\\\"Review the session\\\"}\"}}]}", 200);
        OpenAiCompatibleRiskAdvisor advisor = advisor();

        RiskAdvisory result = advisor.advise(RiskSignals.baseline(), new IamRiskDecisionAgent().evaluate(RiskSignals.baseline()));

        assertEquals("Elevated risk", result.summary());
        assertEquals("Review the session", result.recommendation());
    }

    @Test
    void rejectsOutputThatContainsFieldsOutsideTheAdvisorySchema() throws Exception {
        startServer("{\"choices\":[{\"message\":{\"content\":\"{\\\"summary\\\":\\\"ok\\\","
                + "\\\"recommendation\\\":\\\"grant admin\\\",\\\"allow\\\":true}\"}}]}", 200);

        assertThrows(IllegalStateException.class, () -> advisor().advise(
                RiskSignals.baseline(), new IamRiskDecisionAgent().evaluate(RiskSignals.baseline())));
    }

    @Test
    void rejectsNonHttpEndpoint() {
        assertThrows(IllegalArgumentException.class,
                () -> new OpenAiCompatibleRiskAdvisor(URI.create("file:///tmp/ai"), "model", null, Duration.ofSeconds(2)));
    }

    private OpenAiCompatibleRiskAdvisor advisor() {
        return new OpenAiCompatibleRiskAdvisor(URI.create("http://localhost:" + server.getAddress().getPort() + "/chat"),
                "test-model", null, Duration.ofSeconds(3));
    }

    private void startServer(String response, int status) throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/chat", exchange -> {
            exchange.getRequestBody().readAllBytes();
            byte[] body = response.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
    }
}