package io.github.manonworldrepository.iamrisk.ai;

import io.github.manonworldrepository.iamrisk.core.RiskAdvisory;
import io.github.manonworldrepository.iamrisk.core.RiskAdvisor;
import io.github.manonworldrepository.iamrisk.core.RiskDecision;
import io.github.manonworldrepository.iamrisk.core.RiskSignals;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Optional provider adapter for OpenAI-compatible Chat Completions APIs. It produces advisory text only;
 * its output is never converted into an authorization decision or IAM mutation.
 */
public final class OpenAiCompatibleRiskAdvisor implements RiskAdvisor {

    private static final int MAX_RESPONSE_BYTES = 64 * 1024;
    private static final String SYSTEM_PROMPT = "You are an IAM security analyst. Return only a JSON object with exactly "
            + "two string fields: summary and recommendation. Give advice only. Never claim to grant access, "
            + "change roles, revoke tokens, or modify IAM configuration.";

    private final URI endpoint;
    private final String model;
    private final String apiKey;
    private final Duration timeout;
    private final HttpClient httpClient;
    private final ObjectMapper objectMapper;

    public OpenAiCompatibleRiskAdvisor(URI endpoint, String model, String apiKey, Duration timeout) {
        this(endpoint, model, apiKey, timeout, HttpClient.newBuilder().connectTimeout(timeout).build(), new ObjectMapper());
    }

    OpenAiCompatibleRiskAdvisor(
            URI endpoint, String model, String apiKey, Duration timeout,
            HttpClient httpClient, ObjectMapper objectMapper) {
        this.endpoint = requireEndpoint(endpoint);
        if (model == null || model.isBlank()) {
            throw new IllegalArgumentException("model must not be blank");
        }
        if (timeout == null || timeout.isZero() || timeout.isNegative()) {
            throw new IllegalArgumentException("timeout must be positive");
        }
        this.model = model;
        this.apiKey = apiKey == null || apiKey.isBlank() ? null : apiKey;
        this.timeout = timeout;
        this.httpClient = Objects.requireNonNull(httpClient, "httpClient");
        this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper");
    }

    @Override
    public RiskAdvisory advise(RiskSignals signals, RiskDecision deterministicDecision) {
        Objects.requireNonNull(signals, "signals");
        Objects.requireNonNull(deterministicDecision, "deterministicDecision");
        Map<String, Object> input = Map.of(
                "signals", signals,
                "deterministicDecision", Map.of(
                        "score", deterministicDecision.score(),
                        "stepUpRequired", deterministicDecision.stepUpRequired(),
                        "findings", deterministicDecision.findings()));
        Map<String, Object> body = Map.of(
                "model", model,
                "temperature", 0,
                "response_format", Map.of("type", "json_object"),
                "messages", List.of(
                        Map.of("role", "system", "content", SYSTEM_PROMPT),
                        Map.of("role", "user", "content", serialize(input))));

        HttpRequest.Builder requestBuilder = HttpRequest.newBuilder(endpoint)
                .timeout(timeout)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(serialize(body)));
        if (apiKey != null) {
            requestBuilder.header("Authorization", "Bearer " + apiKey);
        }

        try {
            HttpResponse<InputStream> response = httpClient.send(requestBuilder.build(), HttpResponse.BodyHandlers.ofInputStream());
            try (InputStream stream = response.body()) {
                byte[] responseBytes = stream.readNBytes(MAX_RESPONSE_BYTES + 1);
                if (responseBytes.length > MAX_RESPONSE_BYTES) {
                    throw new IllegalStateException("AI advisor response exceeded the configured size limit");
                }
                if (response.statusCode() < 200 || response.statusCode() >= 300) {
                    throw new IllegalStateException("AI advisor returned HTTP status " + response.statusCode());
                }
                return parseAdvisory(objectMapper.readTree(responseBytes));
            }
        } catch (IOException exception) {
            throw new IllegalStateException("Unable to read AI advisor response", exception);
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("AI advisor request was interrupted", exception);
        }
    }

    private RiskAdvisory parseAdvisory(JsonNode response) throws IOException {
        JsonNode content = response.path("choices").path(0).path("message").path("content");
        if (!content.isTextual()) {
            throw new IllegalStateException("AI advisor response did not contain text JSON content");
        }
        JsonNode advisory = objectMapper.readTree(content.textValue());
        if (!advisory.isObject() || advisory.size() != 2
                || !advisory.has("summary") || !advisory.has("recommendation")
                || !advisory.get("summary").isTextual() || !advisory.get("recommendation").isTextual()) {
            throw new IllegalStateException("AI advisor response did not match the required advisory schema");
        }
        try {
            return new RiskAdvisory(advisory.get("summary").textValue(), advisory.get("recommendation").textValue());
        } catch (NullPointerException | IllegalArgumentException exception) {
            throw new IllegalStateException("AI advisor response contained invalid advisory text", exception);
        }
    }

    private String serialize(Object value) {
        try {
            return objectMapper.writeValueAsString(value);
        } catch (IOException exception) {
            throw new IllegalStateException("Unable to encode AI advisor request", exception);
        }
    }

    private static URI requireEndpoint(URI endpoint) {
        Objects.requireNonNull(endpoint, "endpoint");
        String scheme = endpoint.getScheme();
        if (!endpoint.isAbsolute() || endpoint.getHost() == null
                || !("https".equalsIgnoreCase(scheme) || "http".equalsIgnoreCase(scheme))
                || endpoint.getUserInfo() != null) {
            throw new IllegalArgumentException("endpoint must be an absolute HTTP(S) URL without user info");
        }
        return endpoint;
    }
}