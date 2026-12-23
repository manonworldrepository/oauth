package com.adapter.ai.oauth.iam.risk;

import java.util.List;
import java.util.Objects;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

@Service
@Profile("live")
public class OllamaRiskAdvisor {

    private static final String SYSTEM_PROMPT = """
            You are an IAM risk-advisory assistant. Analyze only the aggregate signal counts and deterministic findings in the user message.
            Do not make access decisions, change policies, or claim that an action was executed.
            Return one JSON object with exactly two fields: summary (a short plain-language explanation, at most 300 characters)
            and recommendation (one of MONITOR, RATE_LIMIT_SOURCE_AND_SUPPRESS_ACCOUNT_LOCKOUT, STEP_UP_AND_REVIEW_SESSION,
            THROTTLE_CLIENT_AND_ALERT_OWNER, HOLD_PRIVILEGE_CHANGE_FOR_APPROVAL, STOP_PUSHES_AND_USE_ALTERNATE_FACTOR).
            Use MONITOR when the deterministic findings contain no threat. Never include identifiers, credentials, or invented telemetry.
            """;

    private final RestClient restClient;
    private final ObjectMapper objectMapper;
    private final String model;

    public OllamaRiskAdvisor(
            RestClient restClient,
            ObjectMapper objectMapper,
            @Value("${iam.ai.ollama.model:qwen2.5:0.5b}") String model) {
        this.restClient = restClient;
        this.objectMapper = objectMapper;
        this.model = model;
    }

    public OllamaAdvisory advise(RiskSignals signals, RiskDecision deterministicDecision) {
        Objects.requireNonNull(signals, "signals");
        Objects.requireNonNull(deterministicDecision, "deterministicDecision");
        String input = toJson(new AdvisoryInput(signals, deterministicDecision));
        OllamaChatRequest request = new OllamaChatRequest(
                model,
                false,
                "json",
                List.of(new OllamaMessage("system", SYSTEM_PROMPT), new OllamaMessage("user", input)));
        OllamaChatResponse response = restClient.post()
                .uri("/api/chat")
                .body(request)
                .retrieve()
                .body(OllamaChatResponse.class);

        if (response == null || response.message() == null || response.message().content() == null) {
            throw new IllegalStateException("Ollama returned no advisory content");
        }
        OllamaAdvisory advisory;
        try {
            advisory = objectMapper.readValue(response.message().content(), OllamaAdvisory.class);
        } catch (JacksonException exception) {
            throw new IllegalStateException("Ollama returned an invalid structured advisory", exception);
        }
        validate(advisory);
        return advisory;
    }

    private String toJson(AdvisoryInput input) {
        try {
            return objectMapper.writeValueAsString(input);
        } catch (JacksonException exception) {
            throw new IllegalStateException("Could not serialize IAM risk features", exception);
        }
    }

    private static void validate(OllamaAdvisory advisory) {
        if (advisory == null
                || advisory.summary() == null
                || advisory.summary().isBlank()
                || advisory.summary().length() > 300
                || advisory.summary().codePoints().anyMatch(Character::isISOControl)
                || advisory.recommendation() == null) {
            throw new IllegalStateException("Ollama advisory failed validation");
        }
        try {
            SuggestedAction.valueOf(advisory.recommendation());
        } catch (IllegalArgumentException exception) {
            throw new IllegalStateException("Ollama returned an unsupported recommendation", exception);
        }
    }

    public record OllamaAdvisory(String summary, String recommendation) {}

    public enum SuggestedAction {
        MONITOR,
        RATE_LIMIT_SOURCE_AND_SUPPRESS_ACCOUNT_LOCKOUT,
        STEP_UP_AND_REVIEW_SESSION,
        THROTTLE_CLIENT_AND_ALERT_OWNER,
        HOLD_PRIVILEGE_CHANGE_FOR_APPROVAL,
        STOP_PUSHES_AND_USE_ALTERNATE_FACTOR
    }

    private record AdvisoryInput(RiskSignals signals, RiskDecision deterministicFindings) {}

    private record OllamaChatRequest(String model, boolean stream, String format, List<OllamaMessage> messages) {}

    private record OllamaMessage(String role, String content) {}

    private record OllamaChatResponse(OllamaMessage message) {}
}