package io.github.manonworldrepository.oauth.iam.risk;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

@Service
@Profile("live")
public class OpenAiCompatibleRiskAdvisor implements RiskAdvisor {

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
    private final String chatCompletionsPath;

    public OpenAiCompatibleRiskAdvisor(
            RestClient aiProviderRestClient,
            ObjectMapper objectMapper,
            @Value("${iam.ai.model:qwen2.5:0.5b}") String model,
            @Value("${iam.ai.chat-completions-path:/v1/chat/completions}") String chatCompletionsPath) {
        this.restClient = aiProviderRestClient;
        this.objectMapper = objectMapper;
        this.model = model;
        this.chatCompletionsPath = chatCompletionsPath;
    }

    @Override
    public RiskAdvisory advise(RiskSignals signals, RiskDecision deterministicDecision) {
        Objects.requireNonNull(signals, "signals");
        Objects.requireNonNull(deterministicDecision, "deterministicDecision");
        String input = toJson(new AdvisoryInput(signals, deterministicDecision));
        Map<String, Object> request = Map.of(
                "model", model,
                "stream", false,
                "messages", List.of(
                        Map.of("role", "system", "content", SYSTEM_PROMPT),
                        Map.of("role", "user", "content", input)));
        Map<String, Object> response = restClient.post()
                .uri(chatCompletionsPath)
                .body(request)
                .retrieve()
                .body(new ParameterizedTypeReference<>() {});
        String content = responseContent(response);

        if (content == null || content.isBlank()) {
            throw new IllegalStateException("AI provider returned no advisory content");
        }
        RiskAdvisory advisory;
        try {
            advisory = objectMapper.readValue(content, RiskAdvisory.class);
        } catch (JacksonException exception) {
            throw new IllegalStateException("AI provider returned an invalid structured advisory", exception);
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

    private static String responseContent(Map<String, Object> response) {
        if (response == null || !(response.get("choices") instanceof List<?> choices) || choices.isEmpty()) {
            return null;
        }
        Object firstChoice = choices.getFirst();
        if (!(firstChoice instanceof Map<?, ?> choice)
                || !(choice.get("message") instanceof Map<?, ?> message)
                || !(message.get("content") instanceof String content)) {
            return null;
        }
        return content;
    }

    private static void validate(RiskAdvisory advisory) {
        if (advisory == null
                || advisory.summary() == null
                || advisory.summary().isBlank()
                || advisory.summary().length() > 300
                || advisory.summary().codePoints().anyMatch(Character::isISOControl)
                || advisory.recommendation() == null) {
            throw new IllegalStateException("AI provider advisory failed validation");
        }
        try {
            SuggestedAction.valueOf(advisory.recommendation());
        } catch (IllegalArgumentException exception) {
            throw new IllegalStateException("AI provider returned an unsupported recommendation", exception);
        }
    }

    private enum SuggestedAction {
        MONITOR,
        RATE_LIMIT_SOURCE_AND_SUPPRESS_ACCOUNT_LOCKOUT,
        STEP_UP_AND_REVIEW_SESSION,
        THROTTLE_CLIENT_AND_ALERT_OWNER,
        HOLD_PRIVILEGE_CHANGE_FOR_APPROVAL,
        STOP_PUSHES_AND_USE_ALTERNATE_FACTOR
    }

    private record AdvisoryInput(RiskSignals signals, RiskDecision deterministicFindings) {}

}