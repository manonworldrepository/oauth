package io.github.manonworldrepository.oauth.iam.risk;

import java.net.URI;
import java.time.Duration;
import java.util.Objects;
import java.util.Set;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;

@Service
@Profile("live")
public class OpenAiCompatibleRiskAdvisor implements RiskAdvisor {

    private static final Set<String> ALLOWED_RECOMMENDATIONS = Set.of(
            "MONITOR",
            "RATE_LIMIT_SOURCE_AND_SUPPRESS_ACCOUNT_LOCKOUT",
            "STEP_UP_AND_REVIEW_SESSION",
            "THROTTLE_CLIENT_AND_ALERT_OWNER",
            "HOLD_PRIVILEGE_CHANGE_FOR_APPROVAL",
            "STOP_PUSHES_AND_USE_ALTERNATE_FACTOR");

    private final io.github.manonworldrepository.iamrisk.core.RiskAdvisor sdkAdvisor;

    @Autowired
    public OpenAiCompatibleRiskAdvisor(
            @Value("${iam.ai.base-url:http://localhost:11434}") String baseUrl,
            @Value("${iam.ai.chat-completions-path:/v1/chat/completions}") String chatCompletionsPath,
            @Value("${iam.ai.model:qwen2.5:0.5b}") String model,
            @Value("${iam.ai.api-key:}") String apiKey,
            @Value("${iam.ai.read-timeout:8s}") Duration timeout) {
        this(new io.github.manonworldrepository.iamrisk.ai.OpenAiCompatibleRiskAdvisor(
                endpoint(baseUrl, chatCompletionsPath), model, apiKey, timeout));
    }

    OpenAiCompatibleRiskAdvisor(io.github.manonworldrepository.iamrisk.core.RiskAdvisor sdkAdvisor) {
        this.sdkAdvisor = Objects.requireNonNull(sdkAdvisor, "sdkAdvisor");
    }

    @Override
    public RiskAdvisory advise(RiskSignals signals, RiskDecision deterministicDecision) {
        Objects.requireNonNull(signals, "signals");
        Objects.requireNonNull(deterministicDecision, "deterministicDecision");
        io.github.manonworldrepository.iamrisk.core.RiskAdvisory advisory = sdkAdvisor.advise(
                toSdkSignals(signals), toSdkDecision(deterministicDecision));
        validate(advisory);
        return new RiskAdvisory(advisory.summary(), advisory.recommendation());
    }

    private static io.github.manonworldrepository.iamrisk.core.RiskSignals toSdkSignals(RiskSignals signals) {
        return new io.github.manonworldrepository.iamrisk.core.RiskSignals(
                signals.failedLoginsFromSource5m(),
                signals.distinctAccountsFromSource5m(),
                signals.impossibleTravel(),
                signals.newAsn(),
                signals.newDevice(),
                signals.oauthExchanges5m(),
                signals.unusualScopes(),
                signals.privilegedActions5m(),
                signals.sensitiveGrants5m(),
                signals.mfaPushAttempts15m(),
                signals.mfaPushDenials15m());
    }

    private static io.github.manonworldrepository.iamrisk.core.RiskDecision toSdkDecision(RiskDecision decision) {
        return new io.github.manonworldrepository.iamrisk.core.RiskDecision(
                decision.score(),
                decision.stepUpRequired(),
                decision.findings().stream()
                        .map(finding -> new io.github.manonworldrepository.iamrisk.core.RiskDecision.Finding(
                                io.github.manonworldrepository.iamrisk.core.RiskDecision.Threat.valueOf(
                                        finding.threat().name()),
                                finding.score(),
                                io.github.manonworldrepository.iamrisk.core.RiskDecision.Recommendation.valueOf(
                                        finding.recommendation().name()),
                                finding.reasonCode()))
                        .toList(),
                decision.agentVersion(),
                decision.featureSchemaVersion());
    }

    private static void validate(io.github.manonworldrepository.iamrisk.core.RiskAdvisory advisory) {
        if (advisory == null
                || advisory.summary() == null
                || advisory.summary().isBlank()
                || advisory.summary().length() > 300
                || advisory.summary().codePoints().anyMatch(Character::isISOControl)
                || advisory.recommendation() == null
                || !ALLOWED_RECOMMENDATIONS.contains(advisory.recommendation())) {
            throw new IllegalStateException("AI provider advisory failed validation");
        }
    }

    private static URI endpoint(String baseUrl, String path) {
        Objects.requireNonNull(baseUrl, "baseUrl");
        Objects.requireNonNull(path, "path");
        String normalizedBase = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        String normalizedPath = path.startsWith("/") ? path : "/" + path;
        return URI.create(normalizedBase + normalizedPath);
    }

}