package io.github.manonworldrepository.oauth.iam.risk.telemetry.credentialstuffing;

import io.github.manonworldrepository.oauth.iam.redis.RedisVelocityStore;
import io.github.manonworldrepository.oauth.iam.risk.RiskMetric;
import io.github.manonworldrepository.oauth.iam.risk.RiskTelemetryEvent;
import io.github.manonworldrepository.oauth.iam.risk.telemetry.MetricRiskTelemetryStrategy;
import io.github.manonworldrepository.oauth.iam.risk.telemetry.RiskTelemetryStrategy;
import java.util.List;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

@Component
@Profile("live")
public class CredentialStuffingTelemetryStrategy implements RiskTelemetryStrategy {

    private final RedisVelocityStore velocityStore;

    public CredentialStuffingTelemetryStrategy(RedisVelocityStore velocityStore) {
        this.velocityStore = velocityStore;
    }

    @Override
    public boolean supports(RiskTelemetryEvent.Type type) {
        return type == RiskTelemetryEvent.Type.FAILED_LOGIN;
    }

    @Override
    public List<Long> record(String tenantId, RiskTelemetryEvent event, long timestamp) {
        if (!StringUtils.hasText(event.sourceId())) {
            throw new IllegalArgumentException("sourceId is required for failed-login telemetry");
        }
        RedisVelocityStore.VelocityResult failedLogin = velocityStore.recordEvent(
                tenantId,
                event.sourceId(),
                RiskMetric.FAILED_LOGINS_FROM_SOURCE,
                event.eventId(),
                timestamp,
                MetricRiskTelemetryStrategy.FIVE_MINUTES_MS,
                MetricRiskTelemetryStrategy.WINDOW_TTL_SECONDS);
        RedisVelocityStore.VelocityResult distinctAccount = velocityStore.recordEvent(
                tenantId,
                event.sourceId(),
                RiskMetric.DISTINCT_ACCOUNTS_FROM_SOURCE,
                event.eventId() + ":distinct-account",
                event.subjectId(),
                timestamp,
                MetricRiskTelemetryStrategy.FIVE_MINUTES_MS,
                MetricRiskTelemetryStrategy.WINDOW_TTL_SECONDS);
        return List.of(failedLogin.windowCount(), distinctAccount.windowCount());
    }
}