package io.github.manonworldrepository.oauth.iam.risk.telemetry.mfafatigue;

import io.github.manonworldrepository.oauth.iam.redis.RedisVelocityStore;
import io.github.manonworldrepository.oauth.iam.risk.RiskMetric;
import io.github.manonworldrepository.oauth.iam.risk.RiskTelemetryEvent;
import io.github.manonworldrepository.oauth.iam.risk.telemetry.MetricRiskTelemetryStrategy;
import java.util.Map;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

@Component
@Profile("live")
public class MfaFatigueTelemetryStrategy extends MetricRiskTelemetryStrategy {

    public MfaFatigueTelemetryStrategy(RedisVelocityStore velocityStore) {
        super(velocityStore, Map.of(
                RiskTelemetryEvent.Type.MFA_PUSH_ATTEMPT,
                        new MetricMapping(RiskMetric.MFA_PUSH_ATTEMPTS, FIFTEEN_MINUTES_MS),
                RiskTelemetryEvent.Type.MFA_PUSH_DENIAL,
                        new MetricMapping(RiskMetric.MFA_PUSH_DENIALS, FIFTEEN_MINUTES_MS)));
    }
}