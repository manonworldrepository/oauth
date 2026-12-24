package io.github.manonworldrepository.oauth.iam.risk.telemetry.sessionhijacking;

import io.github.manonworldrepository.oauth.iam.redis.RedisVelocityStore;
import io.github.manonworldrepository.oauth.iam.risk.RiskMetric;
import io.github.manonworldrepository.oauth.iam.risk.RiskTelemetryEvent;
import io.github.manonworldrepository.oauth.iam.risk.telemetry.MetricRiskTelemetryStrategy;
import java.util.Map;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

@Component
@Profile("live")
public class SessionHijackingTelemetryStrategy extends MetricRiskTelemetryStrategy {

    public SessionHijackingTelemetryStrategy(RedisVelocityStore velocityStore) {
        super(velocityStore, Map.of(
                RiskTelemetryEvent.Type.IMPOSSIBLE_TRAVEL,
                        new MetricMapping(RiskMetric.IMPOSSIBLE_TRAVEL, FIFTEEN_MINUTES_MS),
                RiskTelemetryEvent.Type.NEW_ASN,
                        new MetricMapping(RiskMetric.NEW_ASN, FIFTEEN_MINUTES_MS),
                RiskTelemetryEvent.Type.NEW_DEVICE,
                        new MetricMapping(RiskMetric.NEW_DEVICE, FIFTEEN_MINUTES_MS)));
    }
}