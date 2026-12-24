package io.github.manonworldrepository.oauth.iam.risk.telemetry.nhi;

import io.github.manonworldrepository.oauth.iam.redis.RedisVelocityStore;
import io.github.manonworldrepository.oauth.iam.risk.RiskMetric;
import io.github.manonworldrepository.oauth.iam.risk.RiskTelemetryEvent;
import io.github.manonworldrepository.oauth.iam.risk.telemetry.MetricRiskTelemetryStrategy;
import java.util.Map;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

@Component
@Profile("live")
public class NhiRunawayTelemetryStrategy extends MetricRiskTelemetryStrategy {

    public NhiRunawayTelemetryStrategy(RedisVelocityStore velocityStore) {
        super(velocityStore, Map.of(
                RiskTelemetryEvent.Type.OAUTH_EXCHANGE,
                        new MetricMapping(RiskMetric.OAUTH_EXCHANGES, FIVE_MINUTES_MS),
                RiskTelemetryEvent.Type.UNUSUAL_SCOPES,
                        new MetricMapping(RiskMetric.UNUSUAL_SCOPES, FIVE_MINUTES_MS)));
    }
}