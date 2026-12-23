package com.adapter.ai.oauth.iam.risk.telemetry.privilegeescalation;

import com.adapter.ai.oauth.iam.redis.RedisVelocityStore;
import com.adapter.ai.oauth.iam.risk.RiskMetric;
import com.adapter.ai.oauth.iam.risk.RiskTelemetryEvent;
import com.adapter.ai.oauth.iam.risk.telemetry.MetricRiskTelemetryStrategy;
import java.util.Map;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

@Component
@Profile("live")
public class PrivilegeEscalationTelemetryStrategy extends MetricRiskTelemetryStrategy {

    public PrivilegeEscalationTelemetryStrategy(RedisVelocityStore velocityStore) {
        super(velocityStore, Map.of(
                RiskTelemetryEvent.Type.PRIVILEGED_ACTION,
                        new MetricMapping(RiskMetric.PRIVILEGED_ACTIONS, FIVE_MINUTES_MS),
                RiskTelemetryEvent.Type.SENSITIVE_GRANT,
                        new MetricMapping(RiskMetric.SENSITIVE_GRANTS, FIVE_MINUTES_MS)));
    }
}