package io.github.manonworldrepository.oauth.iam.risk;

import io.github.manonworldrepository.oauth.iam.risk.telemetry.RiskTelemetryStrategy;
import io.github.manonworldrepository.oauth.iam.security.IamTenant;
import java.time.Clock;
import java.util.Collections;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.springframework.context.annotation.Profile;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;

@Service
@Profile("live")
public class RiskTelemetryEventService {

    private final Map<RiskTelemetryEvent.Type, RiskTelemetryStrategy> strategies;
    private final Clock clock;

    public RiskTelemetryEventService(List<RiskTelemetryStrategy> strategies, Clock clock) {
        EnumMap<RiskTelemetryEvent.Type, RiskTelemetryStrategy> strategiesByType =
                new EnumMap<>(RiskTelemetryEvent.Type.class);
        for (RiskTelemetryStrategy strategy : strategies) {
            Objects.requireNonNull(strategy, "strategy");
            for (RiskTelemetryEvent.Type type : RiskTelemetryEvent.Type.values()) {
                if (strategy.supports(type)
                        && strategiesByType.putIfAbsent(type, strategy) != null) {
                    throw new IllegalArgumentException("Multiple telemetry strategies registered for " + type);
                }
            }
        }

        EnumSet<RiskTelemetryEvent.Type> missingStrategies = EnumSet.allOf(RiskTelemetryEvent.Type.class);
        missingStrategies.removeAll(strategiesByType.keySet());
        if (!missingStrategies.isEmpty()) {
            throw new IllegalArgumentException("Missing telemetry strategies for event types: " + missingStrategies);
        }
        this.strategies = Collections.unmodifiableMap(strategiesByType);
        this.clock = clock;
    }

    public EventReceipt record(Authentication authentication, RiskTelemetryEvent event) {
        String tenantId = IamTenant.requireTenantId(authentication);
        RiskTelemetryStrategy strategy = strategies.get(event.type());
        return new EventReceipt(event.type(), strategy.record(tenantId, event, clock.millis()));
    }

    public record EventReceipt(RiskTelemetryEvent.Type type, List<Long> windowCounts) {
        public EventReceipt {
            windowCounts = List.copyOf(windowCounts);
        }
    }
}