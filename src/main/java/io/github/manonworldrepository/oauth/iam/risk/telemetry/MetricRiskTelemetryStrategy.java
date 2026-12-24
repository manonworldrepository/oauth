package io.github.manonworldrepository.oauth.iam.risk.telemetry;

import io.github.manonworldrepository.oauth.iam.redis.RedisVelocityStore;
import io.github.manonworldrepository.oauth.iam.risk.RiskTelemetryEvent;
import java.util.List;
import java.util.Map;
import java.util.Objects;

public abstract class MetricRiskTelemetryStrategy implements RiskTelemetryStrategy {

    public static final long WINDOW_TTL_SECONDS = 900;
    public static final long FIVE_MINUTES_MS = 5 * 60 * 1_000L;
    public static final long FIFTEEN_MINUTES_MS = 15 * 60 * 1_000L;

    private final RedisVelocityStore velocityStore;
    private final Map<RiskTelemetryEvent.Type, MetricMapping> mappings;

    protected MetricRiskTelemetryStrategy(
            RedisVelocityStore velocityStore,
            Map<RiskTelemetryEvent.Type, MetricMapping> mappings) {
        this.velocityStore = Objects.requireNonNull(velocityStore, "velocityStore");
        this.mappings = Map.copyOf(mappings);
        if (this.mappings.isEmpty()) {
            throw new IllegalArgumentException("At least one telemetry metric mapping is required");
        }
    }

    @Override
    public final boolean supports(RiskTelemetryEvent.Type type) {
        return mappings.containsKey(type);
    }

    @Override
    public final List<Long> record(String tenantId, RiskTelemetryEvent event, long timestamp) {
        MetricMapping mapping = mappings.get(event.type());
        if (mapping == null) {
            throw new IllegalArgumentException("Unsupported telemetry event type: " + event.type());
        }
        RedisVelocityStore.VelocityResult result = velocityStore.recordEvent(
                tenantId,
                event.subjectId(),
                mapping.metric(),
                event.eventId(),
                timestamp,
                mapping.windowMs(),
                Math.max(WINDOW_TTL_SECONDS, mapping.windowMs() / 1_000));
        return List.of(result.windowCount());
    }

    public record MetricMapping(String metric, long windowMs) {
        public MetricMapping {
            Objects.requireNonNull(metric, "metric");
            if (metric.isBlank()) {
                throw new IllegalArgumentException("metric must not be blank");
            }
            if (windowMs <= 0) {
                throw new IllegalArgumentException("windowMs must be positive");
            }
        }
    }
}