package com.adapter.ai.oauth.iam.risk;

import com.adapter.ai.oauth.iam.redis.RedisVelocityStore;
import com.adapter.ai.oauth.iam.security.IamTenant;
import java.time.Clock;
import java.util.List;
import org.springframework.context.annotation.Profile;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

@Service
@Profile("live")
public class RiskTelemetryEventService {

    private static final long WINDOW_TTL_SECONDS = 900;
    private static final long FIVE_MINUTES_MS = 5 * 60 * 1_000L;
    private static final long FIFTEEN_MINUTES_MS = 15 * 60 * 1_000L;

    private final RedisVelocityStore velocityStore;
    private final Clock clock;

    public RiskTelemetryEventService(RedisVelocityStore velocityStore, Clock clock) {
        this.velocityStore = velocityStore;
        this.clock = clock;
    }

    public EventReceipt record(Authentication authentication, RiskTelemetryEvent event) {
        String tenantId = IamTenant.requireTenantId(authentication);
        long now = clock.millis();

        if (event.type() == RiskTelemetryEvent.Type.FAILED_LOGIN) {
            if (!StringUtils.hasText(event.sourceId())) {
                throw new IllegalArgumentException("sourceId is required for failed-login telemetry");
            }
            RedisVelocityStore.VelocityResult failedLogin = velocityStore.recordEvent(
                    tenantId,
                    event.sourceId(),
                    RiskMetric.FAILED_LOGINS_FROM_SOURCE,
                    event.eventId(),
                    now,
                    FIVE_MINUTES_MS,
                    WINDOW_TTL_SECONDS);
            RedisVelocityStore.VelocityResult distinctAccount = velocityStore.recordEvent(
                    tenantId,
                    event.sourceId(),
                    RiskMetric.DISTINCT_ACCOUNTS_FROM_SOURCE,
                    event.eventId() + ":distinct-account",
                    event.subjectId(),
                    now,
                    FIVE_MINUTES_MS,
                    WINDOW_TTL_SECONDS);
            return new EventReceipt(event.type(), List.of(failedLogin.windowCount(), distinctAccount.windowCount()));
        }

        String metric = metricFor(event.type());
        long windowMs = windowMsFor(event.type());
        RedisVelocityStore.VelocityResult recorded = velocityStore.recordEvent(
                tenantId,
                event.subjectId(),
                metric,
                event.eventId(),
                now,
                windowMs,
                Math.max(WINDOW_TTL_SECONDS, windowMs / 1_000));
        return new EventReceipt(event.type(), List.of(recorded.windowCount()));
    }

    private static String metricFor(RiskTelemetryEvent.Type type) {
        return switch (type) {
            case IMPOSSIBLE_TRAVEL -> RiskMetric.IMPOSSIBLE_TRAVEL;
            case NEW_ASN -> RiskMetric.NEW_ASN;
            case NEW_DEVICE -> RiskMetric.NEW_DEVICE;
            case OAUTH_EXCHANGE -> RiskMetric.OAUTH_EXCHANGES;
            case UNUSUAL_SCOPES -> RiskMetric.UNUSUAL_SCOPES;
            case PRIVILEGED_ACTION -> RiskMetric.PRIVILEGED_ACTIONS;
            case SENSITIVE_GRANT -> RiskMetric.SENSITIVE_GRANTS;
            case MFA_PUSH_ATTEMPT -> RiskMetric.MFA_PUSH_ATTEMPTS;
            case MFA_PUSH_DENIAL -> RiskMetric.MFA_PUSH_DENIALS;
            case FAILED_LOGIN -> throw new IllegalArgumentException("Failed login requires source-scoped handling");
        };
    }

    private static long windowMsFor(RiskTelemetryEvent.Type type) {
        return switch (type) {
            case IMPOSSIBLE_TRAVEL, NEW_ASN, NEW_DEVICE, MFA_PUSH_ATTEMPT, MFA_PUSH_DENIAL -> FIFTEEN_MINUTES_MS;
            default -> FIVE_MINUTES_MS;
        };
    }

    public record EventReceipt(RiskTelemetryEvent.Type type, List<Long> windowCounts) {
        public EventReceipt {
            windowCounts = List.copyOf(windowCounts);
        }
    }
}