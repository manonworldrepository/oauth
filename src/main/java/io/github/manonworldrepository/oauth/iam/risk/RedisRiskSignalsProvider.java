package io.github.manonworldrepository.oauth.iam.risk;

import io.github.manonworldrepository.oauth.iam.redis.RedisVelocityStore;
import io.github.manonworldrepository.oauth.iam.security.IamTenant;
import java.time.Clock;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.context.annotation.Profile;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

@Component
@Profile("live")
public class RedisRiskSignalsProvider implements RiskSignalsProvider {

    private static final long FIVE_MINUTES_MS = 5 * 60 * 1_000L;
    private static final long FIFTEEN_MINUTES_MS = 15 * 60 * 1_000L;

    private final RedisVelocityStore velocityStore;
    private final Clock clock;

    public RedisRiskSignalsProvider(RedisVelocityStore velocityStore, Clock clock) {
        this.velocityStore = velocityStore;
        this.clock = clock;
    }

    @Override
    public RiskSignals getSignals(Authentication authentication, HttpServletRequest request) {
        String tenantId = IamTenant.requireTenantId(authentication);
        String subjectId = authentication.getName();
        String sourceId = request.getRemoteAddr();
        long now = clock.millis();

        return new RiskSignals(
                count(tenantId, sourceId, RiskMetric.FAILED_LOGINS_FROM_SOURCE, now, FIVE_MINUTES_MS),
                count(tenantId, sourceId, RiskMetric.DISTINCT_ACCOUNTS_FROM_SOURCE, now, FIVE_MINUTES_MS),
                exists(tenantId, subjectId, RiskMetric.IMPOSSIBLE_TRAVEL, now, FIFTEEN_MINUTES_MS),
                exists(tenantId, subjectId, RiskMetric.NEW_ASN, now, FIFTEEN_MINUTES_MS),
                exists(tenantId, subjectId, RiskMetric.NEW_DEVICE, now, FIFTEEN_MINUTES_MS),
                count(tenantId, subjectId, RiskMetric.OAUTH_EXCHANGES, now, FIVE_MINUTES_MS),
                exists(tenantId, subjectId, RiskMetric.UNUSUAL_SCOPES, now, FIVE_MINUTES_MS),
                count(tenantId, subjectId, RiskMetric.PRIVILEGED_ACTIONS, now, FIVE_MINUTES_MS),
                count(tenantId, subjectId, RiskMetric.SENSITIVE_GRANTS, now, FIVE_MINUTES_MS),
                count(tenantId, subjectId, RiskMetric.MFA_PUSH_ATTEMPTS, now, FIFTEEN_MINUTES_MS),
                count(tenantId, subjectId, RiskMetric.MFA_PUSH_DENIALS, now, FIFTEEN_MINUTES_MS));
    }

    private int count(String tenantId, String subjectId, String metric, long now, long windowMs) {
        return (int) Math.min(Integer.MAX_VALUE, velocityStore.countWindow(tenantId, subjectId, metric, now, windowMs));
    }

    private boolean exists(String tenantId, String subjectId, String metric, long now, long windowMs) {
        return velocityStore.countWindow(tenantId, subjectId, metric, now, windowMs) > 0;
    }
}