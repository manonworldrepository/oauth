package com.adapter.ai.oauth.iam.risk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.adapter.ai.oauth.iam.redis.RedisVelocityStore;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

class RiskTelemetryEventServiceTest {

    private static final long NOW = 1_750_000_000_000L;

    @Test
    void recordsFailedLoginCountAndDistinctAccountsWithinTheVerifiedTenant() {
        RedisVelocityStore store = mock(RedisVelocityStore.class);
        when(store.recordEvent("tenant-a", "203.0.113.8", RiskMetric.FAILED_LOGINS_FROM_SOURCE,
                "event-1", NOW, 300_000, 900))
                .thenReturn(new RedisVelocityStore.VelocityResult(false, 1));
        when(store.recordEvent("tenant-a", "203.0.113.8", RiskMetric.DISTINCT_ACCOUNTS_FROM_SOURCE,
                "event-1:distinct-account", "alice", NOW, 300_000, 900))
                .thenReturn(new RedisVelocityStore.VelocityResult(false, 1));
        RiskTelemetryEventService service = new RiskTelemetryEventService(
                store, Clock.fixed(Instant.ofEpochMilli(NOW), ZoneOffset.UTC));

        var receipt = service.record(
                authentication(),
                new RiskTelemetryEvent("alice", "event-1", RiskTelemetryEvent.Type.FAILED_LOGIN, "203.0.113.8"));

        assertEquals(List.of(1L, 1L), receipt.windowCounts());
        verify(store).recordEvent("tenant-a", "203.0.113.8", RiskMetric.FAILED_LOGINS_FROM_SOURCE,
                "event-1", NOW, 300_000, 900);
        verify(store).recordEvent("tenant-a", "203.0.113.8", RiskMetric.DISTINCT_ACCOUNTS_FROM_SOURCE,
                "event-1:distinct-account", "alice", NOW, 300_000, 900);
    }

    private static JwtAuthenticationToken authentication() {
        Jwt jwt = Jwt.withTokenValue("test-token")
                .header("alg", "none")
                .subject("writer-subject")
                .claim("tenant_id", "tenant-a")
                .build();
        return new JwtAuthenticationToken(jwt);
    }
}