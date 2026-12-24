package io.github.manonworldrepository.oauth.iam.risk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import io.github.manonworldrepository.oauth.iam.redis.RedisVelocityStore;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

class RedisRiskSignalsProviderTest {

    private static final long NOW = 1_750_000_000_000L;

    @Test
    void buildsSignalsFromTenantScopedRedisWindows() {
        RedisVelocityStore store = mock(RedisVelocityStore.class);
        Clock clock = Clock.fixed(Instant.ofEpochMilli(NOW), ZoneOffset.UTC);
        RedisRiskSignalsProvider provider = new RedisRiskSignalsProvider(store, clock);
        JwtAuthenticationToken authentication = authentication();
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("203.0.113.8");

        when(store.countWindow("tenant-a", "203.0.113.8", RiskMetric.FAILED_LOGINS_FROM_SOURCE, NOW, 300_000))
                .thenReturn(11L);
        when(store.countWindow("tenant-a", "203.0.113.8", RiskMetric.DISTINCT_ACCOUNTS_FROM_SOURCE, NOW, 300_000))
                .thenReturn(6L);
        when(store.countWindow("tenant-a", "user-subject", RiskMetric.IMPOSSIBLE_TRAVEL, NOW, 900_000))
                .thenReturn(1L);
        when(store.countWindow("tenant-a", "user-subject", RiskMetric.OAUTH_EXCHANGES, NOW, 300_000))
                .thenReturn(53L);
        when(store.countWindow("tenant-a", "user-subject", RiskMetric.MFA_PUSH_ATTEMPTS, NOW, 900_000))
                .thenReturn(5L);
        when(store.countWindow("tenant-a", "user-subject", RiskMetric.MFA_PUSH_DENIALS, NOW, 900_000))
                .thenReturn(3L);

        RiskSignals signals = provider.getSignals(authentication, request);

        assertEquals(11, signals.failedLoginsFromSource5m());
        assertEquals(6, signals.distinctAccountsFromSource5m());
        assertTrue(signals.impossibleTravel());
        assertEquals(53, signals.oauthExchanges5m());
        assertEquals(5, signals.mfaPushAttempts15m());
        assertEquals(3, signals.mfaPushDenials15m());
    }

    private static JwtAuthenticationToken authentication() {
        Jwt jwt = Jwt.withTokenValue("test-token")
                .header("alg", "none")
                .subject("user-subject")
                .claim("tenant_id", "tenant-a")
                .build();
        return new JwtAuthenticationToken(jwt);
    }
}