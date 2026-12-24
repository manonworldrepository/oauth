package io.github.manonworldrepository.oauth.iam.risk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import io.github.manonworldrepository.oauth.iam.redis.RedisVelocityStore;
import io.github.manonworldrepository.oauth.iam.risk.telemetry.MetricRiskTelemetryStrategy;
import io.github.manonworldrepository.oauth.iam.risk.telemetry.RiskTelemetryStrategy;
import io.github.manonworldrepository.oauth.iam.risk.telemetry.credentialstuffing.CredentialStuffingTelemetryStrategy;
import io.github.manonworldrepository.oauth.iam.risk.telemetry.mfafatigue.MfaFatigueTelemetryStrategy;
import io.github.manonworldrepository.oauth.iam.risk.telemetry.nhi.NhiRunawayTelemetryStrategy;
import io.github.manonworldrepository.oauth.iam.risk.telemetry.privilegeescalation.PrivilegeEscalationTelemetryStrategy;
import io.github.manonworldrepository.oauth.iam.risk.telemetry.sessionhijacking.SessionHijackingTelemetryStrategy;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

class RiskTelemetryEventServiceTest {

    private static final long NOW = 1_750_000_000_000L;

    @ParameterizedTest
    @MethodSource("metricEvents")
    void dispatchesEventsToTheMatchingThreatStrategy(
            RiskTelemetryEvent.Type type, String metric, long windowMs) {
        RedisVelocityStore store = mock(RedisVelocityStore.class);
        long ttlSeconds = Math.max(MetricRiskTelemetryStrategy.WINDOW_TTL_SECONDS, windowMs / 1_000);
        when(store.recordEvent("tenant-a", "alice", metric, "event-1", NOW, windowMs, ttlSeconds))
                .thenReturn(new RedisVelocityStore.VelocityResult(false, 7));
        RiskTelemetryEventService service = service(store);

        var receipt = service.record(
                authentication(), new RiskTelemetryEvent("alice", "event-1", type, null));

        assertEquals(type, receipt.type());
        assertEquals(List.of(7L), receipt.windowCounts());
        verify(store).recordEvent("tenant-a", "alice", metric, "event-1", NOW, windowMs, ttlSeconds);
    }

    @Test
    void recordsFailedLoginCountAndDistinctAccountsWithinTheVerifiedTenant() {
        RedisVelocityStore store = mock(RedisVelocityStore.class);
        when(store.recordEvent("tenant-a", "203.0.113.8", RiskMetric.FAILED_LOGINS_FROM_SOURCE,
                "event-1", NOW, 300_000, 900))
                .thenReturn(new RedisVelocityStore.VelocityResult(false, 1));
        when(store.recordEvent("tenant-a", "203.0.113.8", RiskMetric.DISTINCT_ACCOUNTS_FROM_SOURCE,
                "event-1:distinct-account", "alice", NOW, 300_000, 900))
                .thenReturn(new RedisVelocityStore.VelocityResult(false, 1));
        RiskTelemetryEventService service = service(store);

        var receipt = service.record(
                authentication(),
                new RiskTelemetryEvent("alice", "event-1", RiskTelemetryEvent.Type.FAILED_LOGIN, "203.0.113.8"));

        assertEquals(List.of(1L, 1L), receipt.windowCounts());
        verify(store).recordEvent("tenant-a", "203.0.113.8", RiskMetric.FAILED_LOGINS_FROM_SOURCE,
                "event-1", NOW, 300_000, 900);
        verify(store).recordEvent("tenant-a", "203.0.113.8", RiskMetric.DISTINCT_ACCOUNTS_FROM_SOURCE,
                "event-1:distinct-account", "alice", NOW, 300_000, 900);
    }

    @Test
    void rejectsFailedLoginWithoutSourceBeforeWritingTelemetry() {
        RedisVelocityStore store = mock(RedisVelocityStore.class);

        assertThrows(IllegalArgumentException.class, () -> service(store).record(
                authentication(),
                new RiskTelemetryEvent("alice", "event-1", RiskTelemetryEvent.Type.FAILED_LOGIN, null)));

        verifyNoInteractions(store);
    }

    @Test
    void rejectsDuplicateStrategiesForAnEventType() {
        RedisVelocityStore store = mock(RedisVelocityStore.class);
        RiskTelemetryStrategy strategy = new CredentialStuffingTelemetryStrategy(store);

        assertThrows(IllegalArgumentException.class, () -> new RiskTelemetryEventService(
                List.of(strategy, new CredentialStuffingTelemetryStrategy(store)),
                Clock.fixed(Instant.ofEpochMilli(NOW), ZoneOffset.UTC)));
    }

    @Test
    void rejectsMissingStrategiesForEventTypes() {
        assertThrows(IllegalArgumentException.class, () -> new RiskTelemetryEventService(
                List.of(), Clock.fixed(Instant.ofEpochMilli(NOW), ZoneOffset.UTC)));
    }

    private static Stream<Arguments> metricEvents() {
        return Stream.of(
                Arguments.of(RiskTelemetryEvent.Type.IMPOSSIBLE_TRAVEL,
                        RiskMetric.IMPOSSIBLE_TRAVEL, MetricRiskTelemetryStrategy.FIFTEEN_MINUTES_MS),
                Arguments.of(RiskTelemetryEvent.Type.NEW_ASN,
                        RiskMetric.NEW_ASN, MetricRiskTelemetryStrategy.FIFTEEN_MINUTES_MS),
                Arguments.of(RiskTelemetryEvent.Type.NEW_DEVICE,
                        RiskMetric.NEW_DEVICE, MetricRiskTelemetryStrategy.FIFTEEN_MINUTES_MS),
                Arguments.of(RiskTelemetryEvent.Type.OAUTH_EXCHANGE,
                        RiskMetric.OAUTH_EXCHANGES, MetricRiskTelemetryStrategy.FIVE_MINUTES_MS),
                Arguments.of(RiskTelemetryEvent.Type.UNUSUAL_SCOPES,
                        RiskMetric.UNUSUAL_SCOPES, MetricRiskTelemetryStrategy.FIVE_MINUTES_MS),
                Arguments.of(RiskTelemetryEvent.Type.PRIVILEGED_ACTION,
                        RiskMetric.PRIVILEGED_ACTIONS, MetricRiskTelemetryStrategy.FIVE_MINUTES_MS),
                Arguments.of(RiskTelemetryEvent.Type.SENSITIVE_GRANT,
                        RiskMetric.SENSITIVE_GRANTS, MetricRiskTelemetryStrategy.FIVE_MINUTES_MS),
                Arguments.of(RiskTelemetryEvent.Type.MFA_PUSH_ATTEMPT,
                        RiskMetric.MFA_PUSH_ATTEMPTS, MetricRiskTelemetryStrategy.FIFTEEN_MINUTES_MS),
                Arguments.of(RiskTelemetryEvent.Type.MFA_PUSH_DENIAL,
                        RiskMetric.MFA_PUSH_DENIALS, MetricRiskTelemetryStrategy.FIFTEEN_MINUTES_MS));
    }

    private static RiskTelemetryEventService service(RedisVelocityStore store) {
        return new RiskTelemetryEventService(
                List.of(
                        new CredentialStuffingTelemetryStrategy(store),
                        new SessionHijackingTelemetryStrategy(store),
                        new NhiRunawayTelemetryStrategy(store),
                        new PrivilegeEscalationTelemetryStrategy(store),
                        new MfaFatigueTelemetryStrategy(store)),
                Clock.fixed(Instant.ofEpochMilli(NOW), ZoneOffset.UTC));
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