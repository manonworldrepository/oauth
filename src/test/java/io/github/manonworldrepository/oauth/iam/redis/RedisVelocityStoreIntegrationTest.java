package io.github.manonworldrepository.oauth.iam.redis;

import io.github.manonworldrepository.iamrisk.redis.RedisVelocityStore;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.data.redis.core.script.RedisScript;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.DockerImageName;

@Testcontainers(disabledWithoutDocker = true)
class RedisVelocityStoreIntegrationTest {

    @Container
    private static final GenericContainer<?> REDIS = new GenericContainer<>(DockerImageName.parse("redis:7.4.2-alpine"))
            .withExposedPorts(6379);

    private static LettuceConnectionFactory connectionFactory;
    private static RedisVelocityStore velocityStore;

    @BeforeAll
    static void setUp() {
        connectionFactory = new LettuceConnectionFactory(REDIS.getHost(), REDIS.getMappedPort(6379));
        connectionFactory.afterPropertiesSet();
        connectionFactory.start();

        StringRedisTemplate redis = new StringRedisTemplate(connectionFactory);
        redis.afterPropertiesSet();
        velocityStore = new RedisVelocityStore(
                redis,
                loadScript("iam-risk/redis/dedup-and-window.lua", List.class),
                loadScript("iam-risk/redis/count-window.lua", Long.class),
                "integration-test-hmac-secret-32-bytes");
    }

    @AfterAll
    static void tearDown() {
        if (connectionFactory != null) {
            connectionFactory.destroy();
        }
    }

    @Test
    void externalizedScriptLoadsAndDeduplicatesRetriesAtomically() {
        String tenant = UUID.randomUUID().toString();

        RedisVelocityStore.VelocityResult first = record(tenant, "user-1", "login-fail", "event-1", 1_000);
        RedisVelocityStore.VelocityResult retry = record(tenant, "user-1", "login-fail", "event-1", 1_100);
        RedisVelocityStore.VelocityResult second = record(tenant, "user-1", "login-fail", "event-2", 1_200);

        assertFalse(first.duplicate());
        assertEquals(1, first.windowCount());
        assertTrue(retry.duplicate());
        assertEquals(1, retry.windowCount());
        assertFalse(second.duplicate());
        assertEquals(2, second.windowCount());
    }

    @Test
    void slidingWindowRemovesExpiredEventsEvenWhenTheIncomingEventIsADuplicate() {
        String tenant = UUID.randomUUID().toString();
        record(tenant, "user-1", "token-exchange", "old-event", 1_000);
        record(tenant, "user-1", "token-exchange", "recent-event", 2_000);

        RedisVelocityStore.VelocityResult current = record(tenant, "user-1", "token-exchange", "current-event", 3_000);
        RedisVelocityStore.VelocityResult duplicateOld = record(tenant, "user-1", "token-exchange", "old-event", 3_100);

        assertEquals(2, current.windowCount());
        assertTrue(duplicateOld.duplicate());
        assertEquals(2, duplicateOld.windowCount());
    }

    @Test
    void isolatesTenantAndMetricVelocityKeys() {
        String tenantA = UUID.randomUUID().toString();
        String tenantB = UUID.randomUUID().toString();

        assertEquals(1, record(tenantA, "same-user", "token-exchange", "same-event", 1_000).windowCount());
        assertEquals(1, record(tenantB, "same-user", "token-exchange", "same-event", 1_000).windowCount());
        assertEquals(1, record(tenantA, "same-user", "admin-call", "admin-event", 1_100).windowCount());
        assertEquals(2, record(tenantA, "same-user", "token-exchange", "another-event", 1_200).windowCount());
    }

    @Test
    void countsOnlyEventsInsideTheRequestedWindowAndSupportsDistinctMembers() {
        String tenant = UUID.randomUUID().toString();
        velocityStore.recordEvent(tenant, "source", "failed-logins", "attempt-1", 1_000, 10_000, 60);
        velocityStore.recordEvent(tenant, "source", "distinct-accounts", "attempt-1-account", "alice", 1_000, 10_000, 60);
        velocityStore.recordEvent(tenant, "source", "distinct-accounts", "attempt-2-account", "alice", 2_000, 10_000, 60);
        velocityStore.recordEvent(tenant, "source", "distinct-accounts", "attempt-3-account", "bob", 3_000, 10_000, 60);

        assertEquals(1, velocityStore.countWindow(tenant, "source", "failed-logins", 4_000, 6_000));
        assertEquals(2, velocityStore.countWindow(tenant, "source", "distinct-accounts", 4_000, 6_000));
        assertEquals(1, velocityStore.countWindow(tenant, "source", "distinct-accounts", 8_000, 6_000));
    }

    @Test
    void rejectsInvalidVelocityArgumentsBeforeRedisAccess() {
        assertThrows(IllegalArgumentException.class,
                () -> velocityStore.recordEvent("tenant", "subject", "metric", "event", 1_000, 0, 60));
        assertThrows(IllegalArgumentException.class,
                () -> velocityStore.recordEvent("tenant", "subject", "metric", " ", 1_000, 1_000, 60));
    }

    private static RedisVelocityStore.VelocityResult record(
            String tenant,
            String subject,
            String metric,
            String eventId,
            long now) {
        return velocityStore.recordEvent(tenant, subject, metric, eventId, now, 1_500, 60);
    }

    private static <T> RedisScript<T> loadScript(String path, Class<T> resultType) {
        DefaultRedisScript<T> script = new DefaultRedisScript<>();
        script.setLocation(new ClassPathResource(path));
        script.setResultType(resultType);
        script.getScriptAsString();
        return script;
    }
}