package io.github.manonworldrepository.oauth.iam.redis;

import io.github.manonworldrepository.iamrisk.redis.RedisVelocityStore;

import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;

class RedisVelocityStoreValidationTest {

    @Test
    void requiresASecretSuitableForHmacKeying() {
        assertThrows(IllegalArgumentException.class, () -> new RedisVelocityStore(
                new StringRedisTemplate(),
                RedisScript.of("return {}", List.class),
                RedisScript.of("return 1", Long.class),
                "short"));
    }

    @Test
    void rejectsMalformedVelocityEventsBeforeRedisIsAccessed() {
        RedisVelocityStore store = new RedisVelocityStore(
                new StringRedisTemplate(),
                RedisScript.of("return {}", List.class),
                RedisScript.of("return 1", Long.class),
                "unit-test-hmac-secret-long-enough-32-bytes");

        assertThrows(IllegalArgumentException.class,
                () -> store.recordEvent("tenant", "subject", "metric", "event", -1, 1_000, 60));
        assertThrows(IllegalArgumentException.class,
                () -> store.recordEvent("tenant", "subject", "metric", "event", 1_000, 0, 60));
        assertThrows(IllegalArgumentException.class,
                () -> store.recordEvent("tenant", "subject", "metric", "event", 1_000, 1_000, 0));
        assertThrows(IllegalArgumentException.class,
                () -> store.recordEvent("tenant", " ", "metric", "event", 1_000, 1_000, 60));
    }
}