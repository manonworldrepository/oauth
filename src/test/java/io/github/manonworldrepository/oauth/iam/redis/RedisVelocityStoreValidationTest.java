package io.github.manonworldrepository.oauth.iam.redis;

import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

class RedisVelocityStoreValidationTest {

    @Test
    void requiresASecretSuitableForHmacKeying() {
        assertThrows(IllegalArgumentException.class, () -> new RedisVelocityStore(null, null, null, "short"));
    }

    @Test
    void rejectsMalformedVelocityEventsBeforeRedisIsAccessed() {
        RedisVelocityStore store = new RedisVelocityStore(null, null, null, "unit-test-hmac-secret-long-enough-32-bytes");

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