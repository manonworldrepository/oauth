package io.github.manonworldrepository.iamrisk.redis;

import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;

class RedisVelocityStoreValidationTest {

    @Test
    void rejectsShortHmacSecretBeforeAnyRedisCall() {
        assertThrows(IllegalArgumentException.class,
                () -> new RedisVelocityStore(new StringRedisTemplate(), RedisScript.of("return {}", List.class),
                        RedisScript.of("return 1", Long.class), "short"));
    }
}