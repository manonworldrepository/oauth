package io.github.manonworldrepository.iamrisk.redis;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;

class IamRiskRedisPropertiesTest {

    @Test
    void bindsHmacSecretFromTheRedisConfigurationPrefix() {
        Binder binder = new Binder(new MapConfigurationPropertySource(
                Map.of("iam.risk.redis.hmac-secret", "test-hmac-secret")));

        IamRiskRedisProperties properties = binder.bind("iam.risk.redis", Bindable.of(IamRiskRedisProperties.class))
                .orElseThrow(IllegalStateException::new);

        assertEquals("test-hmac-secret", properties.getHmacSecret());
    }
}