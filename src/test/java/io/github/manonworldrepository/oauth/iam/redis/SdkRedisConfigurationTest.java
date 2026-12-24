package io.github.manonworldrepository.oauth.iam.redis;

import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class SdkRedisConfigurationTest {

    @Test
    void loadsLuaScriptsPackagedByTheSdkRedisModule() {
        SdkRedisConfiguration configuration = new SdkRedisConfiguration();

        assertTrue(configuration.iamRiskDedupAndWindowScript().getScriptAsString().contains("ZADD"));
        assertTrue(configuration.iamRiskCountWindowScript().getScriptAsString().contains("ZCARD"));
    }
}