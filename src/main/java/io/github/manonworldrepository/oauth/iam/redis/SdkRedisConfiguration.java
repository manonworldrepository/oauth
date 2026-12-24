package io.github.manonworldrepository.oauth.iam.redis;

import io.github.manonworldrepository.iamrisk.redis.RedisVelocityStore;
import java.util.List;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.core.io.ClassPathResource;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.data.redis.core.script.RedisScript;

@Configuration
@Profile("live")
public class SdkRedisConfiguration {

    @Bean
    RedisScript<List> iamRiskDedupAndWindowScript() {
        DefaultRedisScript<List> script = new DefaultRedisScript<>();
        script.setLocation(new ClassPathResource("iam-risk/redis/dedup-and-window.lua"));
        script.setResultType(List.class);
        return script;
    }

    @Bean
    RedisScript<Long> iamRiskCountWindowScript() {
        DefaultRedisScript<Long> script = new DefaultRedisScript<>();
        script.setLocation(new ClassPathResource("iam-risk/redis/count-window.lua"));
        script.setResultType(Long.class);
        return script;
    }

    @Bean
    RedisVelocityStore redisVelocityStore(
            StringRedisTemplate redis,
            @Qualifier("iamRiskDedupAndWindowScript") RedisScript<List> dedupAndWindowScript,
            @Qualifier("iamRiskCountWindowScript") RedisScript<Long> countWindowScript,
            @Value("${iam.risk.redis.hmac-secret}") String hmacSecret) {
        return new RedisVelocityStore(redis, dedupAndWindowScript, countWindowScript, hmacSecret);
    }
}