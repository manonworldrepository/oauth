package io.github.manonworldrepository.iamrisk.redis;

import java.util.List;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.core.io.ClassPathResource;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.data.redis.core.script.RedisScript;

@AutoConfiguration
@ConditionalOnClass(StringRedisTemplate.class)
@EnableConfigurationProperties(IamRiskRedisProperties.class)
@ConditionalOnProperty(prefix = "iam.risk.redis", name = "hmac-secret")
public class IamRiskRedisAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean(name = "iamRiskDedupAndWindowScript")
    RedisScript<List> iamRiskDedupAndWindowScript() {
        DefaultRedisScript<List> script = new DefaultRedisScript<>();
        script.setLocation(new ClassPathResource("iam-risk/redis/dedup-and-window.lua"));
        script.setResultType(List.class);
        return script;
    }

    @Bean
    @ConditionalOnMissingBean(name = "iamRiskCountWindowScript")
    RedisScript<Long> iamRiskCountWindowScript() {
        DefaultRedisScript<Long> script = new DefaultRedisScript<>();
        script.setLocation(new ClassPathResource("iam-risk/redis/count-window.lua"));
        script.setResultType(Long.class);
        return script;
    }

    @Bean
    @ConditionalOnMissingBean
    RedisVelocityStore redisVelocityStore(
            StringRedisTemplate redis,
            RedisScript<List> iamRiskDedupAndWindowScript,
            RedisScript<Long> iamRiskCountWindowScript,
            IamRiskRedisProperties properties) {
        return new RedisVelocityStore(redis, iamRiskDedupAndWindowScript,
                iamRiskCountWindowScript, properties.getHmacSecret());
    }
}