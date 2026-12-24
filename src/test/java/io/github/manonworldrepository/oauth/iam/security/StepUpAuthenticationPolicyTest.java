package io.github.manonworldrepository.oauth.iam.security;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

class StepUpAuthenticationPolicyTest {

    private static final Instant NOW = Instant.parse("2026-12-23T07:00:00Z");
    private final StepUpAuthenticationPolicy policy = new StepUpAuthenticationPolicy(
            "gold", Duration.ofMinutes(5), Clock.fixed(NOW, ZoneOffset.UTC));

    @Test
    void acceptsOnlyConfiguredRecentAcrAndAuthenticationTime() {
        assertTrue(policy.isSatisfied(authentication("gold", NOW.getEpochSecond())));
        assertTrue(policy.isSatisfied(authentication("gold", NOW.minusSeconds(300).getEpochSecond())));
        assertFalse(policy.isSatisfied(authentication("basic", NOW.getEpochSecond())));
        assertFalse(policy.isSatisfied(authentication("gold", NOW.minusSeconds(301).getEpochSecond())));
        assertFalse(policy.isSatisfied(authentication("gold", NOW.plusSeconds(31).getEpochSecond())));
        assertFalse(policy.isSatisfied(authentication("gold", null)));
    }

    @Test
    void rejectsUnsafeAcrAndInvalidMaxAge() {
        assertThrows(IllegalArgumentException.class,
                () -> new StepUpAuthenticationPolicy("gold\"\r\nInjected: true", Duration.ofMinutes(5), Clock.systemUTC()));
        assertThrows(IllegalArgumentException.class,
                () -> new StepUpAuthenticationPolicy("gold", Duration.ZERO, Clock.systemUTC()));
    }

    private static JwtAuthenticationToken authentication(String acr, Long authTime) {
        Jwt.Builder builder = Jwt.withTokenValue("token")
                .header("alg", "RS256")
                .subject("user")
                .claim("acr", acr);
        if (authTime != null) {
            builder.claim("auth_time", authTime);
        }
        return new JwtAuthenticationToken(
                builder.build(), List.of(new SimpleGrantedAuthority("ROLE_USER")));
    }
}