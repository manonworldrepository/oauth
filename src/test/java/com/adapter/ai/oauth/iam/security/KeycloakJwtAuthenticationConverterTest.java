package com.adapter.ai.oauth.iam.security;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;

class KeycloakJwtAuthenticationConverterTest {

    @Test
    void mapsRealmRolesAndMfaMethodsToApplicationAuthorities() {
        Jwt jwt = Jwt.withTokenValue("test-token")
                .header("alg", "none")
                .subject("user-subject")
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(60))
                .claim("preferred_username", "alice")
                .claim("realm_access", Map.of("roles", List.of("iam-user", "iam-telemetry-writer")))
                .claim("amr", List.of("pwd", "mfa"))
                .build();

        var authentication = new KeycloakJwtAuthenticationConverter().convert(jwt);

        assertTrue(authentication.getAuthorities().contains(new SimpleGrantedAuthority("ROLE_iam-user")));
        assertTrue(authentication.getAuthorities().contains(new SimpleGrantedAuthority("ROLE_iam-telemetry-writer")));
        assertTrue(authentication.getAuthorities().contains(new SimpleGrantedAuthority("AMR_MFA")));
    }
}