package io.github.manonworldrepository.oauth.iam.security;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;

class KeycloakJwtAuthenticationConverterTest {

    private final KeycloakJwtAuthenticationConverter converter = new KeycloakJwtAuthenticationConverter();

    @Test
    void mapsOtpAndWebauthnAmrValuesToAnAlternateFactorAuthority() {
        Jwt jwt = Jwt.withTokenValue("test-token")
                .header("alg", "RS256")
                .subject("alice")
                .claim("preferred_username", "alice")
                .claim("amr", List.of("mfa", "otp"))
                .build();

        assertTrue(converter.convert(jwt).getAuthorities().stream()
                .anyMatch(authority -> authority.getAuthority().equals("AMR_ALTERNATE_FACTOR")));
    }
}