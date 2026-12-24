package io.github.manonworldrepository.oauth.iam.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import dasniko.testcontainers.keycloak.KeycloakContainer;

@Testcontainers(disabledWithoutDocker = true)
class KeycloakResourceServerIntegrationTest {

    private static final String REALM = "iam-test";
    private static final String CLIENT_ID = "iam-test-client";
    private static final String USERNAME = "alice";
    private static final String PASSWORD = "alice-password";

    @Container
    private static final KeycloakContainer KEYCLOAK = new KeycloakContainer("quay.io/keycloak/keycloak:26.4.1")
            .withRealmImportFile("iam-test-realm.json");

    private static JwtDecoder jwtDecoder;
    private static String accessToken;

    @BeforeAll
    static void setUp() {
        String issuer = KEYCLOAK.getIssuerUrl(REALM);
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(KEYCLOAK.getJwksUri(REALM)).build();
        decoder.setJwtValidator(JwtValidators.createDefaultWithIssuer(issuer));
        jwtDecoder = decoder;
        accessToken = KEYCLOAK.getAccessToken(REALM, CLIENT_ID, USERNAME, PASSWORD);
    }

    @Test
    void acceptsKeycloakTokenAndReadsRealmRolesForDeterministicAuthorization() {
        Jwt jwt = jwtDecoder.decode(accessToken);

        assertEquals(KEYCLOAK.getIssuerUrl(REALM), jwt.getIssuer().toString());
        Map<String, Object> realmAccess = jwt.getClaimAsMap("realm_access");
        @SuppressWarnings("unchecked")
        List<String> roles = (List<String>) realmAccess.get("roles");
        assertTrue(roles.contains("iam-user"));
        assertFalse(roles.contains("iam-admin"));
    }

    @Test
    void distinguishesPrivilegedRealmRoles() {
        String adminToken = KEYCLOAK.getAccessToken(REALM, CLIENT_ID, "admin-user", "admin-password");
        Map<String, Object> realmAccess = jwtDecoder.decode(adminToken).getClaimAsMap("realm_access");
        @SuppressWarnings("unchecked")
        List<String> roles = (List<String>) realmAccess.get("roles");

        assertTrue(roles.contains("iam-admin"));
    }

    @Test
    void rejectsTamperedSignature() {
        String[] parts = accessToken.split("\\.");
        char replacement = parts[2].charAt(0) == 'A' ? 'B' : 'A';
        parts[2] = replacement + parts[2].substring(1);

        assertThrows(JwtException.class, () -> jwtDecoder.decode(String.join(".", parts)));
    }

    @Test
    void rejectsTokenFromAnUnexpectedIssuer() {
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(KEYCLOAK.getJwksUri(REALM)).build();
        OAuth2TokenValidator<Jwt> issuerValidator = JwtValidators.createDefaultWithIssuer("https://wrong-issuer.invalid");
        decoder.setJwtValidator(issuerValidator);

        assertThrows(JwtException.class, () -> decoder.decode(accessToken));
    }
}