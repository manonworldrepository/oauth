package io.github.manonworldrepository.oauth.iam.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;

class KeycloakStepUpRealmConfigurationTest {

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Test
    void configuresGoldAcrWithTotpAndFreshnessClaims() throws Exception {
        JsonNode realm = objectMapper.readTree(new ClassPathResource("keycloak/iam-live-realm.json").getInputStream());

        assertEquals("iam-live", realm.path("realm").asText());
        assertEquals("iam-browser-step-up", realm.path("browserFlow").asText());
        assertEquals("{\"basic\":1,\"gold\":2}", realm.path("attributes").path("acr.loa.map").asText());
        assertEquals("totp", realm.path("otpPolicyType").asText());
        assertTrue(realm.path("otpPolicyDigits").asInt() >= 6);

        JsonNode levelTwo = findByAlias(realm.path("authenticationFlows"), "iam-step-up-level-2");
        assertTrue(levelTwo.path("authenticationExecutions").toString().contains("auth-otp-form"));

        JsonNode client = findByAlias(realm.path("clients"), "iam-local-client");
        assertTrue(client.path("standardFlowEnabled").asBoolean());
        assertTrue(client.path("protocolMappers").toString().contains("oidc-acr-mapper"));
        assertTrue(client.path("protocolMappers").toString().contains("AUTH_TIME"));
        assertTrue(realm.path("users").toString().contains("CONFIGURE_TOTP"));
    }

    @Test
    void helmImportsTheSameRealmConfiguration() throws Exception {
        JsonNode applicationRealm = objectMapper.readTree(
                new ClassPathResource("keycloak/iam-live-realm.json").getInputStream());
        JsonNode helmRealm = objectMapper.readTree(Files.readString(Path.of("helm/iam-ai/files/iam-live-realm.json")));

        assertNotNull(helmRealm);
        assertEquals(applicationRealm, helmRealm);
    }

    private static JsonNode findByAlias(JsonNode values, String alias) {
        for (JsonNode value : values) {
            if (alias.equals(value.path("alias").asText()) || alias.equals(value.path("clientId").asText())) {
                return value;
            }
        }
        throw new AssertionError("Missing realm configuration entry: " + alias);
    }
}