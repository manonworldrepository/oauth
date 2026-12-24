package io.github.manonworldrepository.oauth.iam.risk.controller;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("demo")
class IamRiskDemoControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @ParameterizedTest
    @CsvSource({
            "credential-stuffing, CREDENTIAL_STUFFING, RATE_LIMIT_SOURCE_AND_SUPPRESS_ACCOUNT_LOCKOUT, credential-stuffing-pattern",
            "session-hijacking, SESSION_HIJACKING, STEP_UP_AND_REVIEW_SESSION, impossible-travel",
            "oauth-client-runaway, NHI_RUNAWAY, THROTTLE_CLIENT_AND_ALERT_OWNER, unusual-client-scopes",
            "privilege-escalation, PRIVILEGE_ESCALATION, HOLD_PRIVILEGE_CHANGE_FOR_APPROVAL, sensitive-grant-velocity",
            "mfa-fatigue, MFA_FATIGUE, STOP_PUSHES_AND_USE_ALTERNATE_FACTOR, repeated-mfa-push-denials"
    })
    void returnsAdvisoryFindingForEachSyntheticScenario(
            String scenario, String threat, String recommendation, String reasonCode) throws Exception {
        mockMvc.perform(get("/demo/risk/{scenario}", scenario))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.scenario").value(scenario))
                .andExpect(jsonPath("$.decision.findings[0].threat").value(threat))
                .andExpect(jsonPath("$.decision.findings[0].recommendation").value(recommendation))
                .andExpect(jsonPath("$.decision.findings[0].reasonCode").value(reasonCode))
                .andExpect(jsonPath("$.decision.stepUpRequired").value(true))
                .andExpect(jsonPath("$.safetyNote").value(org.hamcrest.Matchers.containsString("advisory")));
    }

    @Test
    void exposesScenarioList() throws Exception {
        mockMvc.perform(get("/demo/risk"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0]").value("credential-stuffing"))
                .andExpect(jsonPath("$[4]").value("session-hijacking"));
    }

    @Test
    void rejectsUnknownScenario() throws Exception {
        mockMvc.perform(get("/demo/risk/not-a-scenario"))
                .andExpect(status().isNotFound());
    }

    @Test
    void deniesNonReadOnlyRequests() throws Exception {
        mockMvc.perform(post("/demo/risk/credential-stuffing"))
                .andExpect(status().isForbidden());
    }
}