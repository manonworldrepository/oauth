package io.github.manonworldrepository.oauth.iam.governance;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import jakarta.validation.Validation;
import jakarta.validation.ValidatorFactory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import io.github.manonworldrepository.oauth.iam.governance.PolicyReviewGate.PolicyDraft;
import io.github.manonworldrepository.oauth.iam.governance.PolicyReviewGate.ReviewStatus;

class PolicyReviewGateTest {

    private static final ValidatorFactory VALIDATOR_FACTORY = Validation.buildDefaultValidatorFactory();

    private final PolicyReviewGate gate = new PolicyReviewGate(
            policy -> policy.startsWith("permit(") && policy.endsWith("}"),
            (tenant, reviewer) -> tenant.equals("tenant-a") && reviewer.equals("owner-a"),
            VALIDATOR_FACTORY.getValidator());

    @AfterAll
    static void closeValidatorFactory() {
        VALIDATOR_FACTORY.close();
    }

    @Test
    void requiresAValidStructuredDraftAndHumanOwnerApproval() {
        PolicyDraft draft = new PolicyDraft("tenant-a", "permit(principal, action, resource) {}", "llm-v3");

        assertEquals(ReviewStatus.AWAITING_HUMAN_APPROVAL, gate.review(draft, "tenant-a", null));
        assertEquals(ReviewStatus.APPROVED, gate.review(draft, "tenant-a", "owner-a"));
        assertEquals(ReviewStatus.REJECTED, gate.review(draft, "tenant-a", "unrelated-user"));
    }

    @Test
    void rejectsCrossTenantDraftsSecretsAndLintFailures() {
        PolicyDraft valid = new PolicyDraft("tenant-a", "permit(principal, action, resource) {}", "llm-v3");
        PolicyDraft invalidPolicy = new PolicyDraft("tenant-a", "allow everything", "llm-v3");

        assertEquals(ReviewStatus.REJECTED, gate.review(valid, "tenant-b", "owner-a"));
        assertEquals(ReviewStatus.REJECTED, gate.review(invalidPolicy, "tenant-a", "owner-a"));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "password=super-secret",
        "client_secret:abc",
        "access_token=abc123",
        "refresh_token=abc123",
        "private_key=abc123",
        "Bearer abc.def",
        "-----BEGIN RSA PRIVATE KEY-----"
    })
    void rejectsSecretPatterns(String secret) {
        PolicyDraft draft = new PolicyDraft(
                "tenant-a", "permit(principal, action, resource) { " + secret + " }", "llm-v3");

        assertEquals(ReviewStatus.REJECTED, gate.review(draft, "tenant-a", "owner-a"));
    }

    @Test
    void requiresAllFieldsInStructuredModelOutput() {
        assertThrows(IllegalArgumentException.class, () -> new PolicyDraft("tenant-a", " ", "llm-v3"));
    }
}