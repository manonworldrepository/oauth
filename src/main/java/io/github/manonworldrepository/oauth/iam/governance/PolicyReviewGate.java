package io.github.manonworldrepository.oauth.iam.governance;

import java.util.Objects;
import jakarta.validation.Validator;
import jakarta.validation.constraints.Pattern;

public class PolicyReviewGate {

    private static final String SECRET_FREE_POLICY_DIFF = "(?is)^(?!.*(?:"
            + "(?:password|client_secret|access_token|refresh_token|private_key)\\s*[:=]\\s*\\S+"
            + "|Bearer\\s+[A-Za-z0-9._~+/-]+=*"
            + "|-----BEGIN [A-Z ]*PRIVATE KEY-----"
            + ")).*$";

    private final PolicyLinter policyLinter;
    private final PolicyOwnerDirectory policyOwnerDirectory;
    private final Validator validator;

    public PolicyReviewGate(
            PolicyLinter policyLinter,
            PolicyOwnerDirectory policyOwnerDirectory,
            Validator validator) {
        this.policyLinter = Objects.requireNonNull(policyLinter, "policyLinter");
        this.policyOwnerDirectory = Objects.requireNonNull(policyOwnerDirectory, "policyOwnerDirectory");
        this.validator = Objects.requireNonNull(validator, "validator");
    }

    public ReviewStatus review(PolicyDraft draft, String requestedTenantId, String reviewerId) {
        if (draft == null || requestedTenantId == null || !requestedTenantId.equals(draft.tenantId())
                || !validator.validate(draft).isEmpty()
                || !policyLinter.isValid(draft.policyDiff())) {
            return ReviewStatus.REJECTED;
        }
        if (reviewerId == null || reviewerId.isBlank()) {
            return ReviewStatus.AWAITING_HUMAN_APPROVAL;
        }
        return policyOwnerDirectory.isOwner(requestedTenantId, reviewerId)
                ? ReviewStatus.APPROVED
                : ReviewStatus.REJECTED;
    }

    public record PolicyDraft(
            String tenantId,
            @Pattern(regexp = SECRET_FREE_POLICY_DIFF, message = "Policy diff must not contain secrets")
                    String policyDiff,
            String modelVersion) {
        public PolicyDraft {
            if (tenantId == null || tenantId.isBlank()
                    || policyDiff == null || policyDiff.isBlank()
                    || modelVersion == null || modelVersion.isBlank()) {
                throw new IllegalArgumentException("Policy draft fields must not be blank");
            }
        }
    }

    public enum ReviewStatus {
        REJECTED,
        AWAITING_HUMAN_APPROVAL,
        APPROVED
    }

    @FunctionalInterface
    public interface PolicyLinter {
        boolean isValid(String policyDiff);
    }

    @FunctionalInterface
    public interface PolicyOwnerDirectory {
        boolean isOwner(String tenantId, String reviewerId);
    }
}