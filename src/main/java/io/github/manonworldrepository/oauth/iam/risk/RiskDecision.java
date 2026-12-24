package io.github.manonworldrepository.oauth.iam.risk;

import java.util.List;
import java.util.Objects;

public record RiskDecision(
        double score,
        boolean stepUpRequired,
        List<Finding> findings,
        String agentVersion,
        String featureSchemaVersion) {

    public RiskDecision {
        if (!Double.isFinite(score) || score < 0.0 || score > 1.0) {
            throw new IllegalArgumentException("Risk score must be between 0 and 1");
        }
        findings = List.copyOf(Objects.requireNonNull(findings, "findings"));
        Objects.requireNonNull(agentVersion, "agentVersion");
        Objects.requireNonNull(featureSchemaVersion, "featureSchemaVersion");
    }

    public record Finding(
            Threat threat,
            double score,
            Recommendation recommendation,
            String reasonCode) {

        public Finding {
            Objects.requireNonNull(threat, "threat");
            if (!Double.isFinite(score) || score < 0.0 || score > 1.0) {
                throw new IllegalArgumentException("Finding score must be between 0 and 1");
            }
            Objects.requireNonNull(recommendation, "recommendation");
            Objects.requireNonNull(reasonCode, "reasonCode");
        }
    }

    public enum Threat {
        CREDENTIAL_STUFFING,
        SESSION_HIJACKING,
        NHI_RUNAWAY,
        PRIVILEGE_ESCALATION,
        MFA_FATIGUE
    }

    public enum Recommendation {
        RATE_LIMIT_SOURCE_AND_SUPPRESS_ACCOUNT_LOCKOUT,
        STEP_UP_AND_REVIEW_SESSION,
        THROTTLE_CLIENT_AND_ALERT_OWNER,
        HOLD_PRIVILEGE_CHANGE_FOR_APPROVAL,
        STOP_PUSHES_AND_USE_ALTERNATE_FACTOR
    }
}