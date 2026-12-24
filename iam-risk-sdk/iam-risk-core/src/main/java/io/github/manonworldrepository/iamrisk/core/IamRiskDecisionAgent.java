package io.github.manonworldrepository.iamrisk.core;

import io.github.manonworldrepository.iamrisk.core.RiskDecision.Finding;
import io.github.manonworldrepository.iamrisk.core.RiskDecision.Recommendation;
import io.github.manonworldrepository.iamrisk.core.RiskDecision.Threat;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

public final class IamRiskDecisionAgent {

    public static final String AGENT_VERSION = "iam-risk-agent-v1";
    public static final String FEATURE_SCHEMA_VERSION = "iam-risk-signals-v1";
    public static final double DEFAULT_STEP_UP_THRESHOLD = 0.75;

    private final double stepUpThreshold;

    public IamRiskDecisionAgent() {
        this(DEFAULT_STEP_UP_THRESHOLD);
    }

    public IamRiskDecisionAgent(double stepUpThreshold) {
        if (!Double.isFinite(stepUpThreshold) || stepUpThreshold < 0.0 || stepUpThreshold > 1.0) {
            throw new IllegalArgumentException("Step-up threshold must be between 0 and 1");
        }
        this.stepUpThreshold = stepUpThreshold;
    }

    public RiskDecision evaluate(RiskSignals signals) {
        Objects.requireNonNull(signals, "signals");
        List<Finding> findings = new ArrayList<>();

        if (signals.failedLoginsFromSource5m() >= 10 && signals.distinctAccountsFromSource5m() >= 5) {
            findings.add(new Finding(Threat.CREDENTIAL_STUFFING, 0.92,
                    Recommendation.RATE_LIMIT_SOURCE_AND_SUPPRESS_ACCOUNT_LOCKOUT, "credential-stuffing-pattern"));
        }
        if (signals.impossibleTravel()) {
            findings.add(new Finding(Threat.SESSION_HIJACKING, 0.96,
                    Recommendation.STEP_UP_AND_REVIEW_SESSION, "impossible-travel"));
        } else if (signals.newAsn() && signals.newDevice()) {
            findings.add(new Finding(Threat.SESSION_HIJACKING, 0.78,
                    Recommendation.STEP_UP_AND_REVIEW_SESSION, "new-network-and-device"));
        }
        if (signals.oauthExchanges5m() >= 50 || signals.unusualScopes()) {
            double score = signals.oauthExchanges5m() >= 50 && signals.unusualScopes()
                    ? 0.97 : signals.unusualScopes() ? 0.86 : 0.78;
            findings.add(new Finding(Threat.NHI_RUNAWAY, score,
                    Recommendation.THROTTLE_CLIENT_AND_ALERT_OWNER,
                    signals.unusualScopes() ? "unusual-client-scopes" : "oauth-exchange-burst"));
        }
        if (signals.privilegedActions5m() >= 3 || signals.sensitiveGrants5m() > 0) {
            findings.add(new Finding(Threat.PRIVILEGE_ESCALATION, 0.95,
                    Recommendation.HOLD_PRIVILEGE_CHANGE_FOR_APPROVAL,
                    signals.sensitiveGrants5m() > 0 ? "sensitive-grant-velocity" : "privileged-action-velocity"));
        }
        if (signals.mfaPushAttempts15m() >= 5 && signals.mfaPushDenials15m() >= 3) {
            findings.add(new Finding(Threat.MFA_FATIGUE, 0.95,
                    Recommendation.STOP_PUSHES_AND_USE_ALTERNATE_FACTOR, "repeated-mfa-push-denials"));
        }

        double score = findings.stream().mapToDouble(Finding::score).max().orElse(0.0);
        return new RiskDecision(score, score >= stepUpThreshold, findings, AGENT_VERSION, FEATURE_SCHEMA_VERSION);
    }
}