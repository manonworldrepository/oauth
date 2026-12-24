package io.github.manonworldrepository.oauth.iam.risk;

import io.github.manonworldrepository.oauth.iam.risk.RiskDecision.Finding;
import io.github.manonworldrepository.oauth.iam.risk.RiskDecision.Recommendation;
import io.github.manonworldrepository.oauth.iam.risk.RiskDecision.Threat;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.stream.Collectors;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.context.annotation.Profile;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

@Component
@Profile("!demo")
@ConditionalOnBean(RiskSignalsProvider.class)
public class IamRiskDecisionAgent implements RiskScoringClient {

    private static final String AGENT_VERSION = "iam-risk-agent-v2";
    private static final String FEATURE_SCHEMA_VERSION = "iam-risk-signals-v1";
    private static final double STEP_UP_THRESHOLD = 0.75;

    private final RiskSignalsProvider signalsProvider;

    public IamRiskDecisionAgent(RiskSignalsProvider signalsProvider) {
        this.signalsProvider = Objects.requireNonNull(signalsProvider, "signalsProvider");
    }

    public RiskDecision evaluate(RiskSignals signals) {
        Objects.requireNonNull(signals, "signals");
        List<Finding> findings = new ArrayList<>();

        if (signals.failedLoginsFromSource5m() >= 10 && signals.distinctAccountsFromSource5m() >= 5) {
            findings.add(new Finding(
                    Threat.CREDENTIAL_STUFFING,
                    0.92,
                    Recommendation.RATE_LIMIT_SOURCE_AND_SUPPRESS_ACCOUNT_LOCKOUT,
                    "credential-stuffing-pattern"));
        }

        if (signals.impossibleTravel()) {
            findings.add(new Finding(
                    Threat.SESSION_HIJACKING,
                    0.96,
                    Recommendation.STEP_UP_AND_REVIEW_SESSION,
                    "impossible-travel"));
        } else if (signals.newAsn() && signals.newDevice()) {
            findings.add(new Finding(
                    Threat.SESSION_HIJACKING,
                    0.78,
                    Recommendation.STEP_UP_AND_REVIEW_SESSION,
                    "new-network-and-device"));
        }

        if (signals.oauthExchanges5m() >= 50 || signals.unusualScopes()) {
            double score = signals.oauthExchanges5m() >= 50 && signals.unusualScopes()
                    ? 0.97
                    : signals.unusualScopes() ? 0.86 : 0.78;
            findings.add(new Finding(
                    Threat.NHI_RUNAWAY,
                    score,
                    Recommendation.THROTTLE_CLIENT_AND_ALERT_OWNER,
                    signals.unusualScopes() ? "unusual-client-scopes" : "oauth-exchange-burst"));
        }

        if (signals.privilegedActions5m() >= 3 || signals.sensitiveGrants5m() > 0) {
            findings.add(new Finding(
                    Threat.PRIVILEGE_ESCALATION,
                    0.95,
                    Recommendation.HOLD_PRIVILEGE_CHANGE_FOR_APPROVAL,
                    signals.sensitiveGrants5m() > 0 ? "sensitive-grant-velocity" : "privileged-action-velocity"));
        }

        if (signals.mfaPushAttempts15m() >= 5 && signals.mfaPushDenials15m() >= 3) {
            findings.add(new Finding(
                    Threat.MFA_FATIGUE,
                    0.95,
                    Recommendation.STOP_PUSHES_AND_USE_ALTERNATE_FACTOR,
                    "repeated-mfa-push-denials"));
        }

        double score = findings.stream().mapToDouble(Finding::score).max().orElse(0.0);
        return new RiskDecision(
                score,
                score >= STEP_UP_THRESHOLD,
                findings,
                AGENT_VERSION,
                FEATURE_SCHEMA_VERSION);
    }

    @Override
    public RiskAssessment score(Authentication authentication, HttpServletRequest request) {
        RiskDecision decision = evaluate(signalsProvider.getSignals(authentication, request));
        String reasonCode = decision.findings().isEmpty()
                ? "baseline"
                : decision.findings().stream()
                        .map(Finding::reasonCode)
                        .distinct()
                        .collect(Collectors.joining(","));
        return new RiskAssessment(
                decision.score(),
                decision.stepUpRequired(),
                reasonCode,
                decision.agentVersion(),
                decision.featureSchemaVersion(),
                decision.findings().stream().map(Finding::threat).distinct().toList());
    }
}