package io.github.manonworldrepository.oauth.iam.risk;

import java.util.Objects;
import java.util.stream.Collectors;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.context.annotation.Profile;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

@Component
@Profile("!demo")
@ConditionalOnBean(RiskSignalsProvider.class)
public class IamRiskDecisionAgent implements RiskScoringClient {

    private final RiskSignalsProvider signalsProvider;
    private final io.github.manonworldrepository.iamrisk.core.IamRiskDecisionAgent decisionAgent;

    @Autowired
    public IamRiskDecisionAgent(
            RiskSignalsProvider signalsProvider,
            @Value("${iam.risk.step-up-threshold:0.75}") double stepUpThreshold) {
        this.signalsProvider = Objects.requireNonNull(signalsProvider, "signalsProvider");
        this.decisionAgent = new io.github.manonworldrepository.iamrisk.core.IamRiskDecisionAgent(stepUpThreshold);
    }

    public IamRiskDecisionAgent(RiskSignalsProvider signalsProvider) {
        this(signalsProvider,
                io.github.manonworldrepository.iamrisk.core.IamRiskDecisionAgent.DEFAULT_STEP_UP_THRESHOLD);
    }

    public RiskDecision evaluate(RiskSignals signals) {
        Objects.requireNonNull(signals, "signals");
        io.github.manonworldrepository.iamrisk.core.RiskSignals sdkSignals =
                new io.github.manonworldrepository.iamrisk.core.RiskSignals(
                        signals.failedLoginsFromSource5m(),
                        signals.distinctAccountsFromSource5m(),
                        signals.impossibleTravel(),
                        signals.newAsn(),
                        signals.newDevice(),
                        signals.oauthExchanges5m(),
                        signals.unusualScopes(),
                        signals.privilegedActions5m(),
                        signals.sensitiveGrants5m(),
                        signals.mfaPushAttempts15m(),
                        signals.mfaPushDenials15m());
        io.github.manonworldrepository.iamrisk.core.RiskDecision sdkDecision = decisionAgent.evaluate(sdkSignals);
        return new RiskDecision(
                sdkDecision.score(),
                sdkDecision.stepUpRequired(),
                sdkDecision.findings().stream()
                        .map(finding -> new RiskDecision.Finding(
                                RiskDecision.Threat.valueOf(finding.threat().name()),
                                finding.score(),
                                RiskDecision.Recommendation.valueOf(finding.recommendation().name()),
                                finding.reasonCode()))
                        .toList(),
                sdkDecision.agentVersion(),
                sdkDecision.featureSchemaVersion());
    }

    @Override
    public RiskAssessment score(Authentication authentication, HttpServletRequest request) {
        RiskDecision decision = evaluate(signalsProvider.getSignals(authentication, request));
        String reasonCode = decision.findings().isEmpty()
                ? "baseline"
                : decision.findings().stream()
                        .map(RiskDecision.Finding::reasonCode)
                        .distinct()
                        .collect(Collectors.joining(","));
        return new RiskAssessment(
                decision.score(),
                decision.stepUpRequired(),
                reasonCode,
                decision.agentVersion(),
                decision.featureSchemaVersion(),
                decision.findings().stream().map(RiskDecision.Finding::threat).distinct().toList());
    }
}