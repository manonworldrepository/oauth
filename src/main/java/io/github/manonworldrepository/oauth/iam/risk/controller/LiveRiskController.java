package io.github.manonworldrepository.oauth.iam.risk.controller;

import io.github.manonworldrepository.oauth.iam.risk.IamRiskDecisionAgent;
import io.github.manonworldrepository.oauth.iam.risk.IamRiskMetrics;
import io.github.manonworldrepository.oauth.iam.risk.RiskAdvisor;
import io.github.manonworldrepository.oauth.iam.risk.RiskAdvisory;
import io.github.manonworldrepository.oauth.iam.risk.RiskDecision;
import io.github.manonworldrepository.oauth.iam.risk.RiskSignals;
import io.github.manonworldrepository.oauth.iam.risk.RiskSignalsProvider;
import io.github.manonworldrepository.oauth.iam.risk.RiskTelemetryEvent;
import io.github.manonworldrepository.oauth.iam.risk.RiskTelemetryEventService;
import io.github.manonworldrepository.oauth.iam.risk.remediation.RiskRemediationPlanner;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.util.List;
import org.springframework.context.annotation.Profile;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@Profile("live")
@RequestMapping("/api/risk")
public class LiveRiskController {

    private final RiskTelemetryEventService eventService;
    private final RiskSignalsProvider signalsProvider;
    private final IamRiskDecisionAgent decisionAgent;
    private final RiskAdvisor riskAdvisor;
    private final RiskRemediationPlanner remediationPlanner;
    private final IamRiskMetrics metrics;

    public LiveRiskController(
            RiskTelemetryEventService eventService,
            RiskSignalsProvider signalsProvider,
            IamRiskDecisionAgent decisionAgent,
            RiskAdvisor riskAdvisor,
            RiskRemediationPlanner remediationPlanner,
            IamRiskMetrics metrics) {
        this.eventService = eventService;
        this.signalsProvider = signalsProvider;
        this.decisionAgent = decisionAgent;
        this.riskAdvisor = riskAdvisor;
        this.remediationPlanner = remediationPlanner;
        this.metrics = metrics;
    }

    @PostMapping("/events")
    public RiskTelemetryEventService.EventReceipt recordEvent(
            Authentication authentication, @Valid @RequestBody RiskTelemetryEvent event) {
        try {
            RiskTelemetryEventService.EventReceipt receipt = eventService.record(authentication, event);
            metrics.recordTelemetryEvent(event.type(), "accepted");
            return receipt;
        } catch (RuntimeException exception) {
            metrics.recordTelemetryEvent(event.type(), "rejected");
            throw exception;
        }
    }

    @GetMapping("/advisory")
    public RiskAdvisoryResponse advisory(Authentication authentication, HttpServletRequest request) {
        RiskSignals signals = signalsProvider.getSignals(authentication, request);
        RiskDecision decision = decisionAgent.evaluate(signals);
        metrics.recordRiskDecision(decision);
        List<RiskRemediationPlanner.Remediation> remediations = remediationPlanner.plan(decision);
        RiskAdvisory advisory = null;
        String aiStatus;
        try {
            advisory = riskAdvisor.advise(signals, decision);
            metrics.recordAiAdvisory("success");
            aiStatus = "available";
        } catch (RuntimeException exception) {
            metrics.recordAiAdvisory("error");
            aiStatus = "unavailable";
        }
        return new RiskAdvisoryResponse(
                signals,
                decision,
                remediations,
                advisory,
                aiStatus,
                "Deterministic application policy enforces remediation; AI output is advisory and cannot select or execute actions.");
    }

    public record RiskAdvisoryResponse(
            RiskSignals signals,
            RiskDecision deterministicDecision,
            List<RiskRemediationPlanner.Remediation> deterministicRemediations,
            RiskAdvisory aiAdvisory,
            String aiStatus,
            String safetyNote) {}
}
