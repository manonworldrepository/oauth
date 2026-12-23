package com.adapter.ai.oauth.iam.risk;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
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
    private final OllamaRiskAdvisor ollamaRiskAdvisor;
    private final IamRiskMetrics metrics;

    public LiveRiskController(
            RiskTelemetryEventService eventService,
            RiskSignalsProvider signalsProvider,
            IamRiskDecisionAgent decisionAgent,
            OllamaRiskAdvisor ollamaRiskAdvisor,
            IamRiskMetrics metrics) {
        this.eventService = eventService;
        this.signalsProvider = signalsProvider;
        this.decisionAgent = decisionAgent;
        this.ollamaRiskAdvisor = ollamaRiskAdvisor;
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
        OllamaRiskAdvisor.OllamaAdvisory advisory;
        try {
            advisory = ollamaRiskAdvisor.advise(signals, decision);
            metrics.recordAiAdvisory("success");
        } catch (RuntimeException exception) {
            metrics.recordAiAdvisory("error");
            throw exception;
        }
        return new RiskAdvisoryResponse(
                signals,
                decision,
                advisory,
                "Ollama output is an advisory only; application policy remains deterministic.");
    }

    public record RiskAdvisoryResponse(
            RiskSignals signals,
            RiskDecision deterministicDecision,
            OllamaRiskAdvisor.OllamaAdvisory aiAdvisory,
            String safetyNote) {}
}