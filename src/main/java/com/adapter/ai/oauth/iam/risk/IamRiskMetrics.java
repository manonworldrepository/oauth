package com.adapter.ai.oauth.iam.risk;

import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.stereotype.Component;

@Component
public class IamRiskMetrics {

    private final MeterRegistry registry;

    public IamRiskMetrics(MeterRegistry registry) {
        this.registry = registry;
    }

    public void recordTelemetryEvent(RiskTelemetryEvent.Type type, String outcome) {
        registry.counter(
                        "iam_telemetry_events",
                        "event_type", type.name(),
                        "outcome", outcome)
                .increment();
    }

    public void recordRiskDecision(RiskDecision decision) {
        registry.counter(
                        "iam_risk_advisory_evaluations",
                        "step_up_required", Boolean.toString(decision.stepUpRequired()))
                .increment();
        for (RiskDecision.Finding finding : decision.findings()) {
            registry.counter(
                            "iam_risk_findings",
                            "threat", finding.threat().name(),
                            "reason_code", finding.reasonCode())
                    .increment();
        }
    }

    public void recordAiAdvisory(String outcome) {
        registry.counter("iam_ai_advisory_requests", "outcome", outcome).increment();
    }

    public void recordAuthenticationFailure() {
        registry.counter("iam_authentication_failures").increment();
    }

    public void recordAuthorizationDenial() {
        registry.counter("iam_authorization_denials").increment();
    }

    public void recordStepUpChallenge() {
        registry.counter("iam_step_up_challenges").increment();
    }
}