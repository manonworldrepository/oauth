package io.github.manonworldrepository.oauth.iam.risk;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.util.List;
import org.junit.jupiter.api.Test;

class IamRiskMetricsTest {

    @Test
    void recordsOnlyBoundedScenarioAndOutcomeLabels() {
        SimpleMeterRegistry registry = new SimpleMeterRegistry();
        IamRiskMetrics metrics = new IamRiskMetrics(registry);

        metrics.recordTelemetryEvent(RiskTelemetryEvent.Type.FAILED_LOGIN, "accepted");
        metrics.recordRiskDecision(new RiskDecision(
                0.92,
                true,
                List.of(new RiskDecision.Finding(
                        RiskDecision.Threat.CREDENTIAL_STUFFING,
                        0.92,
                        RiskDecision.Recommendation.RATE_LIMIT_SOURCE_AND_SUPPRESS_ACCOUNT_LOCKOUT,
                        "credential-stuffing-pattern")),
                "test-agent",
                "test-schema"));
        metrics.recordAuthenticationFailure();
        metrics.recordAuthorizationDenial();
        metrics.recordAiAdvisory("success");

        assertEquals(1.0, registry.get("iam_telemetry_events")
                .tag("event_type", "FAILED_LOGIN")
                .tag("outcome", "accepted")
                .counter()
                .count());
        assertEquals(1.0, registry.get("iam_risk_findings")
                .tag("threat", "CREDENTIAL_STUFFING")
                .tag("reason_code", "credential-stuffing-pattern")
                .counter()
                .count());
        assertEquals(1.0, registry.get("iam_authentication_failures").counter().count());
        assertEquals(1.0, registry.get("iam_authorization_denials").counter().count());
        assertEquals(1.0, registry.get("iam_ai_advisory_requests").tag("outcome", "success").counter().count());
    }
}