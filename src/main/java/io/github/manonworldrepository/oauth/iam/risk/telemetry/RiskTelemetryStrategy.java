package io.github.manonworldrepository.oauth.iam.risk.telemetry;

import io.github.manonworldrepository.oauth.iam.risk.RiskTelemetryEvent;
import java.util.List;

public interface RiskTelemetryStrategy {

    boolean supports(RiskTelemetryEvent.Type type);

    List<Long> record(String tenantId, RiskTelemetryEvent event, long timestamp);
}