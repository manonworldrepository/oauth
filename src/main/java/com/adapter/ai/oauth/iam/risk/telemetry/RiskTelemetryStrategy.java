package com.adapter.ai.oauth.iam.risk.telemetry;

import com.adapter.ai.oauth.iam.risk.RiskTelemetryEvent;
import java.util.List;

public interface RiskTelemetryStrategy {

    boolean supports(RiskTelemetryEvent.Type type);

    List<Long> record(String tenantId, RiskTelemetryEvent event, long timestamp);
}