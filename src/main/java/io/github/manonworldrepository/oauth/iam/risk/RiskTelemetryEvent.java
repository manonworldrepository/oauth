package io.github.manonworldrepository.oauth.iam.risk;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

public record RiskTelemetryEvent(
        @NotBlank @Size(max = 128) String subjectId,
        @NotBlank @Size(max = 128) String eventId,
        @NotNull Type type,
        @Size(max = 256) String sourceId) {

    @AssertTrue(message = "sourceId is required for failed-login telemetry")
    public boolean isSourceIdValidForEventType() {
        return type != Type.FAILED_LOGIN || sourceId != null && !sourceId.isBlank();
    }

    public enum Type {
        FAILED_LOGIN,
        IMPOSSIBLE_TRAVEL,
        NEW_ASN,
        NEW_DEVICE,
        OAUTH_EXCHANGE,
        UNUSUAL_SCOPES,
        PRIVILEGED_ACTION,
        SENSITIVE_GRANT,
        MFA_PUSH_ATTEMPT,
        MFA_PUSH_DENIAL
    }
}