package com.adapter.ai.oauth.iam.risk;

import java.util.Objects;

public record RiskAssessment(
        double score,
        boolean stepUpRequired,
        String reasonCode,
        String modelVersion,
        String featureSchemaVersion) {

    public RiskAssessment {
        if (!Double.isFinite(score) || score < 0.0 || score > 1.0) {
            throw new IllegalArgumentException("Risk score must be between 0 and 1");
        }
        Objects.requireNonNull(reasonCode, "reasonCode");
        Objects.requireNonNull(modelVersion, "modelVersion");
        Objects.requireNonNull(featureSchemaVersion, "featureSchemaVersion");
    }
}