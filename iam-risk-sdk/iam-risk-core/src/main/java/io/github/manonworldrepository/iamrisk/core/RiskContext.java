package io.github.manonworldrepository.iamrisk.core;

import java.util.Objects;

public record RiskContext(String tenantId, String subjectId) {
    public RiskContext {
        if (Objects.requireNonNull(tenantId, "tenantId").isBlank()
                || Objects.requireNonNull(subjectId, "subjectId").isBlank()) {
            throw new IllegalArgumentException("Tenant and subject identifiers must not be blank");
        }
    }
}