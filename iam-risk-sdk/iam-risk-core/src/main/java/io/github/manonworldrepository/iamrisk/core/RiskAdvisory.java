package io.github.manonworldrepository.iamrisk.core;

import java.util.Objects;

public record RiskAdvisory(String summary, String recommendation) {
    public RiskAdvisory {
        requireText(summary, "summary");
        requireText(recommendation, "recommendation");
        if (summary.length() > 500 || recommendation.length() > 500) {
            throw new IllegalArgumentException("Advisory fields must not exceed 500 characters");
        }
    }

    private static void requireText(String value, String name) {
        if (Objects.requireNonNull(value, name).isBlank()) {
            throw new IllegalArgumentException(name + " must not be blank");
        }
    }
}