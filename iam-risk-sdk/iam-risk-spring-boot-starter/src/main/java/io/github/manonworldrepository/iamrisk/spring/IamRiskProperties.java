package io.github.manonworldrepository.iamrisk.spring;

import java.time.Duration;
import java.util.Objects;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "iam.risk")
public class IamRiskProperties {

    private double stepUpThreshold = 0.75;
    private String mfaAuthority = "AMR_MFA";
    private String stepUpAcr = "gold";
    private Duration stepUpMaxAge = Duration.ofMinutes(5);

    public double getStepUpThreshold() {
        return stepUpThreshold;
    }

    public void setStepUpThreshold(double stepUpThreshold) {
        if (!Double.isFinite(stepUpThreshold) || stepUpThreshold < 0.0 || stepUpThreshold > 1.0) {
            throw new IllegalArgumentException("iam.risk.step-up-threshold must be between 0 and 1");
        }
        this.stepUpThreshold = stepUpThreshold;
    }

    public String getMfaAuthority() {
        return mfaAuthority;
    }

    public void setMfaAuthority(String mfaAuthority) {
        if (mfaAuthority == null || mfaAuthority.isBlank()) {
            throw new IllegalArgumentException("iam.risk.mfa-authority must not be blank");
        }
        this.mfaAuthority = mfaAuthority;
    }

    public String getStepUpAcr() {
        return stepUpAcr;
    }

    public void setStepUpAcr(String stepUpAcr) {
        if (stepUpAcr == null || !stepUpAcr.matches("[A-Za-z0-9._:/-]+")) {
            throw new IllegalArgumentException("iam.risk.step-up-acr must be a non-empty, header-safe value");
        }
        this.stepUpAcr = stepUpAcr;
    }

    public Duration getStepUpMaxAge() {
        return stepUpMaxAge;
    }

    public void setStepUpMaxAge(Duration stepUpMaxAge) {
        Objects.requireNonNull(stepUpMaxAge, "iam.risk.step-up-max-age");
        if (stepUpMaxAge.isNegative() || stepUpMaxAge.isZero() || stepUpMaxAge.getNano() != 0) {
            throw new IllegalArgumentException(
                    "iam.risk.step-up-max-age must be a positive whole number of seconds");
        }
        this.stepUpMaxAge = stepUpMaxAge;
    }
}