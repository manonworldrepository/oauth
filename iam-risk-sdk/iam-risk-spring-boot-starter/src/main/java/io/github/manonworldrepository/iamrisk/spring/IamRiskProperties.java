package io.github.manonworldrepository.iamrisk.spring;

public class IamRiskProperties {

    private double stepUpThreshold = 0.75;
    private String mfaAuthority = "AMR_MFA";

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
}