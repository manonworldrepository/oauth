package io.github.manonworldrepository.oauth.iam.risk;

public record RiskSignals(
        int failedLoginsFromSource5m,
        int distinctAccountsFromSource5m,
        boolean impossibleTravel,
        boolean newAsn,
        boolean newDevice,
        int oauthExchanges5m,
        boolean unusualScopes,
        int privilegedActions5m,
        int sensitiveGrants5m,
        int mfaPushAttempts15m,
        int mfaPushDenials15m) {

    public RiskSignals {
        if (failedLoginsFromSource5m < 0
                || distinctAccountsFromSource5m < 0
                || oauthExchanges5m < 0
                || privilegedActions5m < 0
                || sensitiveGrants5m < 0
                || mfaPushAttempts15m < 0
                || mfaPushDenials15m < 0) {
            throw new IllegalArgumentException("Risk signal counts must not be negative");
        }
        if (mfaPushDenials15m > mfaPushAttempts15m) {
            throw new IllegalArgumentException("MFA push denials cannot exceed push attempts");
        }
    }

    public static RiskSignals baseline() {
        return new RiskSignals(0, 0, false, false, false, 0, false, 0, 0, 0, 0);
    }
}