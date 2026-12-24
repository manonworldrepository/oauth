package io.github.manonworldrepository.oauth.iam.risk;

public final class RiskMetric {

    public static final String FAILED_LOGINS_FROM_SOURCE = "failed-logins-from-source";
    public static final String DISTINCT_ACCOUNTS_FROM_SOURCE = "distinct-accounts-from-source";
    public static final String IMPOSSIBLE_TRAVEL = "impossible-travel";
    public static final String NEW_ASN = "new-asn";
    public static final String NEW_DEVICE = "new-device";
    public static final String OAUTH_EXCHANGES = "oauth-exchanges";
    public static final String UNUSUAL_SCOPES = "unusual-scopes";
    public static final String PRIVILEGED_ACTIONS = "privileged-actions";
    public static final String SENSITIVE_GRANTS = "sensitive-grants";
    public static final String MFA_PUSH_ATTEMPTS = "mfa-push-attempts";
    public static final String MFA_PUSH_DENIALS = "mfa-push-denials";

    private RiskMetric() {}
}