package io.github.manonworldrepository.oauth.iam.risk;

public interface RiskAdvisor {

    RiskAdvisory advise(RiskSignals signals, RiskDecision deterministicDecision);
}