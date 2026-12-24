package io.github.manonworldrepository.iamrisk.core;

public interface RiskAdvisor {

    RiskAdvisory advise(RiskSignals signals, RiskDecision deterministicDecision);
}