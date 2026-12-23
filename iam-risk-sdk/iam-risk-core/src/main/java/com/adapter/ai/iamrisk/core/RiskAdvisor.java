package com.adapter.ai.iamrisk.core;

public interface RiskAdvisor {

    RiskAdvisory advise(RiskSignals signals, RiskDecision deterministicDecision);
}