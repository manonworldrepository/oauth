package com.adapter.ai.oauth.iam.risk;

public interface RiskAdvisor {

    RiskAdvisory advise(RiskSignals signals, RiskDecision deterministicDecision);
}