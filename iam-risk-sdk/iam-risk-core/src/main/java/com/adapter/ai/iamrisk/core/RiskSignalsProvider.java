package com.adapter.ai.iamrisk.core;

@FunctionalInterface
public interface RiskSignalsProvider {

    RiskSignals getSignals(RiskContext context);
}