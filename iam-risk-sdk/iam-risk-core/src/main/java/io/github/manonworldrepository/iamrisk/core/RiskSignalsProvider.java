package io.github.manonworldrepository.iamrisk.core;

@FunctionalInterface
public interface RiskSignalsProvider {

    RiskSignals getSignals(RiskContext context);
}