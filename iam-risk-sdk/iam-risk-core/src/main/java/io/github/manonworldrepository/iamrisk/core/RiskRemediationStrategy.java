package io.github.manonworldrepository.iamrisk.core;

import io.github.manonworldrepository.iamrisk.core.RiskDecision.Threat;

public interface RiskRemediationStrategy {

    Threat threat();

    RiskRemediationPlanner.Action action();
}