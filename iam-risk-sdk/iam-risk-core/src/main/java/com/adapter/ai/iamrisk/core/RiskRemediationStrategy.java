package com.adapter.ai.iamrisk.core;

import com.adapter.ai.iamrisk.core.RiskDecision.Threat;

public interface RiskRemediationStrategy {

    Threat threat();

    RiskRemediationPlanner.Action action();
}