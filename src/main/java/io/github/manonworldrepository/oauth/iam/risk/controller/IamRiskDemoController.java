package io.github.manonworldrepository.oauth.iam.risk.controller;

import io.github.manonworldrepository.oauth.iam.risk.IamRiskDecisionAgent;
import io.github.manonworldrepository.oauth.iam.risk.RiskDecision;
import io.github.manonworldrepository.oauth.iam.risk.RiskSignals;
import java.util.Map;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@Profile("demo")
@RequestMapping("/demo/risk")
public class IamRiskDemoController {

    private static final Map<String, RiskSignals> SCENARIOS = Map.of(
            "credential-stuffing", new RiskSignals(10, 5, false, false, false, 0, false, 0, 0, 0, 0),
            "session-hijacking", new RiskSignals(0, 0, true, true, true, 0, false, 0, 0, 0, 0),
            "oauth-client-runaway", new RiskSignals(0, 0, false, false, false, 50, true, 0, 0, 0, 0),
            "privilege-escalation", new RiskSignals(0, 0, false, false, false, 0, false, 3, 1, 0, 0),
            "mfa-fatigue", new RiskSignals(0, 0, false, false, false, 0, false, 0, 0, 5, 3));

    private final IamRiskDecisionAgent decisionAgent;

    public IamRiskDemoController(IamRiskDecisionAgent decisionAgent) {
        this.decisionAgent = decisionAgent;
    }

    @GetMapping
    public Iterable<String> scenarios() {
        return SCENARIOS.keySet().stream().sorted().toList();
    }

    @GetMapping("/{scenario}")
    public RiskDemoResult evaluate(@PathVariable String scenario) {
        RiskSignals signals = SCENARIOS.get(scenario);
        if (signals == null) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Unknown demo scenario");
        }
        return new RiskDemoResult(
                scenario,
                signals,
                decisionAgent.evaluate(signals),
                "Synthetic signal demo only. Findings are advisory and do not enforce authentication controls.");
    }

    public record RiskDemoResult(
            String scenario,
            RiskSignals inputSignals,
            RiskDecision decision,
            String safetyNote) {}
}