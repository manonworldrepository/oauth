package io.github.manonworldrepository.oauth.iam.risk;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.core.Authentication;

@FunctionalInterface
public interface RiskScoringClient {

    RiskAssessment score(Authentication authentication, HttpServletRequest request);
}