package io.github.manonworldrepository.oauth.iam.risk;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.core.Authentication;

@FunctionalInterface
public interface RiskSignalsProvider {

    RiskSignals getSignals(Authentication authentication, HttpServletRequest request);
}