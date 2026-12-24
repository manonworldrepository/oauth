package io.github.manonworldrepository.iamrisk.spring;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.core.Authentication;

@FunctionalInterface
public interface StepUpAuthenticationEvaluator {

    boolean isSatisfied(Authentication authentication, HttpServletRequest request);
}