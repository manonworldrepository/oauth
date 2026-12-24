package io.github.manonworldrepository.iamrisk.spring;

import io.github.manonworldrepository.iamrisk.core.RiskContext;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.core.Authentication;

@FunctionalInterface
public interface RiskContextResolver {

    RiskContext resolve(Authentication authentication, HttpServletRequest request);
}