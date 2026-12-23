package com.adapter.ai.iamrisk.spring;

import com.adapter.ai.iamrisk.core.RiskContext;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.core.Authentication;

@FunctionalInterface
public interface RiskContextResolver {

    RiskContext resolve(Authentication authentication, HttpServletRequest request);
}