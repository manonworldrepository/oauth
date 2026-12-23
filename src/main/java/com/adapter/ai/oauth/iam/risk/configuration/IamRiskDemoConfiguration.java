package com.adapter.ai.oauth.iam.risk.configuration;

import com.adapter.ai.oauth.iam.risk.IamRiskDecisionAgent;
import com.adapter.ai.oauth.iam.risk.RiskSignals;
import com.adapter.ai.oauth.iam.risk.RiskSignalsProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@Profile("demo")
public class IamRiskDemoConfiguration {

    @Bean
    public RiskSignalsProvider demoRiskSignalsProvider() {
        return (authentication, request) -> RiskSignals.baseline();
    }

    @Bean
    public IamRiskDecisionAgent demoRiskDecisionAgent(RiskSignalsProvider demoRiskSignalsProvider) {
        return new IamRiskDecisionAgent(demoRiskSignalsProvider);
    }

    @Bean
    public SecurityFilterChain demoSecurityFilterChain(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(HttpMethod.GET, "/demo/risk", "/demo/risk/**").permitAll()
                        .anyRequest().denyAll())
                .build();
    }
}