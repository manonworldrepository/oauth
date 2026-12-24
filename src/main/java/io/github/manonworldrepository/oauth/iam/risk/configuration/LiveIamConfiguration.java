package io.github.manonworldrepository.oauth.iam.risk.configuration;

import io.github.manonworldrepository.oauth.iam.risk.IamRiskMetrics;
import io.github.manonworldrepository.oauth.iam.risk.RiskAwareAuthorizationManager;
import io.github.manonworldrepository.oauth.iam.security.KeycloakJwtAuthenticationConverter;
import io.github.manonworldrepository.oauth.iam.security.StepUpAccessDeniedHandler;
import io.github.manonworldrepository.oauth.iam.security.StepUpAuthenticationPolicy;
import io.github.manonworldrepository.iamrisk.spring.StepUpAuthenticationEvaluator;
import io.github.manonworldrepository.iamrisk.spring.StepUpAuthorizationManager;
import jakarta.servlet.http.HttpServletResponse;
import java.time.Clock;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@Profile("live")
public class LiveIamConfiguration {

    @Bean
    public Clock iamClock() {
        return Clock.systemUTC();
    }

    @Bean
    public StepUpAuthenticationEvaluator stepUpAuthenticationEvaluator(StepUpAuthenticationPolicy stepUpPolicy) {
        return (authentication, request) -> stepUpPolicy.isSatisfied(authentication);
    }

    @Bean
    public SecurityFilterChain liveSecurityFilterChain(
            HttpSecurity http,
            IamRiskMetrics metrics,
            RiskAwareAuthorizationManager riskAuthorizationManager,
            StepUpAuthorizationManager stepUpAuthorizationManager,
            StepUpAuthenticationPolicy stepUpPolicy) throws Exception {
        AuthenticationEntryPoint authenticationEntryPoint = (request, response, exception) -> {
            metrics.recordAuthenticationFailure();
            response.sendError(HttpServletResponse.SC_UNAUTHORIZED);
        };
        return http.csrf(csrf -> csrf.disable())
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(HttpMethod.GET, "/actuator/health", "/actuator/prometheus").permitAll()
                        .requestMatchers(HttpMethod.POST, "/api/risk/events")
                        .hasAuthority("ROLE_iam-telemetry-writer")
                        .requestMatchers(HttpMethod.GET, "/api/risk/advisory")
                        .authenticated()
                        .requestMatchers("/api/protected/method-step-up/**")
                        .authenticated()
                        .requestMatchers("/api/protected/manual-step-up/**")
                        .access(stepUpAuthorizationManager)
                        .requestMatchers("/api/**").access(riskAuthorizationManager)
                        .anyRequest()
                        .denyAll())
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint(authenticationEntryPoint)
                        .accessDeniedHandler(new StepUpAccessDeniedHandler(metrics, stepUpPolicy)))
                .oauth2ResourceServer(resourceServer -> resourceServer
                        .authenticationEntryPoint(authenticationEntryPoint)
                        .jwt(jwt -> jwt.jwtAuthenticationConverter(new KeycloakJwtAuthenticationConverter())))
                .build();
    }
}