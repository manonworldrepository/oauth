package io.github.manonworldrepository.oauth.iam.risk.configuration;

import io.github.manonworldrepository.oauth.iam.risk.IamRiskMetrics;
import io.github.manonworldrepository.oauth.iam.risk.RiskAwareAuthorizationManager;
import io.github.manonworldrepository.oauth.iam.security.KeycloakJwtAuthenticationConverter;
import io.github.manonworldrepository.oauth.iam.security.StepUpAccessDeniedHandler;
import io.github.manonworldrepository.oauth.iam.security.StepUpAuthenticationPolicy;
import java.net.http.HttpClient;
import java.time.Clock;
import java.time.Duration;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.util.StringUtils;
import org.springframework.web.client.RestClient;

@Configuration
@Profile("live")
public class LiveIamConfiguration {

    @Bean
    public Clock iamClock() {
        return Clock.systemUTC();
    }

    @Bean
    public RestClient aiProviderRestClient(
            @Value("${iam.ai.base-url:http://localhost:11434}") String baseUrl,
            @Value("${iam.ai.api-key:}") String apiKey,
            @Value("${iam.ai.connect-timeout:2s}") Duration connectTimeout,
            @Value("${iam.ai.read-timeout:8s}") Duration readTimeout) {
        HttpClient httpClient = HttpClient.newBuilder().connectTimeout(connectTimeout).build();
        JdkClientHttpRequestFactory requestFactory = new JdkClientHttpRequestFactory(httpClient);
        requestFactory.setReadTimeout(readTimeout);
        RestClient.Builder builder = RestClient.builder().baseUrl(baseUrl).requestFactory(requestFactory);
        if (StringUtils.hasText(apiKey)) {
            builder.defaultHeader(HttpHeaders.AUTHORIZATION, "Bearer " + apiKey.trim());
        }
        return builder.build();
    }

    @Bean
    public SecurityFilterChain liveSecurityFilterChain(
            HttpSecurity http,
            IamRiskMetrics metrics,
            RiskAwareAuthorizationManager riskAuthorizationManager,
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