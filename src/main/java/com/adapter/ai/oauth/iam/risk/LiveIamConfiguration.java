package com.adapter.ai.oauth.iam.risk;

import com.adapter.ai.oauth.iam.security.KeycloakJwtAuthenticationConverter;
import java.net.http.HttpClient;
import java.time.Clock;
import java.time.Duration;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpMethod;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.client.RestClient;

@Configuration
@Profile("live")
public class LiveIamConfiguration {

    @Bean
    public Clock iamClock() {
        return Clock.systemUTC();
    }

    @Bean
    public RestClient ollamaRestClient(
            @Value("${iam.ai.ollama.base-url:http://localhost:11434}") String baseUrl,
            @Value("${iam.ai.ollama.connect-timeout:2s}") Duration connectTimeout,
            @Value("${iam.ai.ollama.read-timeout:8s}") Duration readTimeout) {
        HttpClient httpClient = HttpClient.newBuilder().connectTimeout(connectTimeout).build();
        JdkClientHttpRequestFactory requestFactory = new JdkClientHttpRequestFactory(httpClient);
        requestFactory.setReadTimeout(readTimeout);
        return RestClient.builder().baseUrl(baseUrl).requestFactory(requestFactory).build();
    }

    @Bean
    public SecurityFilterChain liveSecurityFilterChain(HttpSecurity http, IamRiskMetrics metrics) throws Exception {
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
                        .anyRequest()
                        .denyAll())
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint(authenticationEntryPoint)
                        .accessDeniedHandler((request, response, exception) -> {
                            metrics.recordAuthorizationDenial();
                            response.sendError(HttpServletResponse.SC_FORBIDDEN);
                        }))
                .oauth2ResourceServer(resourceServer -> resourceServer
                        .authenticationEntryPoint(authenticationEntryPoint)
                        .jwt(jwt -> jwt.jwtAuthenticationConverter(new KeycloakJwtAuthenticationConverter())))
                .build();
    }
}