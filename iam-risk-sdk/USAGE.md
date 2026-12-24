# IAM Risk SDK Usage Examples

This guide shows how to consume the reusable SDK from a plain Java application or a Spring Boot/Spring Security application. The `0.1.1` release is reported as published in Central Portal and is the current stable coordinate; the manual route- and method-level step-up APIs are in the current source and are not included in `0.1.1`. Examples for those APIs use `0.2.0-SNAPSHOT` from Maven Local until a later release is published. The SDK requires Java 25.

For local development, run the following from the repository root to build and publish current source as `0.2.0-SNAPSHOT` artifacts to your local Maven repository:

```powershell
.\gradlew.bat -p .\iam-risk-sdk publishToMavenLocal
```

The Central Portal deployment for `0.1.1` is published under groupId `io.github.manonworldrepository`. All four release POM URLs returned HTTP 200 from Maven Central on 2026-12-24. GitHub Packages is also configured as a secondary destination; its Maven downloads require a GitHub token with `read:packages`.

## Plain Java consumer

The Java-only core has no Spring, Redis, or AI runtime requirement. Add this dependency to a Gradle consumer:

```kotlin
repositories {
    mavenCentral()
}

dependencies {
    implementation("io.github.manonworldrepository:iam-risk-core:0.1.1")
}
```

For a Maven consumer, use Maven Central (the default Maven repository) and add the coordinates to `pom.xml`:

```xml
<dependency>
    <groupId>io.github.manonworldrepository</groupId>
    <artifactId>iam-risk-core</artifactId>
    <version>0.1.1</version>
</dependency>
```

Evaluate trusted, already-collected features and inspect the resulting findings and deterministic remediation plan:

```java
import io.github.manonworldrepository.iamrisk.core.IamRiskDecisionAgent;
import io.github.manonworldrepository.iamrisk.core.RiskDecision;
import io.github.manonworldrepository.iamrisk.core.RiskRemediationPlanner;
import io.github.manonworldrepository.iamrisk.core.RiskSignals;
import java.util.List;

public class IamRiskExample {

    public static void main(String[] args) {
        RiskSignals signals = new RiskSignals(
                12, 6, false, false, false,
                0, false, 0, 0, 0, 0);

        IamRiskDecisionAgent agent = new IamRiskDecisionAgent();
        RiskDecision decision = agent.evaluate(signals);
        List<RiskRemediationPlanner.Remediation> plan =
                RiskRemediationPlanner.defaults().plan(decision);

        System.out.println("Score: " + decision.score());
        System.out.println("Step-up required: " + decision.stepUpRequired());
        decision.findings().forEach(System.out::println);
        plan.forEach(System.out::println);
    }
}
```

The sample signals meet the core's credential-stuffing rule (at least 10 failed logins from one source and at least 5 distinct accounts in five minutes). The plan is a deterministic description of controls; your application must implement and enforce those controls. The core is not an attack detector by itself: it evaluates features supplied by the consuming application.

## Spring Boot and Spring Security consumer

Add the starter and configure the consumer's identity provider. The dependency example assumes the consumer uses Spring Boot dependency management (for example, the Spring Boot Gradle plugin or its BOM) to manage starter versions; use a Spring Boot version compatible with the SDK's Spring dependencies. The example uses validated JWT resource-server authentication and a trusted `tenant_id` claim; adapt the claim name to the verified token schema used by your issuer.

```kotlin
repositories {
    mavenCentral()
}

dependencies {
    implementation("io.github.manonworldrepository:iam-risk-spring-boot-starter:0.1.1")
    implementation("org.springframework.boot:spring-boot-starter-oauth2-resource-server")
}
```

Configure the issuer and the required risk threshold/MFA authority:

```yaml
spring:
  security:
    oauth2:
      resourceserver:
        jwt:
          issuer-uri: ${IAM_ISSUER_URI}

iam:
  risk:
    step-up-threshold: 0.75
    mfa-authority: AMR_MFA
```

Implement the application-owned feature-store boundary with trusted telemetry or feature data. Do not populate signals from untrusted request fields:

```java
package example.security;

import io.github.manonworldrepository.iamrisk.core.RiskContext;
import io.github.manonworldrepository.iamrisk.core.RiskSignals;

public interface RiskFeatureStore {
    RiskSignals load(RiskContext context);
}
```

Provide the two required SDK extension beans and explicitly attach the manager to sensitive routes:

```java
package example.security;

import io.github.manonworldrepository.iamrisk.core.RiskContext;
import io.github.manonworldrepository.iamrisk.core.RiskSignalsProvider;
import io.github.manonworldrepository.iamrisk.spring.RiskAwareAuthorizationManager;
import io.github.manonworldrepository.iamrisk.spring.RiskContextResolver;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class RiskSecurityConfiguration {

    @Bean
    RiskContextResolver riskContextResolver() {
        return (authentication, request) -> {
            Object principal = authentication.getPrincipal();
            if (!(principal instanceof Jwt jwt)) {
                throw new IllegalStateException("Expected an authenticated JWT principal");
            }
            String tenantId = jwt.getClaimAsString("tenant_id");
            return new RiskContext(tenantId, jwt.getSubject());
        };
    }

    @Bean
    RiskSignalsProvider riskSignalsProvider(RiskFeatureStore featureStore) {
        return featureStore::load;
    }

    @Bean
    SecurityFilterChain securityFilterChain(
            HttpSecurity http,
            RiskAwareAuthorizationManager riskAuthorizationManager) throws Exception {
        return http
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers("/api/sensitive/**").access(riskAuthorizationManager)
                        .anyRequest().authenticated())
                .oauth2ResourceServer(resourceServer ->
                        resourceServer.jwt(Customizer.withDefaults()))
                .build();
    }
}
```

`RiskFeatureStore` is an application interface shown here to make the integration boundary explicit; implement it using your trusted event or feature store and make that implementation a Spring bean. The auto-configuration supplies `IamRiskDecisionAgent` and `RiskAwareAuthorizationManager` after it finds both extension beans. The manager only governs routes where you attach it; it does not silently protect every route.

When a decision reaches the configured threshold, the manager allows the request only if the authenticated principal already has the configured MFA authority (`AMR_MFA` by default). Your JWT authentication converter or authentication provider must map verified MFA evidence to that authority. Context resolution and signal-provider runtime errors also deny the request.

## Manual step-up

The manual route-level and method-level APIs are in the current source and require `0.2.0-SNAPSHOT`; they are not part of the published `0.1.1` artifacts yet. Publish the current SDK source to Maven Local using the command above, and use that snapshot in the consumer while developing:

```kotlin
repositories {
    mavenLocal()
    mavenCentral()
}

dependencies {
    implementation("io.github.manonworldrepository:iam-risk-spring-boot-starter:0.2.0-SNAPSHOT")
}
```

Configure the challenge values to match the high-assurance flow supported by your identity provider. These values populate the `WWW-Authenticate` response when an explicitly protected route needs step-up:

```yaml
iam:
  risk:
    mfa-authority: AMR_MFA
    step-up-acr: gold
    step-up-max-age: 5m
```

The starter auto-configures `StepUpAuthorizationManager`, `StepUpAccessDeniedHandler`, and a default `StepUpAuthenticationEvaluator` that checks for the configured MFA authority. For a JWT/OIDC application, replace the default evaluator with one that verifies the issuer's high-assurance claim and freshness. The complete configuration below reads the required ACR and maximum age from `iam.risk.step-up-acr` and `iam.risk.step-up-max-age`; it also allows 30 seconds of clock skew:

```java
import io.github.manonworldrepository.iamrisk.spring.IamRiskProperties;
import io.github.manonworldrepository.iamrisk.spring.StepUpAccessDeniedHandler;
import io.github.manonworldrepository.iamrisk.spring.StepUpAuthenticationEvaluator;
import io.github.manonworldrepository.iamrisk.spring.StepUpAuthorizationManager;
import java.time.Instant;
import java.util.Date;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class StepUpSecurityConfiguration {

    @Bean
    StepUpAuthenticationEvaluator stepUpAuthenticationEvaluator(IamRiskProperties properties) {
        return (authentication, request) -> {
            if (!(authentication instanceof JwtAuthenticationToken jwtAuthentication)) {
                return false;
            }

            Jwt jwt = jwtAuthentication.getToken();
            Object claim = jwt.getClaims().get("auth_time");
            Instant authTime = claim instanceof Instant instant ? instant
                    : claim instanceof Number seconds ? Instant.ofEpochSecond(seconds.longValue())
                    : claim instanceof Date date ? date.toInstant()
                    : null;
            if (!properties.getStepUpAcr().equals(jwt.getClaimAsString("acr")) || authTime == null) {
                return false;
            }

            Instant now = Instant.now();
            return !authTime.isBefore(now.minus(properties.getStepUpMaxAge()))
                    && !authTime.isAfter(now.plusSeconds(30));
        };
    }

    @Bean
    SecurityFilterChain securityFilterChain(
            HttpSecurity http,
            StepUpAuthorizationManager stepUpAuthorizationManager,
            StepUpAccessDeniedHandler stepUpAccessDeniedHandler) throws Exception {
        return http
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers("/api/payments/confirm/**").access(stepUpAuthorizationManager)
                        .anyRequest().authenticated())
                .exceptionHandling(exceptions -> exceptions
                        .accessDeniedHandler(stepUpAccessDeniedHandler))
                .oauth2ResourceServer(resourceServer -> resourceServer
                        .jwt(Customizer.withDefaults()))
                .build();
    }
}
```

The route matcher is the manual trigger: it applies regardless of risk score. An authenticated request that fails the evaluator is denied and marked for step-up; the handler returns `401` with a challenge such as `Bearer error="insufficient_user_authentication", acr_values="gold", max_age="300"` and `Cache-Control: no-store`. The client must start an OIDC authorization flow requesting that ACR and maximum age, then retry with the newly issued token. Unauthenticated requests are not mislabeled as step-up challenges. If the evaluator fails unexpectedly, access is denied without claiming that authentication can fix the failure.

## Method-level step-up

Use `@RequireStepUp` on a public method of a Spring-managed bean when only one operation needs stronger authentication, rather than applying a step-up manager to every route handled by a controller. The auto-configured aspect evaluates the current `Authentication` with the same `StepUpAuthenticationEvaluator` used by `StepUpAuthorizationManager`:

```java
import io.github.manonworldrepository.iamrisk.spring.RequireStepUp;
import org.springframework.stereotype.Service;

@Service
public class PaymentService {

    @RequireStepUp
    public PaymentReceipt confirmTransfer(Transfer transfer) {
        return paymentGateway.submit(transfer);
    }
}
```

Make sure the `SecurityFilterChain` configures `StepUpAccessDeniedHandler` as shown above. If an authenticated request does not meet the evaluator, the aspect marks the current request and denies the method call before the method body runs; the handler returns the configured `401` ACR/max-age challenge. Unauthenticated calls use the normal authentication entry point. Evaluator errors, or calls without an HTTP request context, fail closed without issuing a step-up challenge. As with other Spring proxy-based features, invoke the method through its Spring bean proxy; private, final, or self-invoked methods are not intercepted. The annotation protects the annotated method, not unrelated routes or other direct calls to the underlying operation.

The starter does not configure Keycloak or another identity provider. Configure its authentication flow and client to honor the requested ACR/max-age, validate claims from a trusted issuer, and ensure the client safely retries after step-up. For the concrete Spring Boot sample route and local Keycloak exercise, see the [parent project README](../README.md#manual-route-level-step-up-in-the-sample-application).

## Optional adapters and security boundaries

- Add `io.github.manonworldrepository:iam-risk-redis:0.1.1` only when using the Redis velocity adapter. See the [SDK README's Redis section](README.md#optional-redis-velocity-store) for its HMAC secret, Spring Data Redis setup, and window operations.
- Add `io.github.manonworldrepository:iam-risk-ai:0.1.1` only when using the OpenAI-compatible advisory client. See the [SDK README's AI section](README.md#optional-ai-advisory) for endpoint configuration and response validation.
- Neither Redis nor an AI provider is required by the core or Spring starter. AI output is advisory and must never override authorization or directly mutate IAM resources.
- Resolve tenant scope from authenticated, verified identity context. Keep authorization deterministic and audit the consuming application's final decisions.