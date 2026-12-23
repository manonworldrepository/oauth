# IAM Risk SDK Usage Examples

This guide shows how to consume the reusable SDK from a plain Java application or a Spring Boot/Spring Security application. The release artifacts are published to GitHub Packages; Maven Local remains available for local development. The example uses SDK version `0.1.0` and requires Java 25.

For local development, run the following from the repository root to build and publish `0.1.0-SNAPSHOT` artifacts to your local Maven repository:

```powershell
.\gradlew.bat -p .\iam-risk-sdk publishToMavenLocal
```

For GitHub Packages, use the repository URL `https://maven.pkg.github.com/manonworldrepository/oauth`. Maven/Gradle downloads require authentication even when the package is public. Create a classic personal access token with `read:packages` and provide it as an environment variable; do not put the token in source control. For example, in PowerShell:

```powershell
$env:GITHUB_USERNAME = '<your-github-username>'
$env:GITHUB_TOKEN = '<classic-token-with-read:packages>'
```

The initial package visibility is private. An owner can change it from the package's GitHub **Package settings**; public visibility is irreversible, so only do this when public distribution is intended.

## Plain Java consumer

The Java-only core has no Spring, Redis, or AI runtime requirement. Add this dependency to a Gradle consumer:

```kotlin
repositories {
    maven {
        name = "GitHubPackages"
        url = uri("https://maven.pkg.github.com/manonworldrepository/oauth")
        credentials {
            username = System.getenv("GITHUB_USERNAME")
            password = System.getenv("GITHUB_TOKEN")
        }
    }
    mavenCentral()
}

dependencies {
    implementation("com.adapter.ai:iam-risk-core:0.1.0")
}
```

For a Maven consumer, add the GitHub repository and coordinates to `pom.xml`:

```xml
<repositories>
    <repository>
        <id>github</id>
        <url>https://maven.pkg.github.com/manonworldrepository/oauth</url>
    </repository>
</repositories>

<dependency>
    <groupId>com.adapter.ai</groupId>
    <artifactId>iam-risk-core</artifactId>
    <version>0.1.0</version>
</dependency>
```

In `~/.m2/settings.xml`, configure credentials using the environment variables above (the server id must match the repository id):

```xml
<settings>
    <servers>
        <server>
            <id>github</id>
            <username>${env.GITHUB_USERNAME}</username>
            <password>${env.GITHUB_TOKEN}</password>
        </server>
    </servers>
</settings>
```

Evaluate trusted, already-collected features and inspect the resulting findings and deterministic remediation plan:

```java
import com.adapter.ai.iamrisk.core.IamRiskDecisionAgent;
import com.adapter.ai.iamrisk.core.RiskDecision;
import com.adapter.ai.iamrisk.core.RiskRemediationPlanner;
import com.adapter.ai.iamrisk.core.RiskSignals;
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
    maven {
        name = "GitHubPackages"
        url = uri("https://maven.pkg.github.com/manonworldrepository/oauth")
        credentials {
            username = System.getenv("GITHUB_USERNAME")
            password = System.getenv("GITHUB_TOKEN")
        }
    }
    mavenCentral()
}

dependencies {
    implementation("com.adapter.ai:iam-risk-spring-boot-starter:0.1.0")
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

import com.adapter.ai.iamrisk.core.RiskContext;
import com.adapter.ai.iamrisk.core.RiskSignals;

public interface RiskFeatureStore {
    RiskSignals load(RiskContext context);
}
```

Provide the two required SDK extension beans and explicitly attach the manager to sensitive routes:

```java
package example.security;

import com.adapter.ai.iamrisk.core.RiskContext;
import com.adapter.ai.iamrisk.core.RiskSignalsProvider;
import com.adapter.ai.iamrisk.spring.RiskAwareAuthorizationManager;
import com.adapter.ai.iamrisk.spring.RiskContextResolver;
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

When a decision reaches the configured threshold, the manager allows the request only if the authenticated principal already has the configured MFA authority (`AMR_MFA` by default). Your JWT authentication converter or authentication provider must map verified MFA evidence to that authority. The starter returns an authorization denial when step-up is missing; it does not redirect to Keycloak or initiate an interactive step-up challenge. Context resolution and signal-provider runtime errors also deny the request.

## Optional adapters and security boundaries

- Add `com.adapter.ai:iam-risk-redis:0.1.0` only when using the Redis velocity adapter. See the [SDK README's Redis section](README.md#optional-redis-velocity-store) for its HMAC secret, Spring Data Redis setup, and window operations.
- Add `com.adapter.ai:iam-risk-ai:0.1.0` only when using the OpenAI-compatible advisory client. See the [SDK README's AI section](README.md#optional-ai-advisory) for endpoint configuration and response validation.
- Neither Redis nor an AI provider is required by the core or Spring starter. AI output is advisory and must never override authorization or directly mutate IAM resources.
- Resolve tenant scope from authenticated, verified identity context. Keep authorization deterministic and audit the consuming application's final decisions.