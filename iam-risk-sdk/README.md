# Reusable IAM Risk SDK

This standalone Gradle project extracts reusable IAM risk capabilities from the parent OAuth sample. It is split into optional artifacts so plain Java consumers do not need Spring, Redis, or an AI client. The SDK is licensed under Apache-2.0; see [LICENSE](LICENSE).

For complete, copyable consumer walkthroughs, see [USAGE.md](USAGE.md) for both plain Java and Spring Boot/Spring Security integration.

## Modules

| Artifact | Purpose | Runtime dependencies |
| --- | --- | --- |
| `iam-risk-core` | Java-only risk signals, deterministic evaluation for the five included threat patterns, versioned findings, remediation planning, and extension interfaces. | Java 25 only |
| `iam-risk-spring-boot-starter` | Spring Boot auto-configuration, risk-aware authorization, and route- or method-level step-up with an ACR/max-age challenge handler. | Spring Boot, Spring Security, and Spring AOP |
| `iam-risk-redis` | Tenant-scoped velocity keys, HMAC identifier pseudonymization, idempotency, and sliding-window Lua scripts. | Spring Data Redis |
| `iam-risk-ai` | Optional OpenAI-compatible chat-completions client that returns validated, bounded advisory text. | Jackson and Java HTTP client |

AI output is informational only. It never makes allow/deny decisions, changes the deterministic risk score, or mutates roles, policies, groups, sessions, or credentials. Applications remain responsible for event collection, tenant resolution, authentication-evidence validation, identity-provider flows, and final policy enforcement.

## Build and publish

Use the parent repository's Gradle wrapper from `D:\oauth` in PowerShell:

```powershell
.\gradlew.bat -p .\iam-risk-sdk test
.\gradlew.bat -p .\iam-risk-sdk publishToMavenLocal
```

The latest published release is `0.2.0`. The current source version publishes locally as `0.2.0-SNAPSHOT`; add `mavenLocal()` to a consumer's repositories for local testing. The SDK is licensed under Apache-2.0; see [LICENSE](LICENSE).

Release `iam-risk-sdk-v0.2.0` is published in Central Portal under `io.github.manonworldrepository`; all four artifact POMs are publicly resolvable from Maven Central. This release includes the manual route- and method-level step-up APIs documented below. To publish a later release, push a new tag named `iam-risk-sdk-v<version>`. The `Publish IAM Risk SDK` workflow runs tests, publishes all four artifacts to GitHub Packages, and uploads signed bundles to Maven Central staging. Review and publish the staging deployment in Central Portal. Previously published GitHub Packages version `0.1.0` uses the old `com.adapter.ai` groupId; releases from `0.1.1` use `io.github.manonworldrepository`.

Before pushing the tag, add these repository Actions secrets: `MAVEN_CENTRAL_USERNAME` and `MAVEN_CENTRAL_PASSWORD` (the Central Portal user-token pair), `MAVEN_CENTRAL_SIGNING_KEY` (ASCII-armored GPG private key), and `MAVEN_CENTRAL_SIGNING_KEY_PASSWORD`. Never commit or share the private key or token. The workflow uploads to a staging deployment; review validation and explicitly publish that deployment in Central Portal. Maven Central indexing can take 10–30 minutes after release. These public Central artifacts are consumed by both Maven and Gradle through Maven Central; they are not Gradle plugins and are not published to the Gradle Plugin Portal.

GitHub Packages remains an additional destination. Its Maven downloads require authentication, including for public packages; consumers need a classic personal access token with `read:packages`. A new GitHub package is private by default, and changing it to public is irreversible.

## Plain Java usage

Only the core artifact is needed for the published `0.2.0` release:

```kotlin
repositories {
    mavenCentral()
}

dependencies {
    implementation("io.github.manonworldrepository:iam-risk-core:0.2.0")
}
```

```java
RiskSignals signals = new RiskSignals(
        12, 6, false, false, false, 0, false, 0, 0, 0, 0);
RiskDecision decision = new IamRiskDecisionAgent().evaluate(signals);
List<RiskRemediationPlanner.Remediation> plan = RiskRemediationPlanner.defaults().plan(decision);
```

The Java agent detects credential stuffing, impossible travel/new network plus device, OAuth exchange bursts/unusual scopes, privileged-action or sensitive-grant velocity, and repeated denied MFA pushes. The returned plan describes deterministic controls; the application must implement and enforce those controls for its own endpoints and identity provider.

## Spring Boot and Spring Security

Add the starter and provide both application-specific extension beans. The stable artifact example uses the published `0.2.0` release. The starter intentionally does not guess the tenant from request parameters or derive telemetry itself:

```kotlin
dependencies {
    implementation("io.github.manonworldrepository:iam-risk-spring-boot-starter:0.2.0")
}
```

```yaml
iam:
  risk:
    step-up-threshold: 0.75
    mfa-authority: AMR_MFA
    step-up-acr: gold
    step-up-max-age: 5m
```

Implement `RiskContextResolver` using verified authentication claims to resolve the tenant and subject, and implement `RiskSignalsProvider` using trusted event/feature data. Then apply the auto-configured `RiskAwareAuthorizationManager` to the sensitive routes in the consuming `SecurityFilterChain`. The manager denies unauthenticated requests, requests requiring step-up without the configured MFA authority, and requests when context resolution or signal retrieval fails. It does not itself redirect to an identity provider for interactive MFA.

## Manual route- and method-level step-up (published in SDK 0.2.0)

The route and method APIs are included in the published `0.2.0` artifact; the dependency example below uses that release. To test newer, unreleased source locally, publish the current SDK to Maven Local and replace the dependency version with `0.2.0-SNAPSHOT`:

```powershell
.\gradlew.bat -p .\iam-risk-sdk publishToMavenLocal
```

```kotlin
repositories {
    mavenLocal()
    mavenCentral()
}

dependencies {
    implementation("io.github.manonworldrepository:iam-risk-spring-boot-starter:0.2.0")
}
```

Auto-configuration supplies `StepUpAuthorizationManager`, `StepUpAccessDeniedHandler`, and a default `StepUpAuthenticationEvaluator` that looks for the configured MFA authority. Attach the manager only to routes where the application must always require stronger authentication, independently of risk scoring. Configure the exception handler so the marked denial becomes a challenge:

```java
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
            .oauth2ResourceServer(resourceServer -> resourceServer.jwt(Customizer.withDefaults()))
            .build();
}
```

The manager denies unauthenticated/anonymous requests without marking a step-up challenge. For an authenticated request, it allows access only when the evaluator returns `true`; otherwise it marks that request and denies it. The handler responds with `401` and `WWW-Authenticate: Bearer error="insufficient_user_authentication", acr_values="gold", max_age="300"`. The client must start an OIDC authorization flow requesting the challenged ACR and max age, then retry with the newly issued token.

For a single operation in a Spring bean, use the method-level `@RequireStepUp` annotation instead of adding a route matcher:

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

The auto-configured aspect uses the same `StepUpAuthenticationEvaluator` and request marker as the route manager. Configure `StepUpAccessDeniedHandler` on the `SecurityFilterChain`; an authenticated call that fails the evaluator is denied before the method body runs and receives the configured ACR/max-age challenge. Unauthenticated calls use the normal authentication entry point, while evaluator failures and calls without an HTTP request context fail closed without a step-up challenge. The annotated method must be invoked through its Spring bean proxy; private, final, or self-invoked methods are not intercepted. See [USAGE.md](USAGE.md#method-level-step-up) for the full details and limitations.

For production, override `StepUpAuthenticationEvaluator` to validate the issuer-specific high-assurance claim and freshness (for example, `acr=gold` plus a recent `auth_time`). Mapping an MFA authority is safe only when the authentication converter derives it from verified, sufficiently fresh evidence. Configure the expected challenge values under `iam.risk.step-up-acr` and `iam.risk.step-up-max-age`. The starter does not redirect browsers, authenticate factors, or configure Keycloak/another identity provider for you.

See [USAGE.md](USAGE.md#manual-step-up) for complete evaluator, configuration, route, and method examples. The main sample application has a matching manual route at `/api/protected/manual-step-up/check`; see the [parent project README](../README.md#manual-route-level-step-up-in-the-sample-application).

## Optional Redis velocity store

Add `iam-risk-redis` and configure a unique secret of at least 32 UTF-8 bytes through protected configuration:

```yaml
iam:
  risk:
    redis:
      hmac-secret: ${IAM_RISK_REDIS_HMAC_SECRET}
```

Provide a Spring Boot `StringRedisTemplate` connection. The auto-configuration then exposes `RedisVelocityStore`; use `recordEvent` for atomic idempotent sliding-window updates and `countWindow` to query a window. Event, tenant, subject, metric, and member values are HMACed before becoming Redis key/member material. The per-tenant Redis Cluster hash tag keeps script keys in the same slot. Plan HMAC key rotation because it changes key names. Set a deduplication TTL covering expected retries and a sorted-set TTL appropriate for the feature window.

## Optional AI advisory

Add `iam-risk-ai`, configure the endpoint, model, optional API key, and timeout in application-owned configuration, then instantiate `OpenAiCompatibleRiskAdvisor`. The endpoint must be an absolute HTTP(S) URL; use HTTPS for remote providers. The client sends aggregate signals and deterministic findings only, enforces a bounded HTTP timeout and response size, and rejects outputs that do not match the two-string advisory schema. Do not send access tokens, raw credentials, or unnecessary personal data. Treat returned text as untrusted display/advisory content; never parse it into IAM operations or authorization decisions.

## Boundaries and verification

- Keycloak/OIDC JWT verification, telemetry ingestion, signal quality, tenant mapping, audit storage, identity-provider flow setup, and provider credentials remain the consuming application's responsibility.
- Redis is optional; the core and Spring modules do not require it.
- The Spring starter exports an authorization manager but does not silently apply it to every route; route configuration must be explicit.
- Tests use local HTTP stubs and unit-level checks. Redis server behavior should additionally be verified with the consumer's supported Redis/Testcontainers environment.