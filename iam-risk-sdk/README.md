# Reusable IAM Risk SDK

This standalone Gradle project extracts reusable IAM risk capabilities from the parent OAuth sample. It is split into optional artifacts so plain Java consumers do not need Spring, Redis, or an AI client.

For complete, copyable consumer walkthroughs, see [USAGE.md](USAGE.md) for both plain Java and Spring Boot/Spring Security integration.

## Modules

| Artifact | Purpose | Runtime dependencies |
| --- | --- | --- |
| `iam-risk-core` | Java-only risk signals, deterministic evaluation for the five included threat patterns, versioned findings, remediation planning, and extension interfaces. | Java 25 only |
| `iam-risk-spring-boot-starter` | Spring Boot auto-configuration and a Spring Security `AuthorizationManager` that requires the configured MFA authority when deterministic risk exceeds the threshold. | Spring Boot and Spring Security |
| `iam-risk-redis` | Tenant-scoped velocity keys, HMAC identifier pseudonymization, idempotency, and sliding-window Lua scripts. | Spring Data Redis |
| `iam-risk-ai` | Optional OpenAI-compatible chat-completions client that returns validated, bounded advisory text. | Jackson and Java HTTP client |

AI output is informational only. It never makes allow/deny decisions, changes the deterministic risk score, or mutates roles, policies, groups, sessions, or credentials. Applications remain responsible for event collection, tenant resolution, step-up flows, and final policy enforcement.

## Build, local publication, and GitHub Packages

Use the parent repository's Gradle wrapper from `D:\oauth` in PowerShell:

```powershell
.\gradlew.bat -p .\iam-risk-sdk test
.\gradlew.bat -p .\iam-risk-sdk publishToMavenLocal
```

The modules publish locally as `com.adapter.ai:iam-risk-core:0.1.0-SNAPSHOT`, `com.adapter.ai:iam-risk-spring-boot-starter:0.1.0-SNAPSHOT`, `com.adapter.ai:iam-risk-redis:0.1.0-SNAPSHOT`, and `com.adapter.ai:iam-risk-ai:0.1.0-SNAPSHOT`. For local consumer testing, add `mavenLocal()` to its repositories.

To publish a release, push a tag named `iam-risk-sdk-v<version>` (for example, `iam-risk-sdk-v0.1.0`). The `Publish IAM Risk SDK` GitHub Actions workflow runs the SDK tests, then publishes all four Maven artifacts to `https://maven.pkg.github.com/manonworldrepository/oauth` using the workflow-scoped `GITHUB_TOKEN`; no personal access token or repository secret is required for publishing. The tag suffix sets the Maven artifact version, so `iam-risk-sdk-v0.1.0` publishes version `0.1.0`.

GitHub Packages Maven downloads require authentication, including for public packages. Consumers need a classic personal access token with `read:packages`, supplied through environment variables rather than committed to source. Configure the GitHub Maven repository in the consuming Gradle or Maven build as shown in [USAGE.md](USAGE.md). A newly published package is private by default; change its visibility in the GitHub package settings only if you intend to distribute it publicly. GitHub does not allow a public package to be made private again.

## Plain Java usage

Only the core artifact is needed:

```kotlin
repositories {
    mavenLocal()
}

dependencies {
    implementation("com.adapter.ai:iam-risk-core:0.1.0-SNAPSHOT")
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

Add the starter and provide both application-specific extension beans. The starter intentionally does not guess the tenant from request parameters or derive telemetry itself:

```kotlin
dependencies {
    implementation("com.adapter.ai:iam-risk-spring-boot-starter:0.1.0-SNAPSHOT")
}
```

```yaml
iam:
  risk:
    step-up-threshold: 0.75
    mfa-authority: AMR_MFA
```

Implement `RiskContextResolver` using verified authentication claims to resolve the tenant and subject, and implement `RiskSignalsProvider` using trusted event/feature data. Then apply the auto-configured `RiskAwareAuthorizationManager` to the sensitive routes in the consuming `SecurityFilterChain`. The manager denies unauthenticated requests, requests requiring step-up without the configured MFA authority, and requests when context resolution or signal retrieval fails. It does not itself redirect to an identity provider for interactive MFA.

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

- Keycloak/OIDC JWT verification, telemetry ingestion, signal quality, tenant mapping, audit storage, MFA redirects, and provider credentials remain the consuming application's responsibility.
- Redis is optional; the core and Spring modules do not require it.
- The Spring starter exports an authorization manager but does not silently apply it to every route; route configuration must be explicit.
- Tests use local HTTP stubs and unit-level checks. Redis server behavior should additionally be verified with the consumer's supported Redis/Testcontainers environment.