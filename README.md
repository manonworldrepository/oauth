# AI-Assisted IAM Engineering Sample (Java)

This repository is a Spring Boot/Java sample of security-conscious patterns for adding risk signals and automation to Identity and Access Management (IAM). It demonstrates Keycloak-issued JWT validation, risk-aware step-up decisions, Redis velocity tracking, and guarded policy-review workflows.

AI is treated as an advisory signal, not as the authority that grants access. Token verification and policy decisions should remain deterministic, auditable, and enforced by trusted application code.

## Contents

- [Requirements](#requirements)
- [Version inventory](#version-inventory)
- [Continuous integration](#continuous-integration)
- [Build and test](#build-and-test)
- [Local risk demo](#local-risk-demo)
- [What is implemented](#what-is-implemented)
- [Redis velocity tracking](#redis-velocity-tracking)
- [Container deployment](#container-deployment)
- [Configuration](#configuration)
- [Project layout](#project-layout)
- [Scope and production considerations](#scope-and-production-considerations)
- [References](#references)

## Requirements

- Java 25 (the Gradle toolchain is configured for Java 25).
- Docker for the Keycloak and Redis Testcontainers integration tests. Without Docker, those tests are configured to be disabled; unit tests still run.
- Docker Compose for the local container stack; Helm and Kubernetes for the chart deployment.
- Network access on the first container-test run to obtain the Keycloak and Redis images, unless the images are already available locally.

The Gradle wrapper is included, so a separate Gradle installation is not required.

## Version inventory

Repository-declared versions and the local tool versions installed for this setup are listed below. The local tool versions were checked on 2026-12-22; they are a workstation snapshot, not requirements that every contributor must match exactly.

| Component | Version | Source or notes |
| --- | --- | --- |
| Java toolchain | 25 | `build.gradle.kts` |
| PowerShell `java` runtime | 25.0.5.0.2 | Microsoft OpenJDK |
| Gradle wrapper | 9.9.4 | `gradle/wrapper/gradle-wrapper.properties` |
| Gradle runtime JVM | 21.0.2 | GraalVM Community; the Gradle Java toolchain remains 25 |
| Spring Boot | 4.2.1 | Gradle plugin and managed dependencies |
| Spring dependency management plugin | 1.1.7 | `build.gradle.kts` |
| Testcontainers | 2.0.5 | Test dependency |
| Keycloak Testcontainers | 4.4.1 | Test dependency |
| Keycloak image | 26.4.1 | Testcontainers, Compose, and Helm |
| Redis image | 7.4.2-alpine | Testcontainers, Compose, and Helm |
| Ollama image | 0.40.22 | Optional Compose and Helm service |
| Java container base | Eclipse Temurin 25 JDK/JRE | `Dockerfile` tags `25-jdk` and `25-jre` |
| Application / Helm chart | `0.0.1-SNAPSHOT` / `0.1.0` | Application version / chart version |
| GitHub Actions checkout | 7.0.1 | `.github/workflows/ci.yml` |
| GitHub Actions setup-java | 6.3.0 | `.github/workflows/ci.yml` |
| Gradle GitHub Actions | 6.5.0 | Wrapper validation and Gradle setup in `.github/workflows/ci.yml` |
| Windows `kubectl` | 1.38.0 | Installed through Scoop |
| WSL `kubectl` | 1.37.4 | Ubuntu 22.04 |
| Helm | 4.3.3 | Installed for Windows and WSL |
| Minikube | 1.39.0 | Installed for Windows and WSL |
| WSL Docker Engine / Compose | 29.9.3 / 5.7.0 | Available in Ubuntu 22.04; a Windows Docker engine is not installed |
| Kubernetes API server | Target 1.37.4; not currently running | Minikube reports `Stopped`; the Docker driver failed with a cgroup `devices.allow` error, so API readiness and the server version could not be verified. |

The PowerShell clients were installed with `scoop install kubectl helm minikube`; the WSL binaries are separate installations. Docker Engine/Compose are available only inside WSL on this workstation. A local Minikube cluster also requires a working supported driver. Do not treat installed `kubectl`/Helm clients or the requested Kubernetes version as proof that a cluster is ready; check `minikube status` and `kubectl get nodes` before deploying the chart. The project’s directly pinned image and build versions are maintained in `compose.yaml`, `helm/iam-ai/values.yaml`, `Dockerfile`, and `build.gradle.kts`; the CI action releases are pinned in `.github/workflows/ci.yml`.

## Continuous integration

The `.github/workflows/ci.yml` workflow runs the Gradle test suite on pushes to `main`, pull requests, and manual dispatch. It uses the latest stable GitHub Actions releases checked on 2026-12-22, Temurin Java 25, and an Ubuntu GitHub-hosted runner with Docker available for the Keycloak and Redis Testcontainers tests. The workflow only builds and tests the project, so it requires no GitHub secrets.

## Build and test

Run the complete test suite from the repository root in PowerShell:

```powershell
.\gradlew.bat test
```

Run only the tests for a particular component:

```powershell
.\gradlew.bat test --tests 'com.adapter.ai.oauth.iam.risk.RiskAwareAuthorizationManagerTest'
.\gradlew.bat test --tests 'com.adapter.ai.oauth.iam.risk.IamRiskDecisionAgentTest'
.\gradlew.bat test --tests 'com.adapter.ai.oauth.iam.governance.PolicyReviewGateTest'
.\gradlew.bat test --tests 'com.adapter.ai.oauth.iam.redis.*'
.\gradlew.bat test --tests 'com.adapter.ai.oauth.iam.security.KeycloakResourceServerIntegrationTest'
```

Start the Spring Boot application with:

```powershell
.\gradlew.bat bootRun
```

The application currently provides a starting point and component examples; it does not expose a complete IAM API or configure a production authorization policy by itself.

## Local risk demo

The opt-in `demo` profile exposes a loopback-only, read-only simulator for the five risk patterns. Start it in PowerShell:

```powershell
.\gradlew.bat bootRun --args="--spring.profiles.active=demo"
```

In another PowerShell window, list the scenarios and request each one:

```powershell
Invoke-RestMethod 'http://127.0.0.1:8080/demo/risk'
$scenarios = @('credential-stuffing', 'session-hijacking', 'oauth-client-runaway', 'privilege-escalation', 'mfa-fatigue')
foreach ($scenario in $scenarios) {
    Invoke-RestMethod "http://127.0.0.1:8080/demo/risk/$scenario" | ConvertTo-Json -Depth 8
}
```

These GET requests feed fixed, synthetic `RiskSignals` into the deterministic `IamRiskDecisionAgent`. They do not generate real failed logins, hijack a session, call Keycloak, or send MFA pushes. The response shows the finding, score, reason code, step-up indication, and recommended mitigation: rate-limit the source without locking out victims; step up and review a suspicious session; throttle an unusual OAuth client and alert its owner; hold sensitive privilege changes for owner approval; or stop repeated pushes and use another factor. The simulator is not connected to the authentication pipeline, Redis telemetry, or Ollama, so it demonstrates advisory decisions—not actual enforcement or autonomous AI. Only the demo profile exposes these routes, allows their GET requests, denies other requests, and binds the server to `127.0.0.1`.

Run the demo endpoint tests with:

```powershell
.\gradlew.bat test --tests 'com.adapter.ai.oauth.iam.risk.IamRiskDemoControllerTest'
```

## What is implemented

### Keycloak JWT test coverage

`KeycloakResourceServerIntegrationTest` starts a Keycloak Testcontainer and imports `src/test/resources/iam-test-realm.json`. It obtains test tokens and verifies that:

- A correctly signed token from the configured realm is accepted and contains the expected `iam-user` role.
- The test admin account has the `iam-admin` role.
- A tampered token signature is rejected.
- A token with an unexpected issuer is rejected.

These tests exercise Spring Security's JWT decoder directly. They do not yet test a running HTTP resource server or role-to-authority conversion in an application security filter chain.

### Risk-aware authorization

`RiskAwareAuthorizationManager` accepts a `RiskScoringClient` abstraction and uses its `RiskAssessment` to decide whether an authenticated request needs MFA (`AMR_MFA`). The configured threshold defaults to `0.75` and can be set with `iam.risk.step-up-threshold`.

- Unauthenticated requests are denied without calling the scorer.
- Low-risk requests are allowed by this manager.
- A high score or explicit `stepUpRequired` result requires MFA.
- If scoring fails, ordinary routes use a low-risk fallback, while `/admin` and `/admin/...` requests are denied.
- Risk scores must be finite values from `0` to `1`; assessments also carry a reason code, model version, and feature-schema version.

The repository defines the scorer interface, not a live model or remote scoring client. The manager must also be wired into the application's Spring Security authorization rules before it can protect endpoints.

### IAM risk decision agent

`IamRiskDecisionAgent` provides an explainable advisory baseline for credential stuffing, session hijacking/impossible travel, non-human OAuth client runaway behavior, privilege-escalation velocity, and MFA push fatigue. It combines bounded counters and anomaly flags into versioned findings with reason codes and recommendations, and implements the existing `RiskScoringClient` contract so its score can feed `RiskAwareAuthorizationManager`.

Recommendations are not automated account, token, or policy mutations. In particular, credential-stuffing findings recommend source throttling and suppressing victim-account lockouts; privilege changes are held for owner approval; and suspicious sessions or MFA fatigue require step-up or an alternate factor. `RiskSignalsProvider` is the integration boundary for trusted telemetry/feature data (for example, Redis velocity counters and identity-event baselines). The application does not currently include a concrete provider, trained ML model, or LLM, so this is a deterministic, testable decision policy—not a claim of autonomous AI inference. Thresholds in the starter policy must be calibrated against tenant-specific telemetry before production use.

### Guarded policy review

`PolicyReviewGate` validates a structured policy draft, rejects cross-tenant reviews and policy diffs containing common credential patterns, and delegates syntax checks to a `PolicyLinter`. Valid drafts require approval by a tenant owner; missing reviewer identity leaves a valid draft in `AWAITING_HUMAN_APPROVAL`. The decision agent does not generate or apply policy changes.

Secret detection is expressed as a Jakarta Bean Validation `@Pattern` constraint on `PolicyDraft.policyDiff`. Tests cover password/client-secret/token/private-key patterns, bearer tokens, private-key markers, tenant isolation, lint rejection, and human-owner approval. This gate does not call an LLM or persist review decisions.

Any future model integration must keep structured output constrained to validated types, run generated policy diffs through static linting, and require explicit tenant-owner approval before changes. Redact secrets and credentials before constructing prompts. Any future retrieval index must enforce tenant scoping at retrieval time; the current project has no prompt pipeline or RAG index. Never treat a model response as an instruction to mutate IAM roles, trust policies, SCIM groups, or sessions.

### Test coverage overview

| Area | Coverage |
| --- | --- |
| Risk authorization and decision agent | Unauthenticated requests, low/high risk, MFA step-up, scorer outage behavior, invalid scores, all five threat patterns, combined findings, and feature validation. |
| Policy review | Secret-pattern rejection, tenant boundary, lint results, required draft fields, and owner approval. |
| Redis velocity | External Lua resource execution, deduplication, sliding-window pruning, tenant/metric isolation, and invalid input handling. |
| Keycloak | Valid signature/issuer, realm roles, tampered signatures, and unexpected issuer rejection. |

## Redis velocity tracking

`RedisVelocityStore` records timestamped events in a Redis sorted set and uses a separate deduplication key to avoid counting a retried `eventId` more than once. The Lua script performs pruning, deduplication, insertion, and count retrieval atomically. The script is kept at `src/main/resources/redis/dedup_and_window.lua` and loaded through `RedisScriptConfig`.

The store:

- Uses tenant-scoped HMAC-SHA256 digests for tenant, subject, metric, and event identifiers rather than placing raw identifiers in Redis keys.
- Places both script keys in the same Redis Cluster hash slot using a hashed tenant tag.
- Rejects blank identifiers, negative timestamps, non-positive windows/TTLs, and HMAC secrets shorter than 32 UTF-8 bytes.
- Returns whether the event was a duplicate and the current count in the sliding window.

The integration test uses Redis `7.4.2-alpine`. Its test window and TTL are controlled by test inputs; in a deployment, choose a deduplication TTL that covers the expected retry period and a velocity-key TTL that covers the feature window. Keep Redis access private, avoid raw PII in dimensions, monitor memory/cardinality, and decide explicitly how authorization behaves if Redis is unavailable.

The store bean is conditional on the `iam.velocity.hmac-secret` property. For local development, provide a unique secret of at least 32 bytes through the environment rather than committing it to source control. For example, in PowerShell:

```powershell
$env:IAM_VELOCITY_HMAC_SECRET = '<provide-a-random-secret-of-at-least-32-bytes>'
```

Spring Boot maps that environment variable to `iam.velocity.hmac-secret`. Use a secrets manager or equivalent protected configuration in deployed environments, and plan secret rotation because changing the HMAC key changes the identifiers used for Redis keys.

## Container deployment

The root `Dockerfile` builds the Spring Boot application as a non-root container. `compose.yaml` provides a local development stack with the app, Keycloak `26.4.1`, and Redis `7.4.2-alpine`; Ollama `0.40.22` is available under the `ai` profile and keeps downloaded model data in a named volume. Keycloak runs in development mode for local use only. Redis and model endpoints should not be exposed publicly.

Set `IAM_VELOCITY_HMAC_SECRET`, `KEYCLOAK_ADMIN_USERNAME`, and `KEYCLOAK_ADMIN_PASSWORD` in the shell before starting Compose; Compose intentionally refuses to start without them. Use independently generated values, not the sample Keycloak test credentials. Start the stack with `docker compose up --build`, or include Ollama with `docker compose --profile ai up --build`. Pull a model into Ollama with `docker compose exec ollama ollama pull qwen2.5:0.5b`. The Java application currently does not call Ollama; it remains a separately provisioned inference service until a guarded, non-blocking advisory integration is implemented.

The Helm chart is in `helm/iam-ai`. It deploys the app, Keycloak, Redis, and Ollama as internal Kubernetes services. Create Kubernetes Secrets before installing: `iam-app-secrets` must contain `IAM_VELOCITY_HMAC_SECRET`, and `iam-keycloak-admin` must contain `username` and `password`. Then install with `helm upgrade --install iam-ai ./helm/iam-ai --set app.velocity.secretName=iam-app-secrets --set keycloak.adminSecretName=iam-keycloak-admin --set app.image.repository=<your-image-repository> --set app.image.tag=<your-image-tag>`. The chart's Keycloak uses `start-dev` and is a development example, not a production Keycloak deployment; production use requires an external database, TLS/hostname configuration, secret management, and appropriately hardened service policies. Ollama model weights are persisted on a PVC; pull the desired model into the Ollama pod after installation.

## Configuration

`src/main/resources/application.yaml` currently sets only the Spring application name. The risk threshold defaults to `0.75`; Redis velocity storage is not registered unless `iam.velocity.hmac-secret` is supplied. Configure the Redis connection using Spring Boot's `spring.data.redis.*` properties for your environment. Do not commit credentials or production secrets.

Example configuration shape (supply real values outside version control):

```yaml
iam:
  risk:
    step-up-threshold: 0.75
  velocity:
    hmac-secret: ${IAM_VELOCITY_HMAC_SECRET}

spring:
  data:
    redis:
      host: ${REDIS_HOST:localhost}
      port: ${REDIS_PORT:6379}
```

## Project layout

```text
Dockerfile                      Multi-stage, non-root application image
compose.yaml                    Local app, Keycloak, Redis, and optional Ollama stack
helm/iam-ai/                    Internal-service Kubernetes Helm chart
src/main/java/com/adapter/ai/oauth/
  OauthApplication.java
  iam/
    governance/                  Policy review gate and interfaces
    redis/                       Redis script configuration and velocity store
    risk/                        Risk signals, advisory decision agent, scorer interface, authorization manager
src/main/resources/
  application.yaml
  redis/dedup_and_window.lua     Atomic deduplication and sliding-window script
src/test/java/com/adapter/ai/oauth/
  iam/governance/                Policy-review tests
  iam/redis/                     Redis integration and input-validation tests
  iam/risk/                      Risk authorization tests
  iam/security/                  Keycloak JWT integration tests
src/test/resources/
  iam-test-realm.json            Isolated Keycloak test realm and accounts
```

## Scope and production considerations

This codebase demonstrates selected IAM building blocks; it is not a complete IAM platform. The following broader architecture ideas are not implemented here and require separate design, code, and operational controls:

- Kafka event ingestion, stream processing, baseline storage, and non-human identity anomaly detection.
- A production ML model, feature pipeline/store, concrete risk-signal provider, model monitoring, or model-drift controls. Compose and Helm provision Ollama, but the Java app does not yet invoke it.
- An HTTP authorization server/resource-server configuration that wires token validation, realm-role mapping, and the risk manager into endpoint policy.
- Durable audit history, access-review workflows, policy persistence, or a production policy linter/OPA/Cedar integration.
- A prompt pipeline, retrieval system, policy-diff generation, or human approval user interface.

Keep signature and issuer validation and final authorization deterministic. Treat model output as untrusted input, require bounded timeouts and explicit fallback behavior, and never let generated policy or role changes take effect without validation and human approval. Minimize and protect identity telemetry, derive tenant scope from verified identity context rather than request parameters, maintain tenant isolation, and record enough decision metadata for audit and incident investigation.

The test Keycloak realm includes fixed development credentials and is intended only for isolated tests. Do not reuse those accounts or credentials outside the test environment.

## References

- [Gradle documentation](https://docs.gradle.org)
- [Spring Boot Gradle Plugin reference](https://docs.spring.io/spring-boot/4.2.1/gradle-plugin)
- [Spring Boot OCI image packaging](https://docs.spring.io/spring-boot/4.2.1/gradle-plugin/packaging-oci-image.html)
- [Gradle Build Scans](https://scans.gradle.com#gradle)

