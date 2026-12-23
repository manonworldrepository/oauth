# AI-Assisted IAM Engineering Sample (Java)

This repository is a Spring Boot/Java sample of security-conscious patterns for adding risk signals and automation to Identity and Access Management (IAM). It demonstrates Keycloak-issued JWT validation, risk-aware step-up decisions, Redis velocity tracking, and guarded policy-review workflows.

AI is treated as an advisory signal, not as the authority that grants access. Token verification and policy decisions should remain deterministic, auditable, and enforced by trusted application code.

![Grafana IAM Risk & Security Overview dashboard](docs/images/iam-risk-security-overview.png)

## Contents

- [Requirements](#requirements)
- [Version inventory](#version-inventory)
- [Continuous integration](#continuous-integration)
- [Build and test](#build-and-test)
- [Local risk demo](#local-risk-demo)
- [Live local profile](#live-local-profile)
- [Prometheus and Grafana monitoring](#prometheus-and-grafana-monitoring)
- [Cross-platform scenario simulator](#cross-platform-scenario-simulator)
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
- Python 3.8+ (standard library only) to run the cross-platform scenario simulator.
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
| Prometheus image | 3.6.0 | Compose monitoring service |
| Grafana image | 12.2.0 | Compose monitoring service |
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

The `.github/workflows/ci.yml` workflow runs the Gradle test suite on pushes to `main`, pull requests, and manual dispatch. It uses the latest stable GitHub Actions releases checked on 2026-12-22, Temurin Java 25, and an Ubuntu GitHub-hosted runner. After the unit and Testcontainers tests, CI starts the live Compose stack, obtains Keycloak tokens, sends the five synthetic risk scenarios through Redis, and verifies the threat findings and accepted event types through Grafana's provisioned dashboard datasource. The simulator runs twice so Prometheus has counter samples for the dashboard's rate/increase panels. CI uses disposable test-only credentials and requires no GitHub secrets; it tears down its Compose containers and volumes after the job.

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

## Live local profile

The opt-in `live` Spring profile connects the application to Keycloak JWT validation, Redis-backed velocity features, and Ollama inference. The Compose `live` profile starts the app, Keycloak, Redis, Ollama, Prometheus, and Grafana, and imports `src/main/resources/keycloak/iam-live-realm.json`. Start Docker, then run in PowerShell:

```powershell
$env:IAM_VELOCITY_HMAC_SECRET = [Convert]::ToHexString([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$env:KEYCLOAK_ADMIN_USERNAME = 'dev-admin'
$env:KEYCLOAK_ADMIN_PASSWORD = [Convert]::ToBase64String([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(24))
$env:GRAFANA_ADMIN_PASSWORD = [Convert]::ToBase64String([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(24))
docker compose --profile live up --build -d
docker compose --profile live exec ollama ollama pull qwen2.5:0.5b
docker compose --profile live ps
```

On macOS or Linux, or in Ubuntu on WSL, run the equivalent Bash commands from the repository root:

```bash
export IAM_VELOCITY_HMAC_SECRET="$(openssl rand -hex 32)"
export KEYCLOAK_ADMIN_USERNAME='dev-admin'
export KEYCLOAK_ADMIN_PASSWORD="$(openssl rand -base64 24)"
export GRAFANA_ADMIN_PASSWORD="$(openssl rand -base64 24)"
docker compose --profile live up --build -d
docker compose --profile live exec ollama ollama pull qwen2.5:0.5b
docker compose --profile live ps
```

Keep the terminal with these environment variables open while managing the stack. On Windows, use PowerShell with Docker Compose available, or run the Bash commands in WSL from the repository mounted at `/mnt/d/oauth`. The first Ollama model pull can take several minutes. Wait until the app health check and Keycloak are reachable before running the simulator; verify with `http://127.0.0.1:8080/actuator/health` and `http://127.0.0.1:8081/realms/iam-live/.well-known/openid-configuration`. If the Grafana data volume was initialized earlier, use its existing admin password; changing `GRAFANA_ADMIN_PASSWORD` does not reset a persisted Grafana account.

The sample realm has local-only users `alice` and `telemetry-agent`; their development passwords are `alice-local-password` and `telemetry-local-password`. Do not reuse these credentials or the imported realm in a deployed environment. The `telemetry-agent` realm role is required to submit telemetry; `alice` can read an advisory. Both tokens include the local `tenant_id` claim. If no Grafana password is supplied, Compose uses `local-dev-only-change-me`; this fallback is for loopback-only development and should not be used beyond it.

Obtain local access tokens and submit a sample impossible-travel event:

```powershell
$tokenUri = 'http://127.0.0.1:8081/realms/iam-live/protocol/openid-connect/token'
$aliceToken = (Invoke-RestMethod -Uri $tokenUri -Method Post -ContentType 'application/x-www-form-urlencoded' -Body @{
    grant_type = 'password'; client_id = 'iam-local-client'; username = 'alice'; password = 'alice-local-password'
}).access_token
$writerToken = (Invoke-RestMethod -Uri $tokenUri -Method Post -ContentType 'application/x-www-form-urlencoded' -Body @{
    grant_type = 'password'; client_id = 'iam-local-client'; username = 'telemetry-agent'; password = 'telemetry-local-password'
}).access_token
$writerHeaders = @{ Authorization = "Bearer $writerToken" }
$event = @{ subjectId = 'alice'; eventId = [guid]::NewGuid().ToString(); type = 'IMPOSSIBLE_TRAVEL' } | ConvertTo-Json
Invoke-RestMethod -Uri 'http://127.0.0.1:8080/api/risk/events' -Method Post -Headers $writerHeaders -ContentType 'application/json' -Body $event
Invoke-RestMethod -Uri 'http://127.0.0.1:8080/api/risk/advisory' -Headers @{ Authorization = "Bearer $aliceToken" } | ConvertTo-Json -Depth 8
```

`POST /api/risk/events` accepts `FAILED_LOGIN`, `IMPOSSIBLE_TRAVEL`, `NEW_ASN`, `NEW_DEVICE`, `OAUTH_EXCHANGE`, `UNUSUAL_SCOPES`, `PRIVILEGED_ACTION`, `SENSITIVE_GRANT`, `MFA_PUSH_ATTEMPT`, and `MFA_PUSH_DENIAL`. For `FAILED_LOGIN`, `subjectId` is the affected account and `sourceId` is the observed source; other event types use `subjectId` for the actor/client. Send a unique `eventId` per event. Redis hashes tenant, subject, metric, and member identifiers; the Ollama prompt contains only aggregate signals and deterministic findings, never JWTs or raw identifiers. The advisory endpoint returns both the deterministic Java assessment and validated Ollama text/action; it does not change access, roles, tokens, or policies.

This profile uses real Keycloak, Redis, and Ollama services, but event ingestion is an authenticated telemetry API—not an automatic Keycloak login-event listener. A trusted upstream collector must forward actual identity events and must be granted `iam-telemetry-writer`; direct sample POSTs only exercise the pipeline with caller-provided event data. Keep that writer credential restricted, validate telemetry at its source, and never expose the development Keycloak realm publicly. To stop the stack without deleting persistent Redis/Ollama/Prometheus/Grafana data, run `docker compose --profile live down`.

The recommended live workflow runs the app and its dependencies together in Compose. Redis is intentionally not published to the host; running Spring Boot directly on Windows, macOS, or Linux therefore requires a separately reachable Redis service or an explicit loopback-only port mapping and matching `SPRING_DATA_REDIS_HOST` configuration.

## Prometheus and Grafana monitoring

Compose provisions Prometheus at `http://127.0.0.1:9090` and Grafana at `http://127.0.0.1:3000` (username `admin`, password from `GRAFANA_ADMIN_PASSWORD`, or the local-only fallback above). Open the **IAM Risk & Security Overview** dashboard in the **IAM observability** folder. Prometheus scrapes the app's `GET /actuator/prometheus` endpoint every 5 seconds; the health and metrics endpoints are permitted by the live security chain and are only published through the loopback-bound app port.

The dashboard tracks authentication failures (401), authorization denials (403), accepted/rejected telemetry event types, deterministic findings across all five threat categories, step-up assessments, AI advisory success/errors, HTTP response rates, and scrape health. Metrics use only bounded event/threat/reason/outcome labels; they do not contain usernames, tenant IDs, IPs, tokens, or request IDs. Counters start at zero on app restart; Prometheus keeps its local history in a named volume. `iam_risk_findings_total` increments when an authenticated advisory is evaluated, not merely when an event is ingested.

## Cross-platform scenario simulator

The repository includes `scripts/simulate-security-scenarios.py`, which uses only the Python standard library and runs on Windows, macOS, and Linux. Start the `live` Compose stack first, then run it from the project root.

Windows PowerShell (with Python 3.8+ installed):

```powershell
py -3 .\scripts\simulate-security-scenarios.py
```

If the Python launcher is unavailable, use `python .\scripts\simulate-security-scenarios.py` instead.

macOS/Linux/WSL:

```bash
python3 scripts/simulate-security-scenarios.py
```

The script obtains local `alice` and `telemetry-agent` tokens from Keycloak, posts 76 synthetic events to Redis-backed telemetry, requests the advisory from the app, then sends one unauthenticated request (401) and one request with Alice's non-writer role (403). It prints the five deterministic findings and the Ollama advisory result as JSON. It never logs or stores access tokens. The sample account passwords are development-only; override them with `IAM_SIM_ALICE_PASSWORD` and `IAM_SIM_WRITER_PASSWORD` if your realm uses different local credentials. App and Keycloak URLs can be overridden with `IAM_SIM_APP_URL` and `IAM_SIM_KEYCLOAK_URL`.

Credential-stuffing is source-scoped: by default, the script uses `172.19.0.1`, the Compose gateway observed in this setup. If your Docker network uses a different gateway, pass the address seen by the app for the simulator request as `--source-id`, or set `IAM_SIM_SOURCE_ID`. In a Compose deployment, inspect the network gateway with `docker network inspect <compose-project>_default`; the advisory request must arrive from the same source represented by the failed-login event `sourceId` values. If the script reports a missing credential-stuffing finding, rerun it with the matching address.

Open Grafana at `http://127.0.0.1:3000`, sign in as `admin` using the `GRAFANA_ADMIN_PASSWORD` from the initial stack setup (or the password already stored in the Grafana volume), then open **IAM observability → IAM Risk & Security Overview**. Choose **Last 15 minutes** and a 5-second refresh interval; allow at least one Prometheus scrape interval for new samples. Prometheus is available at `http://127.0.0.1:9090`.

These submissions are synthetic telemetry—not actual failed password attempts, session hijacking, MFA pushes, privilege changes, or OAuth exchanges. The dashboard's 401/403 counters are generated by requests rejected by this Spring resource server; Keycloak login failures are not collected unless a trusted event collector forwards them. Findings and Ollama text remain advisory; the sample does not automatically block users, revoke tokens, change roles, or apply policy changes. To stop the local stack without deleting persistent Redis, Ollama, Prometheus, or Grafana data, run `docker compose --profile live down` from the same shell/environment used to start it.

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

The live profile currently uses Keycloak JWT authentication and exposes risk as an advisory endpoint; `RiskAwareAuthorizationManager` is not wired to live endpoint authorization. Ollama does not decide whether a request is authorized, and the sample does not automatically step up, revoke, or block an identity.

### IAM risk decision agent

`IamRiskDecisionAgent` provides an explainable deterministic baseline for credential stuffing, session hijacking/impossible travel, non-human OAuth client runaway behavior, privilege-escalation velocity, and MFA push fatigue. Under `live`, `RedisRiskSignalsProvider` reads tenant-scoped velocity windows recorded through the authenticated telemetry endpoint. `OllamaRiskAdvisor` receives only aggregate counts and deterministic findings, requests JSON output, validates the response against a fixed action allowlist, and returns advice separately from the deterministic assessment.

Recommendations are not automated account, token, or policy mutations. In particular, credential-stuffing findings recommend source throttling and suppressing victim-account lockouts; privilege changes are held for owner approval; and suspicious sessions or MFA fatigue require step-up or an alternate factor. Ollama is a local generative model used only for a constrained natural-language advisory; it is not the authorizer and no trained risk model is included. Thresholds in the starter policy must be calibrated against tenant-specific telemetry before production use.

### Guarded policy review

`PolicyReviewGate` validates a structured policy draft, rejects cross-tenant reviews and policy diffs containing common credential patterns, and delegates syntax checks to a `PolicyLinter`. Valid drafts require approval by a tenant owner; missing reviewer identity leaves a valid draft in `AWAITING_HUMAN_APPROVAL`. The decision agent does not generate or apply policy changes.

Secret detection is expressed as a Jakarta Bean Validation `@Pattern` constraint on `PolicyDraft.policyDiff`. Tests cover password/client-secret/token/private-key patterns, bearer tokens, private-key markers, tenant isolation, lint rejection, and human-owner approval. This gate does not call an LLM or persist review decisions.

For future LLM-assisted policy review, keep structured output constrained to validated types, run generated policy diffs through static linting, and require explicit tenant-owner approval before changes. Redact secrets and credentials before constructing prompts. The risk-advisory endpoint has no policy-diff or RAG pipeline; any future retrieval index must enforce tenant scoping at retrieval time. Never treat model output as an instruction to mutate IAM roles, trust policies, SCIM groups, or sessions.

### Test coverage overview

| Area | Coverage |
| --- | --- |
| Risk authorization and decision agent | Unauthenticated requests, low/high risk, MFA step-up, scorer outage behavior, invalid scores, all five threat patterns, combined findings, and feature validation. |
| Policy review | Secret-pattern rejection, tenant boundary, lint results, required draft fields, and owner approval. |
| Redis velocity | External Lua resource execution, deduplication, distinct-member counts, sliding-window pruning, tenant/metric isolation, and invalid input handling. |
| Live profile | Redis feature mapping, Keycloak claim/role conversion, Ollama structured-response allowlisting, and API boundaries. |
| Metrics and monitoring | Low-cardinality IAM counters, 401 instrumentation, Prometheus actuator endpoint exposure, and dashboard configuration. |
| Keycloak | Valid signature/issuer, realm roles, tampered signatures, and unexpected issuer rejection. |

## Redis velocity tracking

`RedisVelocityStore` records timestamped events in a Redis sorted set and uses a separate deduplication key to avoid counting a retried `eventId` more than once. The Lua script performs pruning, deduplication, insertion, and count retrieval atomically. `countWindow` uses `src/main/resources/redis/count_window.lua` to prune expired members and read current velocity atomically. Both scripts are loaded through `RedisScriptConfig`.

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

The root `Dockerfile` builds the Spring Boot application as a non-root container. `compose.yaml` provides a `live` local stack with the app, Keycloak `26.4.1`, Redis `7.4.2-alpine`, Ollama `0.40.22`, Prometheus `3.6.0`, and Grafana `12.2.0`; Redis, model, and monitoring data use named volumes. Keycloak imports the development-only realm from `src/main/resources/keycloak/iam-live-realm.json`. Keycloak runs in development mode for local use only. Redis and model endpoints should not be exposed publicly.

Set `IAM_VELOCITY_HMAC_SECRET`, `KEYCLOAK_ADMIN_USERNAME`, and `KEYCLOAK_ADMIN_PASSWORD` before starting Compose. The complete service instructions, including running Spring Boot on Windows, are in [Live local profile](#live-local-profile). These local endpoint differences are needed because the realm issues tokens with the Docker-network issuer while the host reaches Keycloak through its published port.

The Helm chart is in `helm/iam-ai`. It deploys the app, Keycloak, Redis, and Ollama as internal Kubernetes services. Create Kubernetes Secrets before installing: `iam-app-secrets` must contain `IAM_VELOCITY_HMAC_SECRET`, and `iam-keycloak-admin` must contain `username` and `password`. Then install with `helm upgrade --install iam-ai ./helm/iam-ai --set app.velocity.secretName=iam-app-secrets --set keycloak.adminSecretName=iam-keycloak-admin --set app.image.repository=<your-image-repository> --set app.image.tag=<your-image-tag>`. The chart's Keycloak uses `start-dev` and is a development example, not a production Keycloak deployment; production use requires an external database, TLS/hostname configuration, secret management, and appropriately hardened service policies. Ollama model weights are persisted on a PVC; pull the desired model into the Ollama pod after installation.

## Configuration

`src/main/resources/application.yaml` sets the application name; `application-live.yaml` configures the Keycloak issuer/JWK endpoint, Redis connection, HMAC secret, Ollama model URL/timeouts, and Prometheus actuator exposure. Activate the live configuration with `SPRING_PROFILES_ACTIVE=live`; `IAM_VELOCITY_HMAC_SECRET` must be at least 32 bytes. The deterministic step-up threshold defaults to `0.75`. Do not commit credentials or production secrets.

Example configuration shape (supply real values outside version control):

```yaml
iam:
  risk:
    step-up-threshold: 0.75
  velocity:
    hmac-secret: ${IAM_VELOCITY_HMAC_SECRET}
  ai:
    ollama:
      base-url: ${IAM_AI_OLLAMA_BASE_URL:http://localhost:11434}
      model: ${IAM_AI_OLLAMA_MODEL:qwen2.5:0.5b}
      read-timeout: ${IAM_AI_OLLAMA_READ_TIMEOUT:8s}

spring:
  data:
    redis:
      host: ${REDIS_HOST:localhost}
      port: ${REDIS_PORT:6379}
```

## Project layout

```text
Dockerfile                      Multi-stage, non-root application image
compose.yaml                    Local live app, Keycloak, Redis, Ollama, Prometheus, and Grafana
monitoring/                     Prometheus scrape config and provisioned Grafana dashboard
docs/images/                    README dashboard screenshot
scripts/                        Cross-platform live IAM scenario simulator
helm/iam-ai/                    Internal-service Kubernetes Helm chart
src/main/java/com/adapter/ai/oauth/
  OauthApplication.java
  iam/
    governance/                  Policy review gate and interfaces
    redis/                       Redis script configuration and velocity store
    risk/                        Demo/live risk APIs, Redis signals, Ollama advisory, metrics, decision agent
    security/                    Tenant claim and Keycloak authority mapping
src/main/resources/
  application.yaml
  application-live.yaml          Keycloak, Redis, Ollama, and Prometheus actuator configuration
  keycloak/iam-live-realm.json   Local-only imported test realm
  redis/                         Atomic velocity Lua scripts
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
- Automatic Keycloak login-event listeners or a Kafka telemetry ingestion pipeline; a trusted upstream collector must post events to the live telemetry API.
- A production ML model, model monitoring, model-drift controls, durable audit, or risk-based authorization wiring. Ollama provides advisory text only; the `RiskAwareAuthorizationManager` is not applied to the live API routes.
- Production Keycloak provisioning, secrets rotation, Kubernetes realm import, or production-ready Helm wiring for the `live` profile.
- Durable audit history, access-review workflows, policy persistence, or a production policy linter/OPA/Cedar integration.
- A prompt pipeline, retrieval system, policy-diff generation, or human approval user interface.

Keep signature and issuer validation and final authorization deterministic. Treat model output as untrusted input, require bounded timeouts and explicit fallback behavior, and never let generated policy or role changes take effect without validation and human approval. Minimize and protect identity telemetry, derive tenant scope from verified identity context rather than request parameters, maintain tenant isolation, and record enough decision metadata for audit and incident investigation.

The test Keycloak realm includes fixed development credentials and is intended only for isolated tests. Do not reuse those accounts or credentials outside the test environment.

## References

- [Gradle documentation](https://docs.gradle.org)
- [Spring Boot Gradle Plugin reference](https://docs.spring.io/spring-boot/4.2.1/gradle-plugin)
- [Spring Boot OCI image packaging](https://docs.spring.io/spring-boot/4.2.1/gradle-plugin/packaging-oci-image.html)
- [Gradle Build Scans](https://scans.gradle.com#gradle)

