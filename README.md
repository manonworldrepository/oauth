# AI-Assisted IAM Engineering Sample (Java)

This repository is a Spring Boot/Java sample of security-conscious patterns for adding risk signals and automation to Identity and Access Management (IAM). It demonstrates Keycloak-issued JWT validation, risk-aware step-up decisions, Redis velocity tracking, and guarded policy-review workflows.

AI is treated as an advisory signal, not as the authority that grants access. Token verification and policy decisions should remain deterministic, auditable, and enforced by trusted application code.

![Grafana IAM Risk & Security Overview dashboard](docs/images/iam-risk-security-overview.png)

## Contents

- [Requirements](#requirements)
- [Version inventory](#version-inventory)
- [Version 1 vs version 2: AI and automation](#version-1-vs-version-2-ai-and-automation)
- [Continuous integration](#continuous-integration)
- [Build and test](#build-and-test)
- [Local risk demo](#local-risk-demo)
- [Live local profile](#live-local-profile)
- [End-to-end MFA step-up](#end-to-end-mfa-step-up)
- [Manual route-level step-up](#manual-route-level-step-up-in-the-sample-application)
- [Prometheus and Grafana monitoring](#prometheus-and-grafana-monitoring)
- [Cross-platform scenario simulator](#cross-platform-scenario-simulator)
- [What is implemented](#what-is-implemented)
- [Redis velocity tracking](#redis-velocity-tracking)
- [Container deployment](#container-deployment)
- [Configuration](#configuration)
- [Project layout](#project-layout)
- [Reusable Java package](#reusable-java-package)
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

| Component | Version |
| --- | --- |
| Java toolchain | 25 |
| PowerShell `java` runtime | 25.0.5.0.2 |
| Gradle wrapper | 9.9.4 |
| Gradle runtime JVM | 21.0.2 |
| Spring Boot | 4.2.1 |
| Spring dependency management plugin | 1.1.7 |
| Testcontainers | 2.0.5 |
| Keycloak Testcontainers | 4.4.1 |
| Keycloak image | 26.4.1 |
| Redis image | 7.4.2-alpine |
| Ollama image | 0.40.22 |
| Prometheus image | 3.6.0 |
| Grafana image | 12.2.0 |
| Java container base | Eclipse Temurin 25 JDK/JRE |
| Application / Helm chart | `2.1.3` / `2.1.3` |
| IAM Risk SDK release | `0.2.0` |
| GitHub Actions checkout | 7.0.1 |
| GitHub Actions setup-java | 6.3.0 |
| Gradle GitHub Actions | 6.5.0 |
| Windows `kubectl` | 1.38.0 |
| WSL `kubectl` | 1.37.4 |
| Helm | 4.3.3 |
| Minikube | 1.39.0 |
| WSL Docker Engine / Compose | 29.9.3 / 5.7.0 |
| Kubernetes API server | Target 1.37.4; not currently running |

The PowerShell clients were installed with `scoop install kubectl helm minikube`; the WSL binaries are separate installations. Docker Engine/Compose are available only inside WSL on this workstation. A local Minikube cluster also requires a working supported driver. Do not treat installed `kubectl`/Helm clients or the requested Kubernetes version as proof that a cluster is ready; check `minikube status` and `kubectl get nodes` before deploying the chart. The project’s directly pinned image and build versions are maintained in `compose.yaml`, `helm/iam-ai/values.yaml`, `Dockerfile`, and `build.gradle.kts`; the CI action releases are pinned in `.github/workflows/ci.yml`.

## Version 1 vs version 2: AI and automation

| Version | AI role | What is automated |
| --- | --- | --- |
| `v1.0.0` | Ollama supplied advisory text about deterministic risk findings. Its output did not make access decisions or execute remediation. | The project demonstrated risk detection and recommendations; risk findings did not automatically enforce the listed mitigations on protected application APIs. |
| `v2.0.0` | A configuration-selected, OpenAI-compatible provider returns constrained, structured advisory text. The application validates it; it cannot choose or override the remediation plan. | Deterministic Java policy and threat strategies apply selected deny and step-up controls to this application's protected APIs using authenticated identity and Redis-backed telemetry. The model does not execute these controls. |
| `v2.1.0` | Keeps the v2.0 advisory-only model boundary; AI still cannot authorize requests or mutate IAM resources. | Adds an end-to-end Keycloak TOTP step-up flow using LoA/ACR, fresh `auth_time` validation, and an RFC 9470-style challenge, with CI verification. |
| `v2.1.1` | Keeps AI advisory-only; authorization and step-up remain deterministic. | Fixes container packaging to use a stable executable JAR filename, allowing the release-version Docker image to start in CI and Compose. |
| `v2.1.2` | Keeps AI advisory-only; authorization and step-up remain deterministic. | Isolates cookie state between the basic- and gold-ACR authorization flows in the Keycloak step-up verifier. |
| `v2.1.3` | Keeps AI advisory-only; authorization and step-up remain deterministic. | Runs Keycloak step-up verification inside the Compose network, improves safe failure diagnostics, and registers the challenge metric at startup for Grafana. |

In short, v2 automates selected application-level security controls, **not IAM administration by AI**. No version lets a model mutate roles, policies, groups, sessions, or credentials. Automatic Keycloak login throttling, session revocation, OAuth credential rotation, MFA-push cancellation, and external alerting are still outside this sample and require dedicated integrations.

## Continuous integration

The `.github/workflows/ci.yml` workflow tests the parent application and IAM Risk SDK modules on pushes to `main`, pull requests, and manual dispatch. It uses Temurin Java 25 and an Ubuntu GitHub-hosted runner. CI then starts the live Compose stack, verifies Keycloak TOTP step-up from `basic` to `gold` for the risk-triggered route, the manually selected route, and the method-annotated operation, sends the five synthetic risk scenarios through Redis, verifies the protected sample API is denied by the deterministic risk gate, and checks threat findings and accepted event types through Grafana's provisioned dashboard datasource. CI uses disposable test-only credentials and requires no GitHub secrets; it tears down its Compose containers and volumes after the job.

## Build and test

Run the complete test suite from the repository root in PowerShell:

```powershell
.\gradlew.bat test
.\gradlew.bat -p .\iam-risk-sdk test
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

These GET requests feed fixed, synthetic `RiskSignals` into the deterministic `IamRiskDecisionAgent`. They do not generate real failed logins, hijack a session, call Keycloak, or send MFA pushes. The response shows the finding, score, reason code, step-up indication, and recommended mitigation: rate-limit the source without locking out victims; step up and review a suspicious session; throttle an unusual OAuth client and alert its owner; hold sensitive privilege changes for owner approval; or stop repeated pushes and use another factor. The simulator is not connected to the authentication pipeline, Redis telemetry, or configured AI provider, so it demonstrates advisory decisions—not actual enforcement or autonomous AI. Only the demo profile exposes these routes, allows their GET requests, denies other requests, and binds the server to `127.0.0.1`.

## Live local profile

The opt-in `live` Spring profile connects the application to Keycloak JWT validation, Redis-backed velocity features, and a configurable AI provider. The Compose `live` profile starts the app, Keycloak, Redis, Prometheus, and Grafana, and imports `src/main/resources/keycloak/iam-live-realm.json`. Start Docker, then opt into local Ollama in PowerShell:

```powershell
$env:IAM_VELOCITY_HMAC_SECRET = [Convert]::ToHexString([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$env:KEYCLOAK_ADMIN_USERNAME = 'dev-admin'
$env:KEYCLOAK_ADMIN_PASSWORD = [Convert]::ToBase64String([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(24))
$env:GRAFANA_ADMIN_PASSWORD = [Convert]::ToBase64String([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(24))
docker compose --profile live --profile ollama up --build -d
docker compose --profile live --profile ollama exec ollama ollama pull qwen2.5:0.5b
docker compose --profile live --profile ollama ps
```

On macOS or Linux, or in Ubuntu on WSL, run the equivalent Bash commands from the repository root:

```bash
export IAM_VELOCITY_HMAC_SECRET="$(openssl rand -hex 32)"
export KEYCLOAK_ADMIN_USERNAME='dev-admin'
export KEYCLOAK_ADMIN_PASSWORD="$(openssl rand -base64 24)"
export GRAFANA_ADMIN_PASSWORD="$(openssl rand -base64 24)"
docker compose --profile live --profile ollama up --build -d
docker compose --profile live --profile ollama exec ollama ollama pull qwen2.5:0.5b
docker compose --profile live --profile ollama ps
```

Keep the terminal with these environment variables open while managing the stack. On Windows, use PowerShell with Docker Compose available, or run the Bash commands in WSL from the repository mounted at `/mnt/d/oauth`. Compose advertises `http://127.0.0.1:8081` as Keycloak's public hostname for the host-side OIDC callback; the app validates that public issuer while fetching JWKs over the private Docker network. Set `KEYCLOAK_HOSTNAME_URL` and `IAM_OIDC_ISSUER_URI` together if you change the public URL. The first Ollama model pull can take several minutes. Wait until the app health check and Keycloak are reachable before running the simulator; verify with `http://127.0.0.1:8080/actuator/health` and `http://127.0.0.1:8081/realms/iam-live/.well-known/openid-configuration`. If the Grafana data volume was initialized earlier, use its existing admin password; changing `GRAFANA_ADMIN_PASSWORD` does not reset a persisted Grafana account.

### Configure another AI provider

The Java integration uses the OpenAI-compatible Chat Completions wire format. To switch from local Ollama to a compatible hosted endpoint, set configuration before starting Compose; Ollama is not started unless its profile is selected:

```powershell
$env:IAM_AI_BASE_URL = 'https://generativelanguage.googleapis.com'
$env:IAM_AI_CHAT_COMPLETIONS_PATH = '/v1beta/openai/chat/completions'
$env:IAM_AI_MODEL = 'gemini-3.8-flash'
$env:IAM_AI_API_KEY = $env:GEMINI_API_KEY
docker compose --profile live up --build -d
```

Set `GEMINI_API_KEY` through your shell’s secure environment or a secret manager before copying it to `IAM_AI_API_KEY`. For another compatible service, configure its API base URL, chat-completions path, model identifier, and optional bearer API key the same way. The provider must accept the standard `model`/`messages` request and return assistant text in `choices[0].message.content`; the application validates that text as a constrained advisory. Providers exposing only a different native API require an adapter, not just configuration. This adapter does not call GitHub Copilot: Copilot is not a generic inference endpoint for this application.

The sample realm has local-only users `alice`, `telemetry-agent`, and `stepup-user`; their development passwords are `alice-local-password`, `telemetry-local-password`, and `stepup-local-password`. `stepup-user` is required to enroll TOTP on first authentication and is used only by the step-up exercise. Do not reuse these credentials or the imported realm in a deployed environment. The `telemetry-agent` realm role is required to submit telemetry; `alice` can read an advisory. Their tokens include the local `tenant_id` claim. If no Grafana password is supplied, Compose uses `local-dev-only-change-me`; this fallback is for loopback-only development and should not be used beyond it.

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

`POST /api/risk/events` accepts `FAILED_LOGIN`, `IMPOSSIBLE_TRAVEL`, `NEW_ASN`, `NEW_DEVICE`, `OAUTH_EXCHANGE`, `UNUSUAL_SCOPES`, `PRIVILEGED_ACTION`, `SENSITIVE_GRANT`, `MFA_PUSH_ATTEMPT`, and `MFA_PUSH_DENIAL`. For `FAILED_LOGIN`, `subjectId` is the affected account and `sourceId` is the observed source; other event types use `subjectId` for the actor/client. Send a unique `eventId` per event. Redis hashes tenant, subject, metric, and member identifiers; the AI prompt contains only aggregate signals and deterministic findings, never JWTs or raw identifiers. The advisory endpoint returns the deterministic Java assessment, a deterministic remediation plan, and validated provider text/action. The AI recommendation cannot select or override the remediation plan.

In the `live` profile, `GET /api/protected/check` is a harmless sample resource guarded by the deterministic `RiskAwareAuthorizationManager`; it returns 200 at baseline, 401 with an MFA step-up challenge when stronger authentication is required, and 403 for hard denials. Non-telemetry `/api/**` routes use that same gate, while telemetry ingestion remains available to the authorized writer and the advisory endpoint remains readable to authenticated users. The controls are source-scoped API denial for stuffing signals (not account lockout), MFA step-up for suspicious sessions, denial of runaway workload requests, denial of sensitive role/grant/admin paths while a privilege-escalation signal is active, and an alternate-factor requirement after MFA push fatigue. Scorer/Redis errors fail closed on protected API routes. The model is not called by the authorization manager and cannot grant access.

This profile uses real Keycloak and Redis, and calls the configured AI provider only for advisory text; event ingestion is an authenticated telemetry API—not an automatic Keycloak login-event listener. A trusted upstream collector must forward actual identity events and must be granted `iam-telemetry-writer`; direct sample POSTs only exercise the pipeline with caller-provided event data. Ensure the event subject identifier matches the authenticated JWT principal and the event source matches the address the app observes; trust only a controlled collector and configure trusted-proxy handling before using source IPs behind a proxy. The protected sample route demonstrates application API enforcement; it does not intercept Keycloak login/token endpoints or automatically revoke Keycloak sessions, rotate client credentials, stop Keycloak MFA pushes, or deliver owner alerts. Those external actions need dedicated Keycloak/proxy integrations. Keep the writer credential restricted, validate telemetry at its source, and never expose the development Keycloak realm publicly. To stop the local Ollama stack without deleting persistent Redis/Ollama/Prometheus/Grafana data, run `docker compose --profile live --profile ollama down`.

The recommended live workflow runs the app and its dependencies together in Compose. Redis is intentionally not published to the host; running Spring Boot directly on Windows, macOS, or Linux therefore requires a separately reachable Redis service or an explicit loopback-only port mapping and matching `SPRING_DATA_REDIS_HOST` configuration.

## End-to-end MFA step-up

The imported Keycloak realm configures the `iam-browser-step-up` flow with `basic` mapped to LoA 1 (password) and `gold` mapped to LoA 2 (password plus TOTP). A request with a `SESSION_HIJACKING` risk signal or another high-risk assessment is denied until the access token has `acr=gold` and a recent `auth_time`. The live API returns an RFC 9470-style `401` challenge, for example `Bearer error="insufficient_user_authentication", acr_values="gold", max_age="300"`; it does not redirect an API caller itself. The client must start an OIDC Authorization Code + PKCE request with `acr_values=gold` and `max_age=300`, let Keycloak prompt for the configured TOTP, exchange the new code, and retry with the newly issued access token. Raw `amr` hints alone are not sufficient for authorization.

### Manual route-level step-up in the sample application

The live profile also demonstrates a manually selected high-assurance route, independent of risk scoring: `GET /api/protected/manual-step-up/check`. The SDK `StepUpAuthorizationManager` applies the app's `StepUpAuthenticationEvaluator` (backed by `StepUpAuthenticationPolicy`) to that matcher; a token without fresh `acr=gold` receives the same challenge, and a fresh gold token is accepted. This lets the application require stronger authentication around selected operations even when no risk signal is present.

The sample wiring is in `src/main/java/io/github/manonworldrepository/oauth/iam/risk/configuration/LiveIamConfiguration.java`; the explicit matcher appears before the general `/api/**` risk matcher:

```java
.requestMatchers("/api/protected/manual-step-up/**").access(stepUpAuthorizationManager)
.requestMatchers("/api/**").access(riskAuthorizationManager)
```

The SDK `StepUpAuthorizationManager` uses the same freshness-aware evaluator as risk-triggered step-up. If the authenticated token is insufficient, it marks the request and denies access; the application's `StepUpAccessDeniedHandler` responds with the configured ACR/max-age challenge and records the challenge metric. The harmless controller example in `src/main/java/io/github/manonworldrepository/oauth/iam/risk/controller/LiveProtectedResourceController.java` is:

```java
@GetMapping("/manual-step-up/check")
public ProtectedResourceResponse manuallyStepUpCheck() {
    return new ProtectedResourceResponse(
            "granted", "This resource always requires a recent high-assurance authentication.");
}
```

The implementation and route behavior are covered by `src/test/java/io/github/manonworldrepository/oauth/iam/risk/LiveProfileContextTest.java`. The reusable SDK equivalent uses `StepUpAuthorizationManager` and a pluggable `StepUpAuthenticationEvaluator`; its complete Spring configuration is in [`iam-risk-sdk/USAGE.md`](iam-risk-sdk/USAGE.md#manual-step-up).

### Method-level step-up in the sample application

The app now consumes the published `iam-risk-spring-boot-starter:0.2.0` and demonstrates `@RequireStepUp` on a Spring-managed service operation at `GET /api/protected/method-step-up/check`:

```java
import io.github.manonworldrepository.iamrisk.spring.RequireStepUp;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;

@Service
@Profile("live")
public class SensitiveOperationService {

    @RequireStepUp
    public String performSensitiveOperation() {
        return "Method-level step-up accepted.";
    }
}
```

The starter's auto-configured aspect checks the app's `StepUpAuthenticationEvaluator` before the method body runs. The app overrides the starter's authority-only default with its freshness-aware `StepUpAuthenticationPolicy` (`acr=gold` and recent `auth_time`), and its access-denied handler maps the SDK's step-up marker to the same challenge and metric used by route-level checks. The method is reached only through its Spring bean proxy; the example does not bypass the deterministic policy or call an identity provider itself. See [SDK method-level usage](iam-risk-sdk/USAGE.md#method-level-step-up) for the annotation contract and proxy limitations.

The local Keycloak verifier exercises the risk-triggered route, the manually selected route, and the method-annotated operation. Run `py -3 .\scripts\verify-keycloak-step-up.py` after starting the live stack; it enrolls the development user if needed, checks that a basic token receives a challenge on all three, completes TOTP step-up, and verifies that a fresh gold token is accepted by all three. The route and method APIs are included in published SDK `0.2.0`; see [Manual step-up](iam-risk-sdk/USAGE.md#manual-step-up).

To exercise the full flow against the live stack, ensure Python 3.8+ is available and that TCP port `8765` is free for the loopback OIDC callback. The first run enrolls the development `stepup-user` in TOTP; it then submits an impossible-travel event, verifies that the basic token receives challenges on all three resources, completes the `gold` authentication, and confirms that all three requests succeed:

```powershell
py -3 .\scripts\verify-keycloak-step-up.py
```

If the Python launcher is unavailable, use `python .\scripts\verify-keycloak-step-up.py`. In macOS, Linux, or WSL, run `python3 scripts/verify-keycloak-step-up.py`. Override the local user and endpoint through `IAM_STEP_UP_USERNAME`, `IAM_STEP_UP_PASSWORD`, `IAM_STEP_UP_KEYCLOAK_URL`, and `IAM_STEP_UP_APP_URL`. For an account that already has TOTP enrolled, provide its Base32 enrollment secret through `IAM_STEP_UP_TOTP_SECRET`; the script keeps any newly enrolled secret in memory and does not print or persist it. The imported realm and credentials are for isolated local/CI testing only.

## Prometheus and Grafana monitoring

Compose provisions Prometheus at `http://127.0.0.1:9090` and Grafana at `http://127.0.0.1:3000` (username `admin`, password from `GRAFANA_ADMIN_PASSWORD`, or the local-only fallback above). Open the **IAM Risk & Security Overview** dashboard in the **IAM observability** folder. Prometheus scrapes the app's `GET /actuator/prometheus` endpoint every 5 seconds; the health and metrics endpoints are permitted by the live security chain and are only published through the loopback-bound app port.

The dashboard tracks authentication failures (401), authorization denials (403), accepted/rejected telemetry event types, deterministic findings across all five threat categories, step-up assessments, AI advisory success/errors, HTTP response rates, and scrape health. The `iam_step_up_challenges_total` counter separately records protected requests that received an interactive step-up challenge. Metrics use only bounded event/threat/reason/outcome labels; they do not contain usernames, tenant IDs, IPs, tokens, or request IDs. Counters start at zero on app restart; Prometheus keeps its local history in a named volume. `iam_risk_findings_total` increments when an authenticated advisory is evaluated, not merely when an event is ingested.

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

The script obtains local `alice` and `telemetry-agent` tokens from Keycloak, posts 76 synthetic events to Redis-backed telemetry, requests the advisory from the app, then checks an unauthenticated request (401), a non-writer telemetry request (403), and the risk-gated sample resource (403 after all five findings). It prints the deterministic remediation plan and configured AI advisory result as JSON. It never logs or stores access tokens. The sample account passwords are development-only; override them with `IAM_SIM_ALICE_PASSWORD` and `IAM_SIM_WRITER_PASSWORD` if your realm uses different local credentials. App and Keycloak URLs can be overridden with `IAM_SIM_APP_URL` and `IAM_SIM_KEYCLOAK_URL`.

Credential-stuffing is source-scoped: by default, the script uses `172.19.0.1`, the Compose gateway observed in this setup. If your Docker network uses a different gateway, pass the address seen by the app for the simulator request as `--source-id`, or set `IAM_SIM_SOURCE_ID`. In a Compose deployment, inspect the network gateway with `docker network inspect <compose-project>_default`; the advisory request must arrive from the same source represented by the failed-login event `sourceId` values. If the script reports a missing credential-stuffing finding, rerun it with the matching address.

Open Grafana at `http://127.0.0.1:3000`, sign in as `admin` using the `GRAFANA_ADMIN_PASSWORD` from the initial stack setup (or the password already stored in the Grafana volume), then open **IAM observability → IAM Risk & Security Overview**. Choose **Last 15 minutes** and a 5-second refresh interval; allow at least one Prometheus scrape interval for new samples. Prometheus is available at `http://127.0.0.1:9090`.

These submissions are synthetic telemetry—not actual failed password attempts, session hijacking, MFA pushes, privilege changes, or OAuth exchanges. The dashboard's 401/403 counters are generated by requests rejected by this Spring resource server; Keycloak login failures are not collected unless a trusted event collector forwards them. The 403 from `/api/protected/check` demonstrates deterministic gating of this app's API, not prevention at Keycloak's own endpoints. The model's text/action is advisory; it does not revoke tokens, change roles, apply policy changes, or perform external remediation. To stop the local stack without deleting persistent data, run the matching `docker compose down` command from the same shell/environment used to start it; include `--profile ollama` if that profile was enabled.

## What is implemented

### Keycloak JWT test coverage

`KeycloakResourceServerIntegrationTest` starts a Keycloak Testcontainer and imports `src/test/resources/iam-test-realm.json`. It obtains test tokens and verifies that:

- A correctly signed token from the configured realm is accepted and contains the expected `iam-user` role.
- The test admin account has the `iam-admin` role.
- A tampered token signature is rejected.
- A token with an unexpected issuer is rejected.

`KeycloakResourceServerIntegrationTest` exercises Spring Security's JWT decoder directly; the live Compose scenario simulator additionally checks the HTTP authorization filter with real tokens from the imported Keycloak realm.

### Risk-aware authorization

`RiskAwareAuthorizationManager` is wired into the live security filter for non-telemetry `/api/**` routes and uses the deterministic `RiskAssessment` to enforce threat-specific controls. The configured general step-up threshold defaults to `0.75` and can be set with `iam.risk.step-up-threshold`.

- Unauthenticated requests are denied without calling the scorer.
- Low-risk requests are allowed by this manager.
- A high score or explicit `stepUpRequired` result requires an access token with the configured ACR and a recent `auth_time`; missing, stale, malformed, or future timestamps do not satisfy step-up.
- Source-scoped credential-stuffing and runaway NHI findings deny protected API requests; the former blocks by source and does not lock victim accounts.
- Session-hijacking and MFA-fatigue findings require the Keycloak `gold` LoA token, which the sample realm issues only after its TOTP step; an `amr` string by itself is not accepted.
- Privilege-escalation findings deny sensitive admin, roles, permissions, grants, and access-request paths while the signal is active.
- Scoring failures deny protected `/api/**` and admin requests; the low-risk fallback applies only to routes outside those protected paths.
- Risk scores must be finite values from `0` to `1`; assessments also carry threat categories, a reason code, model version, and feature-schema version.

`GET /api/protected/check` is a harmless live-profile resource for exercising the real Keycloak → Redis signals → authorization-gate flow. Requests needing stronger authentication receive `401` with a `WWW-Authenticate` challenge for the configured ACR and maximum age; hard policy denials remain `403`. `GET /api/protected/manual-step-up/check` demonstrates an explicit route-level requirement, and `GET /api/protected/method-step-up/check` demonstrates method-level `@RequireStepUp`, both regardless of risk assessment. `GET /api/risk/advisory` returns a deterministic remediation plan and an optional provider advisory; if the provider is unavailable, the plan is still returned. The AI provider does not decide whether a request is authorized, and no model output can relax a gate.

### IAM risk decision agent

`IamRiskDecisionAgent` provides an explainable deterministic baseline for credential stuffing, session hijacking/impossible travel, non-human OAuth client runaway behavior, privilege-escalation velocity, and MFA push fatigue. Under `live`, `RedisRiskSignalsProvider` reads tenant-scoped velocity windows recorded through the authenticated telemetry endpoint. `RiskRemediationPlanner` maps findings to fixed action types, and `RiskAwareAuthorizationManager` enforces the applicable application API gates. `OpenAiCompatibleRiskAdvisor` receives only aggregate counts and deterministic findings, requests a structured response, validates it against a fixed action allowlist, and returns advice separately from the deterministic assessment and plan.

The application gates its own API requests but does not mutate accounts, tokens, or policies. Credential-stuffing findings deny the observed source from protected application APIs without locking victim accounts; privilege-risk routes are denied pending a separate human review/approval workflow; suspicious sessions and MFA-fatigue findings require a fresh `gold` ACR issued after TOTP step-up; and runaway workload API requests are denied. The configured AI provider is used only for a constrained natural-language advisory; it is not the authorizer and no trained risk model is included. Thresholds in the starter policy must be calibrated against tenant-specific telemetry before production use.

### Guarded policy review

`PolicyReviewGate` validates a structured policy draft, rejects cross-tenant reviews and policy diffs containing common credential patterns, and delegates syntax checks to a `PolicyLinter`. Valid drafts require approval by a tenant owner; missing reviewer identity leaves a valid draft in `AWAITING_HUMAN_APPROVAL`. The decision agent does not generate or apply policy changes.

Secret detection is expressed as a Jakarta Bean Validation `@Pattern` constraint on `PolicyDraft.policyDiff`. Tests cover password/client-secret/token/private-key patterns, bearer tokens, private-key markers, tenant isolation, lint rejection, and human-owner approval. This gate does not call an LLM or persist review decisions.

For future LLM-assisted policy review, keep structured output constrained to validated types, run generated policy diffs through static linting, and require explicit tenant-owner approval before changes. Redact secrets and credentials before constructing prompts. The risk-advisory endpoint has no policy-diff or RAG pipeline; any future retrieval index must enforce tenant scoping at retrieval time. Never treat model output as an instruction to mutate IAM roles, trust policies, SCIM groups, or sessions.

### Test coverage overview

| Area | Coverage |
| --- | --- |
| Risk authorization and decision agent | Unauthenticated requests, low/high risk, fresh ACR/auth-time step-up, hard-denial precedence, fail-closed scorer outages, all five threat gates, remediation mapping, combined findings, and feature validation. |
| Policy review | Secret-pattern rejection, tenant boundary, lint results, required draft fields, and owner approval. |
| Redis velocity | External Lua resource execution, deduplication, distinct-member counts, sliding-window pruning, tenant/metric isolation, and invalid input handling. |
| Live profile | Redis feature mapping, Keycloak role and ACR/auth-time validation, interactive step-up challenge handling, OpenAI-compatible structured-response allowlisting and outage independence, and risk-gated sample API. |
| Manual step-up | Explicit route and `@RequireStepUp` method challenge basic/stale authentication and allow only a fresh high-assurance token; the local Keycloak verifier exercises both. |
| Metrics and monitoring | Low-cardinality IAM counters, step-up challenge visibility, Prometheus actuator endpoint exposure, and dashboard verification. |
| Keycloak | Valid signature/issuer, realm roles, tampered signatures, and unexpected issuer rejection. |

## Redis velocity tracking

The app uses `RedisVelocityStore` from `io.github.manonworldrepository:iam-risk-redis:0.2.0`; the package ships the deduplication/sliding-window and count-window Lua scripts. App-specific `SdkRedisConfiguration` loads those classpath resources and supplies the environment-configured HMAC key. The store records events in a Redis sorted set, atomically deduplicates retries, prunes expired members, and returns the current window count.

The store:

- Uses tenant-scoped HMAC-SHA256 digests for tenant, subject, metric, and event identifiers rather than placing raw identifiers in Redis keys.
- Places both script keys in the same Redis Cluster hash slot using a hashed tenant tag.
- Rejects blank identifiers, negative timestamps, non-positive windows/TTLs, and HMAC secrets shorter than 32 UTF-8 bytes.
- Returns whether the event was a duplicate and the current count in the sliding window.

The integration test uses Redis `7.4.2-alpine`. Its test window and TTL are controlled by test inputs; in a deployment, choose a deduplication TTL that covers the expected retry period and a velocity-key TTL that covers the feature window. Keep Redis access private, avoid raw PII in dimensions, monitor memory/cardinality, and decide explicitly how authorization behaves if Redis is unavailable.

The sample's store bean requires `iam.risk.redis.hmac-secret`. For local development, provide a unique secret of at least 32 bytes through the environment rather than committing it to source control. For example, in PowerShell:

```powershell
$env:IAM_VELOCITY_HMAC_SECRET = '<provide-a-random-secret-of-at-least-32-bytes>'
```

`application-live.yaml` maps that environment variable to `iam.risk.redis.hmac-secret`. Use a secrets manager or equivalent protected configuration in deployed environments, and plan secret rotation because changing the HMAC key changes the identifiers used for Redis keys.

## Container deployment

The root `Dockerfile` builds the Spring Boot application as a non-root container. `compose.yaml` provides a `live` stack with the app, Keycloak `26.4.1`, Redis `7.4.2-alpine`, Prometheus `3.6.0`, and Grafana `12.2.0`; the optional `ollama` profile adds Ollama `0.40.22` for local inference. Redis, model, and monitoring data use named volumes. Compose and the Helm chart import the development-only realm from `src/main/resources/keycloak/iam-live-realm.json` and its checked-in chart copy. Keycloak runs in development mode for local use only. Redis and model endpoints should not be exposed publicly.

Set `IAM_VELOCITY_HMAC_SECRET`, `KEYCLOAK_ADMIN_USERNAME`, and `KEYCLOAK_ADMIN_PASSWORD` before starting Compose. The complete service instructions, including running Spring Boot on Windows, are in [Live local profile](#live-local-profile). Compose uses Keycloak's published loopback URL as the token issuer so host-side Authorization Code + PKCE clients can follow login forms; the app uses the Docker-network JWK endpoint for signature keys.

The Helm chart is in `helm/iam-ai`. It deploys the app, Keycloak, and Redis as internal Kubernetes services, with optional Ollama inference enabled by default. Configure a hosted compatible provider with `app.ai.baseUrl`, `app.ai.chatCompletionsPath`, and `app.ai.model`; set `ollama.enabled=false` to omit the local model server. For bearer authentication, create a Secret with the API key and set `app.ai.apiKeySecretName` and `app.ai.apiKeySecretKey`. Set `keycloak.hostnameUrl` to the public Keycloak URL for browser-based OIDC, and keep `app.security.issuerUri` aligned with it; the default JWK URL remains the internal Keycloak service URL. Set `app.security.stepUpAcr` and `app.security.stepUpMaxAge` to match the relying-party policy. Create the other required Secrets before installing: the app secret must contain `IAM_VELOCITY_HMAC_SECRET`, and the Keycloak admin secret must contain `username` and `password`. The chart's Keycloak uses `start-dev` and is a development example, not a production Keycloak deployment; production use requires an external database, TLS/hostname configuration, secret management, and appropriately hardened service policies. Ollama model weights are persisted on a PVC; pull the desired model into the Ollama pod after installation.

## Configuration

`src/main/resources/application.yaml` sets the application name; `application-live.yaml` configures the Keycloak issuer/JWK endpoint, Redis connection, HMAC secret, generic AI endpoint/model/credentials and bounded response timeout, MFA ACR/freshness policy, and Prometheus actuator exposure. Activate the live configuration with `SPRING_PROFILES_ACTIVE=live`; `IAM_VELOCITY_HMAC_SECRET` must be at least 32 bytes. The deterministic risk threshold defaults to `0.75`; step-up defaults to ACR `gold` with a five-minute `auth_time` freshness limit (`IAM_STEP_UP_ACR`, `IAM_STEP_UP_MAX_AGE`). Do not commit credentials or production secrets.

Example configuration shape (supply real values outside version control):

```yaml
iam:
  risk:
    step-up-threshold: 0.75
    redis:
      hmac-secret: ${IAM_VELOCITY_HMAC_SECRET}
  security:
    step-up-acr: ${IAM_STEP_UP_ACR:gold}
    step-up-max-age: ${IAM_STEP_UP_MAX_AGE:5m}
  ai:
    base-url: ${IAM_AI_BASE_URL:http://localhost:11434}
    chat-completions-path: ${IAM_AI_CHAT_COMPLETIONS_PATH:/v1/chat/completions}
    model: ${IAM_AI_MODEL:qwen2.5:0.5b}
    api-key: ${IAM_AI_API_KEY:}
    read-timeout: ${IAM_AI_READ_TIMEOUT:8s}

spring:
  data:
    redis:
      host: ${REDIS_HOST:localhost}
      port: ${REDIS_PORT:6379}
```

## Project layout

```text
Dockerfile                      Multi-stage, non-root application image
compose.yaml                    Local live app, Keycloak, Redis, optional Ollama, Prometheus, and Grafana
monitoring/                     Prometheus scrape config and provisioned Grafana dashboard
docs/images/                    README dashboard screenshot
scripts/                        Cross-platform IAM scenario and MFA step-up verifiers
helm/iam-ai/                    Internal-service Kubernetes Helm chart
src/main/java/io/github/manonworldrepository/oauth/
  OauthApplication.java
  iam/
    governance/                  Policy review gate and interfaces
    redis/                       SDK Redis adapter wiring for the live profile
    risk/                        Demo/live risk APIs, Redis signals, configurable AI advisory, metrics, decision agent
    security/                    Tenant claims, Keycloak authority mapping, and ACR freshness policy
src/main/resources/
  application.yaml
  application-live.yaml          Keycloak, Redis, configurable AI, and Prometheus actuator configuration
  keycloak/iam-live-realm.json   Local-only imported test realm
src/test/java/io/github/manonworldrepository/oauth/
  iam/governance/                Policy-review tests
  iam/redis/                     Redis integration and input-validation tests
  iam/risk/                      Risk authorization tests
  iam/security/                  Keycloak JWT, MFA realm, ACR policy, and challenge-handler tests
src/test/resources/
  iam-test-realm.json            Isolated Keycloak test realm and accounts
iam-risk-sdk/                    Standalone reusable Java core, Spring Boot, Redis, and AI modules
```

## Reusable Java package

The [`iam-risk-sdk`](iam-risk-sdk/README.md) subproject provides four Java libraries, all published as `0.2.0` under `io.github.manonworldrepository` and publicly resolvable from Maven Central. The parent app consumes the core, Spring Boot starter, Redis, and AI artifacts. SDK `0.2.0` includes route- and method-level manual step-up; the live app demonstrates both while retaining its stricter ACR/freshness policy. For consumer walkthroughs, see the [plain Java usage example](iam-risk-sdk/USAGE.md#plain-java-consumer), the [Spring Boot/Spring Security usage example](iam-risk-sdk/USAGE.md#spring-boot-and-spring-security-consumer), and the [manual step-up examples](iam-risk-sdk/USAGE.md#manual-step-up). The guide covers coordinates, local publication, release prerequisites, and security boundaries.

## Scope and production considerations

This codebase demonstrates selected IAM building blocks; it is not a complete IAM platform. The following broader architecture ideas are not implemented here and require separate design, code, and operational controls:

- Kafka event ingestion, stream processing, baseline storage, and non-human identity anomaly detection.
- Automatic Keycloak login-event listeners or a Kafka telemetry ingestion pipeline; a trusted upstream collector must post events to the live telemetry API.
- A production ML model, model monitoring, model-drift controls, or durable audit. The deterministic risk gate is wired to this sample application's protected API routes, but not to Keycloak's own password/token endpoints.
- Automatic Keycloak session revocation, OAuth client throttling/credential rotation, Keycloak MFA-push cancellation, external source-IP rate limiting, or alert delivery; these require dedicated Keycloak, proxy, workload, or notification adapters.
- Production Keycloak provisioning, secrets rotation, or production-ready Helm wiring for the `live` profile; the chart's realm import and development credentials are for the isolated sample only.
- Durable audit history, access-review workflows, policy persistence, or a production policy linter/OPA/Cedar integration.
- A prompt pipeline, retrieval system, policy-diff generation, or human approval user interface.

Keep signature and issuer validation and final authorization deterministic. Treat model output as untrusted input, require bounded timeouts and explicit fallback behavior, and never let generated policy or role changes take effect without validation and human approval. Minimize and protect identity telemetry, derive tenant scope from verified identity context rather than request parameters, maintain tenant isolation, and record enough decision metadata for audit and incident investigation.

The test Keycloak realm includes fixed development credentials and is intended only for isolated tests. Do not reuse those accounts or credentials outside the test environment.

## References

- [Gradle documentation](https://docs.gradle.org)
- [Spring Boot Gradle Plugin reference](https://docs.spring.io/spring-boot/4.2.1/gradle-plugin)
- [Spring Boot OCI image packaging](https://docs.spring.io/spring-boot/4.2.1/gradle-plugin/packaging-oci-image.html)
- [Gemini API OpenAI compatibility](https://ai.google.dev/gemini-api/docs/openai)
- [Gradle Build Scans](https://scans.gradle.com#gradle)

