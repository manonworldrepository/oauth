# Changelog

Notable changes to this project are documented here.

## [Unreleased]

### Added
- Added a live sample operation guarded by SDK `@RequireStepUp`, using the application's freshness-aware `acr=gold` and `auth_time` evaluator.
- Added SDK `0.2.0` route- and method-level step-up to the Spring Boot application and extended the Keycloak verifier to cover both manual flows.
- Expanded SDK usage documentation and linked it from the parent README.
- Migrated the sample's deterministic risk evaluation, Redis velocity store, and OpenAI-compatible advisory client to the published SDK `0.2.0` artifacts.

### Changed
- Updated all four application SDK dependencies to the publicly released `0.2.0` artifacts.

## [IAM Risk SDK 0.1.1] - 2026-12-24

### Added
- Configured signed Maven Central publication for the four reusable SDK modules while retaining GitHub Packages as an additional destination.
- Added the Apache-2.0 license and consumer documentation for plain Java and Spring Boot integrations.

### Changed
- Aligned SDK coordinates and Java packages with `io.github.manonworldrepository` for publication under the verified namespace.

## [2.1.3] - 2026-12-23

### Fixed
- CI runs the Keycloak step-up verifier inside the Compose network with service DNS names and isolated authentication sessions, avoiding host-side cookie and restart-login failures.
- Registers the step-up challenge counter at startup so Prometheus and Grafana can observe its zero baseline and the first challenge increase.
- Adds safe authentication-phase and cookie-scope diagnostics to help investigate future Keycloak step-up failures without logging cookie values.

### Changed
- Removes the unused Ollama-specific advisor placeholder; the provider-neutral `RiskAdvisor` integration remains the active extension point.

## [2.1.2] - 2026-12-23

### Fixed
- The Keycloak end-to-end step-up verifier now uses a fresh cookie jar for the gold-ACR authorization flow, avoiding stale restart-login cookies between independent OIDC transactions.

## [2.1.1] - 2026-12-23

### Fixed
- Docker builds now copy a stable `app.jar` artifact instead of relying on a `SNAPSHOT` filename, so versioned release images start correctly.

## [2.1.0] - 2026-12-23

### Added
- End-to-end Keycloak TOTP step-up authentication using LoA 1 (`basic`) and LoA 2 (`gold`).
- Fresh ACR and `auth_time` validation for sensitive requests; stale, missing, malformed, or future authentication times do not satisfy step-up.
- RFC 9470-style `401` step-up challenges and a dedicated Prometheus challenge counter.
- Realm configuration and a cross-platform verifier that enrolls TOTP, exercises the challenge, and confirms access using a fresh `gold` token.
- CI coverage for the live Keycloak step-up flow, with matching local development and Helm configuration.

### Changed
- Aligned the Gradle application version and Helm chart/app versions with `2.1.0`.
- Updated the README's release comparison and version inventory for the new step-up capability.

### Security
- Step-up is enforced by deterministic application policy. AI provider output remains advisory and cannot grant access or modify IAM resources.
- Included realm users and credentials are for isolated local/CI testing only; configure production credentials and identity flows independently.