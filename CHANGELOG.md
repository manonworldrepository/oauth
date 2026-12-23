# Changelog

Notable changes to this project are documented here.

## [2.1.2] - 2026-12-23

### Changed
- The Keycloak step-up verifier reports its basic-ACR and gold-ACR phases and, on form submission, logs hostname and cookie scope metadata without cookie values or credentials.
- Renamed the advisor test file to `OpenAiCompatibleRiskAdvisorTest.java` to match its class after the provider abstraction refactor.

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