#!/usr/bin/env python3
"""Submit synthetic IAM risk telemetry to the local live-profile stack."""

import argparse
import base64
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid


EXPECTED_THREATS = {
    "CREDENTIAL_STUFFING",
    "SESSION_HIJACKING",
    "NHI_RUNAWAY",
    "PRIVILEGE_ESCALATION",
    "MFA_FATIGUE",
}


class SimulationError(Exception):
    pass


def request_json(url, method="GET", payload=None, token=None, form=False):
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token

    body = None
    if payload is not None:
        if form:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            body = urllib.parse.urlencode(payload).encode("utf-8")
        else:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload).encode("utf-8")

    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            content = response.read().decode("utf-8")
    except urllib.error.HTTPError as error:
        raise SimulationError("{} {} returned HTTP {}".format(method, url, error.code)) from None
    except urllib.error.URLError as error:
        raise SimulationError("Could not reach {}: {}".format(url, error.reason)) from None

    if not content:
        return None
    try:
        return json.loads(content)
    except json.JSONDecodeError:
        raise SimulationError("{} {} did not return valid JSON".format(method, url)) from None


def expect_status(url, method, expected_status, payload=None, token=None):
    headers = {"Accept": "application/json"}
    body = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload).encode("utf-8")
    if token:
        headers["Authorization"] = "Bearer " + token

    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            status = response.status
    except urllib.error.HTTPError as error:
        status = error.code
    except urllib.error.URLError as error:
        raise SimulationError("Could not reach {}: {}".format(url, error.reason)) from None

    if status != expected_status:
        raise SimulationError(
            "Expected HTTP {} from {} {}, received HTTP {}".format(
                expected_status, method, url, status
            )
        )
    return status


def get_access_token(keycloak_url, username, password):
    token_url = (
        keycloak_url.rstrip("/")
        + "/realms/iam-live/protocol/openid-connect/token"
    )
    response = request_json(
        token_url,
        method="POST",
        form=True,
        payload={
            "grant_type": "password",
            "client_id": "iam-local-client",
            "username": username,
            "password": password,
        },
    )
    access_token = response.get("access_token") if isinstance(response, dict) else None
    if not access_token:
        raise SimulationError("Keycloak did not return an access token for {}".format(username))
    return access_token


def get_token_claims(access_token):
    parts = access_token.split(".")
    if len(parts) != 3:
        raise SimulationError("Keycloak returned a token that is not a JWT")
    payload = parts[1]
    payload += "=" * ((4 - len(payload) % 4) % 4)
    try:
        return json.loads(base64.urlsafe_b64decode(payload.encode("ascii")))
    except (ValueError, json.JSONDecodeError):
        raise SimulationError("Could not read the local token claims") from None


def require_local_claims(access_token, username, role):
    claims = get_token_claims(access_token)
    roles = claims.get("realm_access", {}).get("roles", [])
    if claims.get("preferred_username") != username:
        raise SimulationError("Keycloak returned a token for an unexpected local user")
    if not claims.get("tenant_id"):
        raise SimulationError("The {} token is missing its tenant_id claim".format(username))
    if role not in roles:
        raise SimulationError("The {} token is missing the {} role".format(username, role))


def send_event(app_url, writer_token, event_type, subject_id, source_id=None):
    event = {
        "subjectId": subject_id,
        "eventId": str(uuid.uuid4()),
        "type": event_type,
    }
    if source_id is not None:
        event["sourceId"] = source_id
    request_json(
        app_url.rstrip("/") + "/api/risk/events",
        method="POST",
        payload=event,
        token=writer_token,
    )


def parse_args():
    parser = argparse.ArgumentParser(
        description="Submit synthetic IAM risk scenarios to a local live-profile stack."
    )
    parser.add_argument(
        "--app-url",
        default=os.environ.get("IAM_SIM_APP_URL", "http://127.0.0.1:8080"),
        help="Application base URL (default: IAM_SIM_APP_URL or %(default)s)",
    )
    parser.add_argument(
        "--keycloak-url",
        default=os.environ.get("IAM_SIM_KEYCLOAK_URL", "http://127.0.0.1:8081"),
        help="Keycloak base URL (default: IAM_SIM_KEYCLOAK_URL or %(default)s)",
    )
    parser.add_argument(
        "--source-id",
        default=os.environ.get("IAM_SIM_SOURCE_ID", "172.19.0.1"),
        help="Source observed by the app for the credential-stuffing scenario "
        "(default: IAM_SIM_SOURCE_ID or %(default)s)",
    )
    parser.add_argument(
        "--alice-username",
        default=os.environ.get("IAM_SIM_ALICE_USERNAME", "alice"),
        help="Local advisory-reader username",
    )
    parser.add_argument(
        "--writer-username",
        default=os.environ.get("IAM_SIM_WRITER_USERNAME", "telemetry-agent"),
        help="Local telemetry-writer username",
    )
    return parser.parse_args()


def run():
    args = parse_args()
    app_url = args.app_url.rstrip("/")
    health = request_json(app_url + "/actuator/health")
    if not isinstance(health, dict) or health.get("status") != "UP":
        raise SimulationError("The application health endpoint is not UP")

    alice_token = get_access_token(
        args.keycloak_url,
        args.alice_username,
        os.environ.get("IAM_SIM_ALICE_PASSWORD", "alice-local-password"),
    )
    writer_token = get_access_token(
        args.keycloak_url,
        args.writer_username,
        os.environ.get("IAM_SIM_WRITER_PASSWORD", "telemetry-local-password"),
    )
    require_local_claims(alice_token, args.alice_username, "iam-user")
    require_local_claims(writer_token, args.writer_username, "iam-telemetry-writer")

    submitted = 0

    # Ten failures across five accounts from the same source trigger the pattern.
    for index in range(10):
        account = "demo-account-{}".format(index % 5 + 1)
        send_event(app_url, writer_token, "FAILED_LOGIN", account, args.source_id)
        submitted += 1

    for event_type in ("IMPOSSIBLE_TRAVEL", "NEW_ASN", "NEW_DEVICE"):
        send_event(app_url, writer_token, event_type, "alice")
        submitted += 1

    for _ in range(50):
        send_event(app_url, writer_token, "OAUTH_EXCHANGE", "alice")
        submitted += 1
    send_event(app_url, writer_token, "UNUSUAL_SCOPES", "alice")
    submitted += 1

    for _ in range(3):
        send_event(app_url, writer_token, "PRIVILEGED_ACTION", "alice")
        submitted += 1
    send_event(app_url, writer_token, "SENSITIVE_GRANT", "alice")
    submitted += 1

    for _ in range(5):
        send_event(app_url, writer_token, "MFA_PUSH_ATTEMPT", "alice")
        submitted += 1
    for _ in range(3):
        send_event(app_url, writer_token, "MFA_PUSH_DENIAL", "alice")
        submitted += 1

    advisory = request_json(
        app_url + "/api/risk/advisory", token=alice_token
    )
    decision = advisory.get("deterministicDecision", {})
    findings = decision.get("findings", [])
    found_threats = {
        finding.get("threat") for finding in findings if isinstance(finding, dict)
    }

    unauthenticated_status = expect_status(
        app_url + "/api/risk/advisory", "GET", 401
    )
    forbidden_status = expect_status(
        app_url + "/api/risk/events",
        "POST",
        403,
        payload={
            "subjectId": "alice",
            "eventId": str(uuid.uuid4()),
            "type": "MFA_PUSH_ATTEMPT",
        },
        token=alice_token,
    )
    risk_enforcement_status = expect_status(
        app_url + "/api/protected/check",
        "GET",
        403,
        token=alice_token,
    )

    result = {
        "submittedTelemetryEvents": submitted,
        "sourceId": args.source_id,
        "stepUpRequired": decision.get("stepUpRequired"),
        "findings": [
            {
                "threat": finding.get("threat"),
                "score": finding.get("score"),
                "reasonCode": finding.get("reasonCode"),
            }
            for finding in findings
            if isinstance(finding, dict)
        ],
        "aiAdvisoryReturned": bool(advisory.get("aiAdvisory")),
        "httpChecks": {
            "unauthenticatedRequest": unauthenticated_status,
            "insufficientRoleRequest": forbidden_status,
            "riskEnforcementRequest": risk_enforcement_status,
        },
    }
    print(json.dumps(result, indent=2))

    missing_threats = EXPECTED_THREATS - found_threats
    if submitted != 76:
        raise SimulationError("Unexpected telemetry count: {} (expected 76)".format(submitted))
    if missing_threats:
        raise SimulationError(
            "Missing finding(s): {}. Confirm the telemetry source matches the app's "
            "observed remote address, then rerun with --source-id or IAM_SIM_SOURCE_ID."
            .format(", ".join(sorted(missing_threats)))
        )
    if decision.get("stepUpRequired") is not True:
        raise SimulationError("The combined risk advisory did not require step-up")
    if risk_enforcement_status != 403:
        raise SimulationError("The risk-gated sample resource was not denied")


if __name__ == "__main__":
    try:
        run()
    except (SimulationError, KeyError, TypeError, AttributeError) as error:
        print("Simulation failed: {}".format(error), file=sys.stderr)
        sys.exit(1)