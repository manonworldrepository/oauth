#!/usr/bin/env python3
"""Verify live IAM scenario data through the provisioned Grafana dashboard."""

import argparse
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


EXPECTED_THREATS = {
    "CREDENTIAL_STUFFING",
    "SESSION_HIJACKING",
    "NHI_RUNAWAY",
    "PRIVILEGE_ESCALATION",
    "MFA_FATIGUE",
}
EXPECTED_EVENT_TYPES = {
    "FAILED_LOGIN",
    "IMPOSSIBLE_TRAVEL",
    "NEW_ASN",
    "NEW_DEVICE",
    "OAUTH_EXCHANGE",
    "UNUSUAL_SCOPES",
    "PRIVILEGED_ACTION",
    "SENSITIVE_GRANT",
    "MFA_PUSH_ATTEMPT",
    "MFA_PUSH_DENIAL",
}


class VerificationError(Exception):
    pass


def request_json(url, username, password):
    credentials = base64.b64encode(
        (username + ":" + password).encode("utf-8")
    ).decode("ascii")
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json",
            "Authorization": "Basic " + credentials,
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            content = response.read().decode("utf-8")
    except urllib.error.HTTPError as error:
        raise VerificationError("Grafana returned HTTP {}".format(error.code)) from None
    except urllib.error.URLError as error:
        raise VerificationError("Could not reach Grafana: {}".format(error.reason)) from None

    try:
        return json.loads(content)
    except json.JSONDecodeError:
        raise VerificationError("Grafana returned invalid JSON") from None


def panel_expression(dashboard, title_fragment, metric_name):
    panels = dashboard.get("panels", [])
    for panel in panels:
        title = panel.get("title", "")
        if title_fragment.casefold() not in title.casefold():
            continue
        for target in panel.get("targets", []):
            expression = target.get("expr", "")
            if metric_name in expression:
                return expression
    raise VerificationError(
        "Dashboard is missing a panel query for {}".format(metric_name)
    )


def query_dashboard_datasource(grafana_url, expression, username, password):
    query = urllib.parse.urlencode({"query": expression})
    url = (
        grafana_url.rstrip("/")
        + "/api/datasources/proxy/uid/prometheus/api/v1/query?"
        + query
    )
    response = request_json(url, username, password)
    if response.get("status") != "success":
        raise VerificationError("Grafana datasource query did not succeed")
    data = response.get("data", {})
    return data.get("result", [])


def metric_values(results, label_name):
    values = {}
    for result in results:
        metric = result.get("metric", {})
        label = metric.get(label_name)
        sample = result.get("value", [])
        if label and len(sample) > 1:
            try:
                values[label] = float(sample[1])
            except (TypeError, ValueError):
                continue
    return values


def parse_args():
    parser = argparse.ArgumentParser(
        description="Check IAM scenario metrics through Grafana's Prometheus datasource."
    )
    parser.add_argument(
        "--grafana-url",
        default=os.environ.get("IAM_SIM_GRAFANA_URL", "http://127.0.0.1:3000"),
        help="Grafana base URL (default: IAM_SIM_GRAFANA_URL or %(default)s)",
    )
    parser.add_argument(
        "--username",
        default=os.environ.get("GRAFANA_ADMIN_USERNAME", "admin"),
        help="Grafana username (default: GRAFANA_ADMIN_USERNAME or %(default)s)",
    )
    parser.add_argument(
        "--password",
        default=os.environ.get("GRAFANA_ADMIN_PASSWORD", "local-dev-only-change-me"),
        help="Grafana password (default: GRAFANA_ADMIN_PASSWORD or local development default)",
    )
    parser.add_argument(
        "--timeout-seconds", type=int, default=90, help="Maximum wait for dashboard data"
    )
    return parser.parse_args()


def run():
    args = parse_args()
    dashboard_url = (
        args.grafana_url.rstrip("/") + "/api/dashboards/uid/iam-risk-overview"
    )
    deadline = time.monotonic() + args.timeout_seconds
    last_error = "Grafana dashboard data is not available yet"

    while time.monotonic() < deadline:
        try:
            dashboard_response = request_json(
                dashboard_url, args.username, args.password
            )
            dashboard = dashboard_response.get("dashboard", {})
            finding_expression = panel_expression(
                dashboard, "Risk findings by scenario", "iam_risk_findings_total"
            )
            telemetry_expression = panel_expression(
                dashboard, "Telemetry event rate by type", "iam_telemetry_events_total"
            )
            step_up_expression = panel_expression(
                dashboard, "MFA step-up challenges", "iam_step_up_challenges_total"
            )

            finding_results = query_dashboard_datasource(
                args.grafana_url,
                finding_expression,
                args.username,
                args.password,
            )
            telemetry_results = query_dashboard_datasource(
                args.grafana_url,
                telemetry_expression,
                args.username,
                args.password,
            )
            step_up_results = query_dashboard_datasource(
                args.grafana_url,
                step_up_expression,
                args.username,
                args.password,
            )
            findings = metric_values(finding_results, "threat")
            step_up_challenges = sum(
                float(result.get("value", [None, 0])[1])
                for result in step_up_results
                if len(result.get("value", [])) > 1
            )
            events = set()
            for result in telemetry_results:
                metric = result.get("metric", {})
                sample = result.get("value", [])
                if metric.get("outcome") != "accepted" or not metric.get("event_type"):
                    continue
                if len(sample) > 1 and float(sample[1]) > 0:
                    events.add(metric["event_type"])
            missing_threats = {
                threat
                for threat in EXPECTED_THREATS
                if findings.get(threat, 0.0) <= 0.0
            }
            missing_events = EXPECTED_EVENT_TYPES - events
            if not missing_threats and not missing_events and step_up_challenges > 0:
                print(
                    json.dumps(
                        {
                            "dashboard": dashboard.get("title"),
                            "threatFindings": {
                                threat: findings[threat]
                                for threat in sorted(EXPECTED_THREATS)
                            },
                            "acceptedEventTypes": sorted(events),
                            "mfaStepUpChallenges": step_up_challenges,
                            "verifiedThrough": "Grafana Prometheus datasource",
                        },
                        indent=2,
                    )
                )
                return
            last_error = "Missing threat data: {}; missing accepted event types: {}; MFA step-up challenges: {}".format(
                ", ".join(sorted(missing_threats)) or "none",
                ", ".join(sorted(missing_events)) or "none",
                step_up_challenges,
            )
        except (VerificationError, AttributeError, TypeError, ValueError) as error:
            last_error = str(error)
        time.sleep(5)

    raise VerificationError(
        "Timed out waiting for Grafana scenario data after {} seconds: {}".format(
            args.timeout_seconds, last_error
        )
    )


if __name__ == "__main__":
    try:
        run()
    except (VerificationError, ValueError) as error:
        print("Grafana verification failed: {}".format(error), file=sys.stderr)
        sys.exit(1)