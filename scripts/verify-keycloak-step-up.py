#!/usr/bin/env python3
"""Exercise Keycloak TOTP step-up and the live application's RFC 9470 challenge."""

import argparse
import base64
import hashlib
import hmac
import html
import http.cookiejar
import json
import os
import re
import secrets
import struct
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from html.parser import HTMLParser


LAST_TOTP_COUNTER = None


class VerificationError(RuntimeError):
    pass


class SafeCookieProcessor(urllib.request.HTTPCookieProcessor):
    def http_request(self, request):
        return self._log_cookie_names(super().http_request(request))

    def https_request(self, request):
        return self._log_cookie_names(super().https_request(request))

    @staticmethod
    def _log_cookie_names(request):
        path = urllib.parse.urlparse(request.full_url).path
        if "/login-actions/" in path:
            cookie_header = request.get_header("Cookie") or next(
                (
                    value
                    for name, value in request.unredirected_hdrs.items()
                    if name.lower() == "cookie"
                ),
                "",
            )
            names = sorted(
                part.split("=", 1)[0].strip()
                for part in cookie_header.split(";")
                if "=" in part
            )
            header_names = sorted(
                {
                    name.lower()
                    for headers in (request.headers, request.unredirected_hdrs)
                    for name in headers
                }
            )
            print(
                "Sending Keycloak action cookies: {}; header_names={}".format(
                    ", ".join(names) or "none", ", ".join(header_names) or "none"
                ),
                flush=True,
            )
        return request


class FormParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self.links = []
        self.manual_links = []
        self.visible_text = []
        self.totp_secret_text = []
        self.current = None
        self.suppress_text = False
        self.capturing_totp_secret = False

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag in ("script", "style"):
            self.suppress_text = True
        elif attributes.get("id") == "kc-totp-secret-key":
            self.capturing_totp_secret = True
        elif tag == "form":
            self.current = {"action": attributes.get("action", ""), "fields": {}, "text": []}
            self.forms.append(self.current)
        elif tag == "input" and self.current is not None:
            name = attributes.get("name")
            if name:
                self.current["fields"][name] = attributes.get("value", "")
        elif tag == "button" and self.current is not None:
            name = attributes.get("name")
            if name:
                self.current["fields"][name] = attributes.get("value", "")
        elif tag in ("a", "img"):
            link = attributes.get("href") or attributes.get("src")
            if link:
                self.links.append(link)
                if tag == "a" and attributes.get("id") == "mode-manual":
                    self.manual_links.append(link)

    def handle_endtag(self, tag):
        if tag == "form":
            self.current = None
        elif tag == "span" and self.capturing_totp_secret:
            self.capturing_totp_secret = False
        elif tag in ("script", "style"):
            self.suppress_text = False

    def handle_data(self, data):
        if self.capturing_totp_secret and not self.suppress_text:
            self.totp_secret_text.append(data)
        if not self.suppress_text:
            self.visible_text.append(data)
        if self.current is not None and not self.suppress_text:
            self.current["text"].append(data)


class CallbackHandler(BaseHTTPRequestHandler):
    result = {}

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        CallbackHandler.result = urllib.parse.parse_qs(parsed.query)
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(b"Step-up exercise completed. You may close this page.")

    def log_message(self, _format, *_args):
        return


def open_url(opener, request, timeout=30):
    try:
        return opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as error:
        return error
    except urllib.error.URLError as error:
        target = urllib.parse.urlparse(request.full_url)
        raise VerificationError("Could not reach {}{}".format(target.netloc, target.path)) from error


def wait_for_service(url, name, timeout=180):
    deadline = time.monotonic() + timeout
    last_status = None
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=5) as response:
                if response.status == 200:
                    response.read()
                    return
        except urllib.error.HTTPError as error:
            last_status = error.code
            time.sleep(2)
        except (urllib.error.URLError, TimeoutError):
            time.sleep(2)
    status = " (last HTTP status {})".format(last_status) if last_status else ""
    raise VerificationError("{} did not become ready{}".format(name, status))


def parse_totp_secret(document, parser):
    named_secret = " ".join(parser.totp_secret_text).strip()
    if valid_totp_secret(named_secret):
        return named_secret, "Keycloak secret element"

    for form in parser.forms:
        for name, value in form["fields"].items():
            if name.lower() == "totpsecretencoded" and valid_totp_secret(value):
                return value.strip(), "field {}".format(name)
        visible_secrets = re.findall(
            r"(?<![A-Za-z0-9])([A-Z2-7]{32}|[A-Z2-7]{4}(?:\s+[A-Z2-7]{4}){3,15})(?![A-Za-z0-9])",
            " ".join(form["text"]),
            re.IGNORECASE,
        )
        for secret in visible_secrets:
            if valid_totp_secret(secret):
                return secret.strip(), "form text"

    visible_secrets = re.findall(
        r"(?<![A-Za-z0-9])([A-Z2-7]{32}|[A-Z2-7]{4}(?:\s+[A-Z2-7]{4}){3,15})(?![A-Za-z0-9])",
        " ".join(parser.visible_text),
        re.IGNORECASE,
    )
    for secret in visible_secrets:
        if valid_totp_secret(secret):
            return secret.strip()

    candidates = list(parser.links)
    candidates.extend(re.findall(r"otpauth://totp/[^\s\"'<>]+", document))
    for candidate in candidates:
        candidate = html.unescape(urllib.parse.unquote(candidate))
        query = urllib.parse.parse_qs(urllib.parse.urlparse(candidate).query)
        if query.get("secret") and valid_totp_secret(query["secret"][0]):
            return query["secret"][0].strip(), "otpauth URL"

    return None


def valid_totp_secret(secret):
    if not secret:
        return False
    normalized = secret.replace(" ", "").upper()
    if not re.fullmatch(r"[A-Z2-7]{16,64}={0,6}", normalized):
        return False
    try:
        base64.b32decode(normalized + "=" * ((8 - len(normalized) % 8) % 8), casefold=True)
        return True
    except (ValueError, base64.binascii.Error):
        return False


def safe_page_summary(parser):
    text = " ".join(parser.visible_text)
    text = re.sub(
        r"[A-Z2-7]{4}(?:\s+[A-Z2-7]{4}){3,15}",
        "[redacted]",
        text,
        flags=re.IGNORECASE,
    )
    text = re.sub(r"\b[A-Z2-7]{16,64}={0,6}\b", "[redacted]", text, flags=re.IGNORECASE)
    text = re.sub(r"\b\d{6}\b", "[redacted]", text)
    return " ".join(text.split())[:180]


def safe_url_details(url):
    parsed = urllib.parse.urlparse(url)
    query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    mode = query.get("mode", ["not set"])[0]
    return "{} (query keys: {}; mode: {})".format(
        parsed.path,
        ", ".join(sorted(query)) or "none",
        mode if mode in ("manual", "not set") else "other",
    )


def cookie_scope_details(opener):
    for handler in opener.handlers:
        cookie_jar = getattr(handler, "cookiejar", None)
        if cookie_jar is not None:
            scopes = sorted(
                "{}@{}{}".format(cookie.name, cookie.domain or "host-only", cookie.path)
                for cookie in cookie_jar
            )
            return ", ".join(scopes) or "none"
    return "unavailable"


def totp(secret, timestamp=None):
    secret = secret.replace(" ", "").upper()
    try:
        key = base64.b32decode(secret + "=" * ((8 - len(secret) % 8) % 8), casefold=True)
    except (ValueError, base64.binascii.Error):
        raise VerificationError("The TOTP enrollment secret was not valid Base32") from None
    counter = int((timestamp if timestamp is not None else time.time()) // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return "{:06d}".format(code % 1_000_000)


def next_totp(secret):
    global LAST_TOTP_COUNTER
    counter = int(time.time() // 30)
    if LAST_TOTP_COUNTER is not None and counter <= LAST_TOTP_COUNTER:
        next_window = (LAST_TOTP_COUNTER + 1) * 30 + 1
        time.sleep(max(0, next_window - time.time()))
        counter = int(time.time() // 30)
    LAST_TOTP_COUNTER = counter
    return totp(secret, counter * 30)


def authenticate_form(opener, response, username, password, configured_secret):
    last_form_fields = []
    last_error = None
    secret_source = "provided secret" if configured_secret else "unknown"
    last_page_path = "unknown"
    manual_view_attempted = False
    last_manual_target = "not followed"
    for _ in range(10):
        document = response.read().decode("utf-8", errors="replace")
        current_url = response.geturl()
        last_page_path = urllib.parse.urlparse(current_url).path
        if current_url.startswith("http://127.0.0.1:8765/callback"):
            result = CallbackHandler.result
            if result.get("error"):
                raise VerificationError("Keycloak returned an authorization error")
            return result.get("code", [None])[0], result.get("state", [None])[0], configured_secret

        parser = FormParser()
        parser.feed(document)
        last_error = next(
            (
                text.strip()
                for text in parser.visible_text
                if any(word in text.lower() for word in ("invalid", "incorrect", "required", "error"))
            ),
            last_error,
        )
        if last_error:
            last_error = re.sub(r"[A-Z2-7]{16,64}={0,6}", "[redacted]", last_error, flags=re.IGNORECASE)[:120]
        parsed_secret = parse_totp_secret(document, parser)
        if parsed_secret:
            configured_secret, secret_source = parsed_secret
        has_totp_input = any(
            "otp" in form["fields"] or "totp" in form["fields"]
            for form in parser.forms
        )
        manual_link = next(iter(parser.manual_links), None)
        if not configured_secret and has_totp_input:
            if manual_link and not manual_view_attempted:
                manual_target = urllib.parse.urljoin(current_url, html.unescape(manual_link))
                manual_view_attempted = True
                last_manual_target = safe_url_details(manual_target)
                response = open_url(opener, urllib.request.Request(manual_target))
                continue
        form = next(
            (item for item in parser.forms if "username" in item["fields"] and "password" in item["fields"]),
            None,
        )
        if form:
            fields = dict(form["fields"])
            fields.update(username=username, password=password)
        else:
            form = next(
                (item for item in parser.forms if "otp" in item["fields"] or "totp" in item["fields"]),
                None,
            )
            if not form:
                summary = safe_page_summary(parser)
                raise VerificationError(
                    "Keycloak showed an unrecognized page at {}; visible text: {}".format(
                        last_page_path, summary or "none"
                    )
                )
            fields = dict(form["fields"])
            last_form_fields = sorted(fields)
            field_name = "otp" if "otp" in fields else "totp"
            secret = configured_secret or os.environ.get("IAM_STEP_UP_TOTP_SECRET")
            if not secret:
                field_names = sorted(form["fields"])
                raise VerificationError(
                    "Keycloak requested TOTP but exposed no enrollment secret; fields: {}; manual target: {}; page: {}"
                    .format(
                        ", ".join(field_names) or "none",
                        last_manual_target,
                        safe_page_summary(parser) or "none",
                    )
                )
            fields[field_name] = next_totp(secret)
            if "userLabel" in fields and not fields["userLabel"]:
                fields["userLabel"] = "Local step-up test"

        action = urllib.parse.urljoin(current_url, form["action"])
        request = urllib.request.Request(
            action,
            data=urllib.parse.urlencode(fields).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        page_host = urllib.parse.urlparse(current_url).netloc
        action_host = urllib.parse.urlparse(action).netloc
        print(
            "Posting Keycloak form: page_host={}, action_host={}, cookie_scopes={}".format(
                page_host, action_host, cookie_scope_details(opener)
            ),
            flush=True,
        )
        response = open_url(opener, request)

    detail = "; form fields: {}".format(", ".join(last_form_fields) or "none")
    detail += "; page path: {}".format(last_page_path)
    detail += "; visible text: {}".format(safe_page_summary(parser) or "none")
    if last_error:
        detail += "; validation message: {}".format(last_error)
    detail += "; TOTP seed source: {}".format(secret_source)
    detail += "; manual target: {}".format(last_manual_target)
    raise VerificationError("Keycloak authentication did not complete after several form submissions" + detail)


def authorization_code(opener, keycloak_url, username, password, acr, max_age=None, configured_secret=None):
    state = secrets.token_urlsafe(24)
    nonce = secrets.token_urlsafe(24)
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
    challenge = challenge.decode("ascii").rstrip("=")
    redirect_uri = "http://127.0.0.1:8765/callback"
    parameters = {
        "client_id": "iam-local-client",
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": "openid",
        "state": state,
        "nonce": nonce,
        "acr_values": acr,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    if max_age is not None:
        parameters["max_age"] = str(max_age)
    url = (
        keycloak_url.rstrip("/")
        + "/realms/iam-live/protocol/openid-connect/auth?"
        + urllib.parse.urlencode(parameters)
    )
    response = open_url(opener, urllib.request.Request(url))
    code, received_state, enrolled_secret = authenticate_form(
        opener,
        response,
        username,
        password,
        configured_secret or os.environ.get("IAM_STEP_UP_TOTP_SECRET"),
    )
    if not code or received_state != state:
        raise VerificationError("The OIDC callback did not contain the expected authorization code and state")

    token_url = keycloak_url.rstrip("/") + "/realms/iam-live/protocol/openid-connect/token"
    token_request = urllib.request.Request(
        token_url,
        data=urllib.parse.urlencode(
            {
                "grant_type": "authorization_code",
                "client_id": "iam-local-client",
                "code": code,
                "redirect_uri": redirect_uri,
                "code_verifier": verifier,
            }
        ).encode("utf-8"),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    response = open_url(opener, token_request)
    token_response = json.loads(response.read().decode("utf-8"))
    access_token = token_response.get("access_token")
    if not access_token:
        raise VerificationError("Keycloak did not return an access token")
    claims = token_claims(access_token)
    return access_token, claims, enrolled_secret


def token_claims(access_token):
    parts = access_token.split(".")
    if len(parts) != 3:
        raise VerificationError("Keycloak returned a token that is not a JWT")
    payload = parts[1] + "=" * ((4 - len(parts[1]) % 4) % 4)
    return json.loads(base64.urlsafe_b64decode(payload.encode("ascii")))


def post_json(opener, url, payload, token):
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer " + token,
        },
        method="POST",
    )
    return open_url(opener, request)


def protected_request(opener, app_url, token, path="/api/protected/check"):
    request = urllib.request.Request(
        app_url.rstrip("/") + path,
        headers={"Authorization": "Bearer " + token},
    )
    response = open_url(opener, request)
    return response.code, response.headers.get("WWW-Authenticate")


def run():
    parser = argparse.ArgumentParser(
        description="Enroll and exercise Keycloak TOTP step-up against the local live IAM app."
    )
    parser.add_argument("--keycloak-url", default=os.environ.get("IAM_STEP_UP_KEYCLOAK_URL", "http://127.0.0.1:8081"))
    parser.add_argument("--app-url", default=os.environ.get("IAM_STEP_UP_APP_URL", "http://127.0.0.1:8080"))
    parser.add_argument("--username", default=os.environ.get("IAM_STEP_UP_USERNAME", "stepup-user"))
    args = parser.parse_args()
    password = os.environ.get("IAM_STEP_UP_PASSWORD", "stepup-local-password")

    callback = ThreadingHTTPServer(("127.0.0.1", 8765), CallbackHandler)
    server_thread = threading.Thread(target=callback.serve_forever, daemon=True)
    server_thread.start()
    opener = urllib.request.build_opener(SafeCookieProcessor(http.cookiejar.CookieJar()))
    try:
        wait_for_service(
            args.keycloak_url.rstrip("/") + "/realms/iam-live/.well-known/openid-configuration",
            "Keycloak realm",
        )
        wait_for_service(args.app_url.rstrip("/") + "/actuator/health", "Application")
        print("Starting basic-ACR authentication.", flush=True)
        basic_token, basic_claims, secret = authorization_code(
            opener, args.keycloak_url, args.username, password, "basic", max_age=300
        )
        if basic_claims.get("acr") != "basic" or not isinstance(basic_claims.get("auth_time"), int):
            raise VerificationError("The initial Keycloak token lacks the expected basic ACR or auth_time")

        writer_url = args.keycloak_url.rstrip("/") + "/realms/iam-live/protocol/openid-connect/token"
        writer_request = urllib.request.Request(
            writer_url,
            data=urllib.parse.urlencode(
                {
                    "grant_type": "password",
                    "client_id": "iam-local-client",
                    "username": "telemetry-agent",
                    "password": os.environ.get("IAM_STEP_UP_WRITER_PASSWORD", "telemetry-local-password"),
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        writer_response = open_url(opener, writer_request)
        writer_token = json.loads(writer_response.read().decode("utf-8")).get("access_token")
        if not writer_token:
            raise VerificationError("Could not obtain the local telemetry-writer token")

        event = {
            "subjectId": args.username,
            "eventId": secrets.token_hex(16),
            "type": "IMPOSSIBLE_TRAVEL",
        }
        event_response = post_json(
            opener,
            args.app_url.rstrip("/") + "/api/risk/events",
            event,
            writer_token,
        )
        if event_response.code not in (200, 201, 202, 204):
            raise VerificationError("The application did not accept the test risk event")

        status, challenge = protected_request(opener, args.app_url, basic_token)
        if status != 401 or not challenge or "insufficient_user_authentication" not in challenge:
            raise VerificationError("The basic-ACR request did not receive a step-up challenge")

        manual_status, manual_challenge = protected_request(
            opener, args.app_url, basic_token, "/api/protected/manual-step-up/check"
        )
        if manual_status != 401 or not manual_challenge or "insufficient_user_authentication" not in manual_challenge:
            raise VerificationError("The manually protected resource did not challenge the basic-ACR token")

        method_status, method_challenge = protected_request(
            opener, args.app_url, basic_token, "/api/protected/method-step-up/check"
        )
        if (
            method_status != 401
            or not method_challenge
            or "insufficient_user_authentication" not in method_challenge
        ):
            raise VerificationError("The method-level step-up operation did not challenge the basic-ACR token")

        print("Starting gold-ACR step-up authentication.", flush=True)
        gold_token, gold_claims, enrolled_secret = authorization_code(
            opener,
            args.keycloak_url,
            args.username,
            password,
            "gold",
            max_age=300,
            configured_secret=secret,
        )
        if gold_claims.get("acr") != "gold" or not isinstance(gold_claims.get("auth_time"), int):
            raise VerificationError("The step-up token lacks the expected gold ACR or auth_time")
        status, _challenge = protected_request(opener, args.app_url, gold_token)
        if status != 200:
            raise VerificationError("The fresh gold-ACR token was not accepted by the protected API")
        manual_status, _challenge = protected_request(
            opener, args.app_url, gold_token, "/api/protected/manual-step-up/check"
        )
        if manual_status != 200:
            raise VerificationError("The fresh gold-ACR token was not accepted by the manually protected resource")
        method_status, _challenge = protected_request(
            opener, args.app_url, gold_token, "/api/protected/method-step-up/check"
        )
        if method_status != 200:
            raise VerificationError("The fresh gold-ACR token was not accepted by the method-level operation")

        if enrolled_secret:
            print("TOTP was enrolled or confirmed for the local step-up user.")
        print(
            "Verified: risk-gated, route-level, and method-level resources challenged basic ACR; "
            "fresh gold ACR was accepted by all three."
        )
    finally:
        callback.shutdown()
        callback.server_close()
        server_thread.join(timeout=2)


if __name__ == "__main__":
    try:
        run()
    except VerificationError as error:
        raise SystemExit("Step-up verification failed: {}".format(error)) from None