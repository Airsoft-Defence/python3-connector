"""Exercise SDK methods and CLI examples with standard-library HTTP fixtures."""

import contextlib
import email.message
import io
import json
import os
import runpy
import sys
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from unittest.mock import patch

from airsoft_defense_connector import ApiError, Client, TransportError

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
BASE_URL = "http://127.0.0.1:8080/api"


class FixtureResponse(io.BytesIO):
    """Represent the parts of a urllib response read by the SDK."""

    def __init__(
        self, body: bytes, status: int = 200, headers: dict[str, str] | None = None
    ) -> None:
        """Allow callers to configure an HTTP status and response headers."""
        super().__init__(body)
        self.status = status
        self.headers = email.message.Message()
        for key, value in (headers or {}).items():
            self.headers[key] = value


class ClientTests(unittest.TestCase):
    """Check OAuth, request handling, and documented CLI behavior."""

    def setUp(self) -> None:
        """Replace urllib's network entry point and capture the actual requests."""
        self.requests = []
        self.client = Client(base_url=BASE_URL)
        self.enterContext(patch.object(urllib.request.OpenerDirector, "open", self.serve))

    def serve(self, request: urllib.request.Request, **_options) -> FixtureResponse:
        """Serve deterministic API bodies and exercise urllib's HTTP error shape."""
        self.requests.append(request)
        path = urllib.parse.urlsplit(request.full_url).path
        authorization = request.get_header("Authorization")
        if path == "/api/oauth/token":
            fields = urllib.parse.parse_qs(request.data.decode())
            self.assertIsNone(authorization)
            self.assertEqual(fields["client_id"], ["fixture-client"])
            self.assertEqual(fields["client_secret"], ["fixture-secret"])
            scope = fields.get("scope", ["user"])[0]
            return FixtureResponse(
                json.dumps(
                    {"access_token": f"fixture-{scope}", "refresh_token": "fixture-next"}
                ).encode()
            )
        if path == "/api/stores":
            self.assertEqual(authorization, "Bearer fixture-store:list")
            return FixtureResponse(b'[{"name":"Example Store"}]')
        if path == "/api/players/123/status":
            self.assertEqual(authorization, "Bearer fixture-user:limited")
            return FixtureResponse(b'{"valid":false}')
        if path == "/api/empty":
            return FixtureResponse(b"", 204)
        if path == "/api/invalid":
            return FixtureResponse(b"<p>not JSON</p>")
        if path == "/api/limit":
            details = FixtureResponse(b'{"message":"Limited"}', headers={"Retry-After": "5"})
            raise urllib.error.HTTPError(
                request.full_url, 429, "Limited", details.headers, details
            )
        if path == "/api/redirect":
            details = FixtureResponse(b"", headers={"Location": "/api/ping"})
            redirect_handler = self.client._opener.handlers
            self.assertTrue(
                any(
                    isinstance(handler, urllib.request.HTTPRedirectHandler)
                    and handler.redirect_request(request, None, 302, "Moved", None, "") is None
                    for handler in redirect_handler
                )
            )
            raise urllib.error.HTTPError(
                request.full_url, 302, "Moved", details.headers, details
            )
        return FixtureResponse(b'{"message":"ok"}')

    def test_login_and_registration(self) -> None:
        """Send API login credentials anonymously and register with the owner token."""
        owner = self.client.with_token("fixture-login")
        owner.login("fixture@example.test", "fixture-password")
        self.assertIsNone(self.requests[-1].get_header("Authorization"))
        self.assertEqual(
            json.loads(self.requests[-1].data),
            {"email": "fixture@example.test", "password": "fixture-password"},
        )

        owner.verify_two_factor("fixture-temp", "012345")
        self.assertEqual(
            json.loads(self.requests[-1].data), {"temp_token": "fixture-temp", "code": "012345"}
        )
        owner.recover_two_factor("fixture-temp", "fixture-recovery")
        self.assertEqual(json.loads(self.requests[-1].data)["recovery_code"], "fixture-recovery")

        with self.assertRaises(ValueError):
            self.client.register_oauth_client("Demo", "https://app.example.test/callback")
        owner.register_oauth_client("Demo", "https://app.example.test/callback", "Fixture")
        request = self.requests[-1]
        self.assertEqual(request.get_header("Authorization"), "Bearer fixture-login")
        self.assertEqual(urllib.parse.urlsplit(request.full_url).path, "/api/oauth/clients")
        self.assertEqual(json.loads(request.data)["description"], "Fixture")

    def test_code_exchange_and_refresh(self) -> None:
        """Match the RFC 7636 challenge vector and use the correct OAuth grant fields."""
        callback_url = "https://app.example.test/callback"
        verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        url = self.client.authorization_url("fixture-client", callback_url, "state", "store:list", verifier)
        parsed = urllib.parse.urlsplit(url)
        self.assertEqual(parsed.path, "/oauth/authorize")
        fields = urllib.parse.parse_qs(parsed.query)
        self.assertEqual(fields["code_challenge_method"], ["S256"])
        self.assertEqual(fields["code_challenge"], ["E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"])
        self.assertNotIn("code_verifier", fields)

        self.client.exchange_authorization_code(
            "fixture-client", "fixture-secret", callback_url, "fixture-code", verifier
        )
        request = self.requests[-1]
        self.assertEqual(request.get_header("Content-type"), "application/x-www-form-urlencoded")
        self.assertEqual(urllib.parse.parse_qs(request.data.decode())["code_verifier"], [verifier])
        self.client.refresh_oauth_token("fixture-client", "fixture-secret", "fixture-refresh")
        self.assertEqual(
            urllib.parse.parse_qs(self.requests[-1].data.decode())["refresh_token"],
            ["fixture-refresh"],
        )

    def test_api_errors_and_paths(self) -> None:
        """Classify failures and avoid following redirects or malformed URLs."""
        with self.assertRaises(ValueError):
            Client(base_url="http://app.example.test/api")
        with self.assertRaises(ValueError):
            self.client.request("GET", "/site/../player")
        with self.assertRaises(ValueError):
            self.client.player_status("123\n")
        with self.assertRaises(ApiError) as limited:
            self.client.request("GET", "/limit")
        self.assertEqual(limited.exception.status_code, 429)
        self.assertEqual(limited.exception.retry_after, "5")
        self.assertEqual(limited.exception.response, {"message": "Limited"})
        with self.assertRaises(ApiError) as redirect:
            self.client.request("GET", "/redirect")
        self.assertEqual(redirect.exception.status_code, 302)
        with self.assertRaises(TransportError):
            self.client.request("GET", "/invalid")
        self.assertIsNone(self.client.request("DELETE", "/empty"))

    def test_resources_and_queries(self) -> None:
        """Preserve IDs and encode query parameters using the expected names."""
        self.client.list_games(2, 15)
        self.assertTrue(self.requests[-1].full_url.endswith("/games?page=2&per_page=15"))
        self.client.check_in_player(12, 34)
        self.assertTrue(self.requests[-1].full_url.endswith("/games/checkin/12/34"))
        self.assertEqual(self.requests[-1].get_method(), "POST")
        self.client.request("GET", "/players", query={"id": [1, 2], "search": "A & B"})
        query = urllib.parse.urlsplit(self.requests[-1].full_url).query
        self.assertEqual(urllib.parse.parse_qs(query), {"id": ["1", "2"], "search": ["A & B"]})

    def test_check_in_optional_body(self) -> None:
        """Forward dates, GPS readings, and failure statuses without changing them."""
        for call, path in (
            (lambda: self.client.check_in_player(12, 34), "/api/games/checkin/12/34"),
            (lambda: self.client.self_check_in(12), "/api/games/self-checkin/12"),
        ):
            call()
            self.assertEqual(urllib.parse.urlsplit(self.requests[-1].full_url).path, path)
            self.assertIsNone(self.requests[-1].data)

        self.client.check_in_player(12, 34, {"play_date": "2025-11-08"})
        self.assertEqual(self.requests[-1].get_header("Content-type"), "application/json")
        self.assertEqual(json.loads(self.requests[-1].data), {"play_date": "2025-11-08"})
        for data in (
            {"play_date": "2025-11-08", "location": {"latitude": 0, "longitude": -0.12, "accuracy": 18}},
            {"location": {"status": "permission_denied"}},
            {"location": {"status": "unavailable"}},
            {"location": None},
            {"location": {}},
            {},
        ):
            with self.subTest(data=data):
                self.client.self_check_in(12, data)
                self.assertEqual(urllib.parse.urlsplit(self.requests[-1].full_url).path, "/api/games/self-checkin/12")
                self.assertEqual(self.requests[-1].get_header("Content-type"), "application/json")
                self.assertEqual(json.loads(self.requests[-1].data), data)

    def test_cli_examples(self) -> None:
        """Run OAuth, store and defence status scripts with the mocked transport."""
        cases = [
            ("oauth.py", [], "OAuth connection successful. An access token was issued."),
            ("list_stores.py", [], [{"name": "Example Store"}]),
            ("player_defence_status.py", ["123"], {"player_id": "123", "valid": False}),
        ]
        environment = {
            "AIRSOFT_DEFENCE_API_BASE_URL": BASE_URL,
            "AIRSOFT_DEFENCE_CLIENT_ID": "fixture-client",
            "AIRSOFT_DEFENCE_CLIENT_SECRET": "fixture-secret",
            "AIRSOFT_DEFENCE_SCOPE": "",
        }
        with patch.dict(os.environ, environment), patch.object(sys, "path", [str(EXAMPLES), *sys.path]):
            for filename, arguments, expected in cases:
                with self.subTest(filename=filename):
                    script = EXAMPLES / filename
                    output = io.StringIO()
                    with patch.object(sys, "argv", [str(script), *arguments]):
                        with contextlib.redirect_stdout(output), self.assertRaises(SystemExit) as result:
                            runpy.run_path(str(script), run_name="__main__")
                    actual = output.getvalue().strip()
                    self.assertEqual(result.exception.code, 0)
                    self.assertEqual(actual if isinstance(expected, str) else json.loads(actual), expected)


if __name__ == "__main__":
    unittest.main()
