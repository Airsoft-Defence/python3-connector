"""Test direct Sanctum sign-in and the optional second-factor challenge."""

import io
import json
import unittest
import urllib.parse
import urllib.request
from unittest.mock import patch

from airsoft_defense_connector import Client, TransportError


class Response(io.BytesIO):
    """Supply the minimal response fields read by the SDK."""

    status = 200
    headers = {}


class SanctumTests(unittest.TestCase):
    """Verify proper handling of both final and temporary credentials."""

    def test_plain_login_and_two_factor(self) -> None:
        """Keep challenge tokens off the wire until the user supplies a second factor."""
        requests = []

        def serve(request: urllib.request.Request, **_options) -> Response:
            """Capture the login flow and return the appropriate token shape."""
            requests.append(request)
            path = urllib.parse.urlsplit(request.full_url).path
            body = json.loads(request.data) if request.data else {}
            if path == "/api/login":
                if body["email"] == "plain@example.test":
                    result = {"token": "1|plain", "user": {"id": 1}}
                elif body["email"] == "broken@example.test":
                    result = {"requires_2fa": True, "token": "do-not-use"}
                else:
                    result = {"requires_2fa": True, "temp_token": "fixture-challenge"}
            elif path == "/api/two-factor/verify":
                self.assertEqual(body, {"temp_token": "fixture-challenge", "code": "012345"})
                result = {"token": "2|verified"}
            elif path == "/api/two-factor/recovery":
                self.assertEqual(
                    body, {"temp_token": "fixture-challenge", "recovery_code": "one-time-code"}
                )
                result = {"token": "2|recovered"}
            else:
                result = {"authenticated": True}
            return Response(json.dumps(result).encode())

        sdk = Client("previous-token")
        with patch.object(urllib.request.OpenerDirector, "open", side_effect=serve):
            plain = sdk.sanctum_login("plain@example.test", "fixture-password")
            self.assertEqual(plain["status"], "authenticated")
            self.assertEqual(plain["user"], {"id": 1})
            self.assertIsNone(requests[-1].get_header("Authorization"))
            self.assertTrue(plain["client"].session_check()["authenticated"])
            self.assertEqual(requests[-1].get_header("Authorization"), "Bearer 1|plain")

            challenge = sdk.sanctum_login("challenge@example.test", "fixture-password")
            self.assertEqual(
                challenge, {"status": "two_factor_required", "temp_token": "fixture-challenge"}
            )
            verified = sdk.sanctum_verify_two_factor(challenge["temp_token"], "012345")
            self.assertIsNone(requests[-1].get_header("Authorization"))
            verified["client"].session_check()
            self.assertEqual(requests[-1].get_header("Authorization"), "Bearer 2|verified")
            recovered = sdk.sanctum_recover_two_factor(challenge["temp_token"], "one-time-code")
            self.assertEqual(recovered["token"], "2|recovered")
            self.assertIsNone(requests[-1].get_header("Authorization"))

            with self.assertRaises(TransportError):
                sdk.sanctum_login("broken@example.test", "fixture-password")
