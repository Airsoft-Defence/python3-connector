"""Test production and demo API selection without a network connection."""

import io
import os
import unittest
import urllib.parse
import urllib.request
from contextlib import chdir
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from airsoft_defense_connector import Client


class Response(io.BytesIO):
    """Provide the fields the SDK reads from a successful request."""

    status = 200
    headers = {}


class EnvironmentTests(unittest.TestCase):
    """Check constructor precedence and consistent OAuth and API hosts."""

    def test_environment_selection(self) -> None:
        """Use one host for the authorization URL, token calls, and sign-in."""
        urls = []

        def serve(request: urllib.request.Request, **_options) -> Response:
            """Capture the effective URL and return a successful stub."""
            urls.append(request.full_url)
            return Response(b'{"message":"ok"}')

        with (
            TemporaryDirectory() as folder,
            chdir(folder),
            patch.object(urllib.request.OpenerDirector, "open", side_effect=serve),
            patch.dict(os.environ, {"AIRSOFT_DEFENCE_ENV": ""}),
        ):
            Client().ping()
            self.assertEqual(urls[-1], "https://airsoft-defence.co.uk/api/ping")

            os.environ["AIRSOFT_DEFENCE_ENV"] = "demo"
            demo = Client()
            url = demo.authorization_url("client", "https://app.example.test/callback", "state")
            self.assertEqual(urllib.parse.urlsplit(url).hostname, "demo.airsoft-defence.co.uk")
            demo.client_credentials("client", "fixture-secret")
            self.assertEqual(urls[-1], "https://demo.airsoft-defence.co.uk/api/oauth/token")
            demo.login("fixture@example.test", "fixture-password")
            self.assertEqual(urls[-1], "https://demo.airsoft-defence.co.uk/api/login")

            Client(environment="production").ping()
            self.assertEqual(urls[-1], "https://airsoft-defence.co.uk/api/ping")
            os.environ["AIRSOFT_DEFENCE_ENV"] = "invalid"
            demo.with_token("fixture-token").session_check()
            self.assertEqual(urls[-1], "https://demo.airsoft-defence.co.uk/api/session-check")
            Client(base_url="http://127.0.0.1:8080/api").ping()
            self.assertEqual(urls[-1], "http://127.0.0.1:8080/api/ping")
            with self.assertRaises(ValueError):
                Client()

    def test_toml_config_and_overrides(self) -> None:
        """Load the local config when neither an explicit option nor an env var is set."""
        with (
            TemporaryDirectory() as folder,
            chdir(folder),
            patch.dict(os.environ, {"AIRSOFT_DEFENCE_ENV": ""}),
        ):
            settings = Path("airsoft_defence.toml")
            settings.write_text('environment = "demo"\n', encoding="utf-8")

            def authorization_host(client: Client) -> str | None:
                """Read the chosen host without making a network request."""
                url = client.authorization_url("client", "https://app.example.test/callback", "state")
                return urllib.parse.urlsplit(url).hostname

            self.assertEqual(authorization_host(Client()), "demo.airsoft-defence.co.uk")
            os.environ["AIRSOFT_DEFENCE_ENV"] = "production"
            self.assertEqual(authorization_host(Client()), "airsoft-defence.co.uk")
            self.assertEqual(authorization_host(Client(environment="demo")), "demo.airsoft-defence.co.uk")
            del os.environ["AIRSOFT_DEFENCE_ENV"]
            settings.write_text('environment = "typo"\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                Client()
