"""Verify each named endpoint's request using a captured urllib transport."""

import json
import tempfile
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import OpenerDirector
from unittest.mock import patch

from airsoft_defense_connector import ApiError, Client, TransportError
from test_client import FixtureResponse

# Payload fixtures verify encoding. The API validates endpoint-specific fields.
ENDPOINTS = (
    ("legal_versions", "GET", "/legal/versions", [], None, None, True),
    ("terms_of_service", "GET", "/legal/terms", [], None, None, True),
    ("privacy_policy", "GET", "/legal/privacy", [], None, None, True),
    ("accept_legal_documents", "POST", "/legal/accept", [], None, None, True),
    ("list_audits", "GET", "/audits", [{"page": 2}], None, "page=2", True),
    ("list_roles", "GET", "/roles", [{"page": 2}], None, "page=2", True),
    ("get_role", "GET", "/roles/550e8400-e29b-41d4-a716-446655440000", ["550e8400-e29b-41d4-a716-446655440000"], None, None, True),
    ("update_role", "PUT", "/roles/550e8400-e29b-41d4-a716-446655440000", ["550e8400-e29b-41d4-a716-446655440000", {"note": "fixture"}], {"note": "fixture"}, None, True),
    ("assign_role", "POST", "/roles/assign/550e8400-e29b-41d4-a716-446655440000/550e8400-e29b-41d4-a716-446655440000", ["550e8400-e29b-41d4-a716-446655440000", "550e8400-e29b-41d4-a716-446655440000"], None, None, True),
    ("replace_user_roles", "POST", "/roles/assign/550e8400-e29b-41d4-a716-446655440000", ["550e8400-e29b-41d4-a716-446655440000", ["Player"]], {"roles": ["Player"]}, None, True),
    ("create_site", "POST", "/sites", [{"note": "fixture"}], {"note": "fixture"}, None, True),
    ("site_count", "GET", "/sites/count", [], None, None, True),
    ("update_site", "PUT", "/sites/550e8400-e29b-41d4-a716-446655440000", ["550e8400-e29b-41d4-a716-446655440000", {"note": "fixture"}], {"note": "fixture"}, None, True),
    ("upload_site_photo", "POST", "/sites/550e8400-e29b-41d4-a716-446655440000/photo", ["550e8400-e29b-41d4-a716-446655440000", "@photo"], None, "multipart", True),
    ("attach_user_to_site", "POST", "/sites/550e8400-e29b-41d4-a716-446655440000/attach-user/550e8400-e29b-41d4-a716-446655440000", ["550e8400-e29b-41d4-a716-446655440000", "550e8400-e29b-41d4-a716-446655440000"], None, None, True),
    ("remove_user_from_site", "POST", "/sites/550e8400-e29b-41d4-a716-446655440000/remove-user/550e8400-e29b-41d4-a716-446655440000", ["550e8400-e29b-41d4-a716-446655440000", "550e8400-e29b-41d4-a716-446655440000"], None, None, True),
    ("site_history", "GET", "/sites/550e8400-e29b-41d4-a716-446655440000/history", ["550e8400-e29b-41d4-a716-446655440000", {"page": 2}], None, "page=2", True),
    ("create_store", "POST", "/stores", [{"note": "fixture"}], {"note": "fixture"}, None, True),
    ("store_count", "GET", "/stores/count", [], None, None, True),
    ("upload_store_photo", "POST", "/stores/550e8400-e29b-41d4-a716-446655440000/photo", ["550e8400-e29b-41d4-a716-446655440000", "@photo"], None, "multipart", True),
    ("attach_user_to_store", "POST", "/stores/550e8400-e29b-41d4-a716-446655440000/attach-user/550e8400-e29b-41d4-a716-446655440000", ["550e8400-e29b-41d4-a716-446655440000", "550e8400-e29b-41d4-a716-446655440000"], None, None, True),
    ("remove_user_from_store", "POST", "/stores/550e8400-e29b-41d4-a716-446655440000/remove-user/550e8400-e29b-41d4-a716-446655440000", ["550e8400-e29b-41d4-a716-446655440000", "550e8400-e29b-41d4-a716-446655440000"], None, None, True),
    ("get_user", "GET", "/users/550e8400-e29b-41d4-a716-446655440000", ["550e8400-e29b-41d4-a716-446655440000"], None, None, True),
    ("change_password", "POST", "/users/password", ["old", "new"], {"old_password": "old", "password": "new", "password_confirmation": "new"}, None, True),
    ("game_count", "GET", "/games/count", [], None, None, True),
    ("issue_penalty_point", "POST", "/penalty-points", [{"note": "fixture"}], {"note": "fixture"}, None, True),
    ("update_penalty_point", "PUT", "/penalty-points/550e8400-e29b-41d4-a716-446655440000", ["550e8400-e29b-41d4-a716-446655440000", {"note": "fixture"}], {"note": "fixture"}, None, True),
    ("revoke_penalty_point", "POST", "/penalty-points/550e8400-e29b-41d4-a716-446655440000/revoke", ["550e8400-e29b-41d4-a716-446655440000"], None, None, True),
    ("reinstate_penalty_point", "POST", "/penalty-points/550e8400-e29b-41d4-a716-446655440000/reinstate", ["550e8400-e29b-41d4-a716-446655440000"], None, None, True),
    ("list_penalty_point_types", "GET", "/penalty-point-types", [], None, None, True),
    ("get_metrics", "GET", "/metrics", ["player_count"], None, "metric=player_count", True),
    ("has_active_payment", "GET", "/payments/active/550e8400-e29b-41d4-a716-446655440000", ["550e8400-e29b-41d4-a716-446655440000"], None, None, True),
    ("get_payment_amount", "GET", "/payments/amount", [], None, None, True),
    ("process_payment", "POST", "/payments/process", [{"note": "fixture"}], {"note": "fixture"}, None, True),
    ("get_payment_status", "GET", "/payments/status/550e8400-e29b-41d4-a716-446655440000", ["550e8400-e29b-41d4-a716-446655440000"], None, None, True),
    ("mark_payment_failed", "POST", "/payments/failed/550e8400-e29b-41d4-a716-446655440000", ["550e8400-e29b-41d4-a716-446655440000", "declined"], {"error": "declined"}, None, True),
    ("create_player", "POST", "/players", [{"note": "fixture"}], {"note": "fixture"}, None, True),
    ("player_count", "GET", "/players/count", [], None, None, True),
    ("search_player", "POST", "/players/search", [{"note": "fixture"}], {"note": "fixture"}, None, True),
    ("search_players", "POST", "/players/search-list", [{"note": "fixture"}], {"note": "fixture"}, None, True),
    ("get_player", "GET", "/players/550e8400-e29b-41d4-a716-446655440000", ["550e8400-e29b-41d4-a716-446655440000"], None, None, True),
    ("update_player", "PUT", "/players/550e8400-e29b-41d4-a716-446655440000", ["550e8400-e29b-41d4-a716-446655440000", {"note": "fixture"}], {"note": "fixture"}, None, True),
    ("validate_player", "POST", "/players/550e8400-e29b-41d4-a716-446655440000/validate", ["550e8400-e29b-41d4-a716-446655440000", {"name": True}], {"verified": {"name": True}}, None, True),
    ("site_sponsored_renewal", "POST", "/players/550e8400-e29b-41d4-a716-446655440000/site-sponsored-renewal", ["550e8400-e29b-41d4-a716-446655440000", "550e8400-e29b-41d4-a716-446655440000"], {"site_id": "550e8400-e29b-41d4-a716-446655440000"}, None, True),
    ("upload_player_photo", "POST", "/players/550e8400-e29b-41d4-a716-446655440000/photo", ["550e8400-e29b-41d4-a716-446655440000", "@photo"], None, "multipart", True),
    ("list_police_holds", "GET", "/police-holds/550e8400-e29b-41d4-a716-446655440000", ["550e8400-e29b-41d4-a716-446655440000"], None, None, True),
    ("create_police_hold", "POST", "/police-holds", [{"note": "fixture"}], {"note": "fixture"}, None, True),
    ("update_police_hold", "PUT", "/police-holds/550e8400-e29b-41d4-a716-446655440000", ["550e8400-e29b-41d4-a716-446655440000", {"note": "fixture"}], {"note": "fixture"}, None, True),
    ("delete_police_hold", "DELETE", "/police-holds/550e8400-e29b-41d4-a716-446655440000", ["550e8400-e29b-41d4-a716-446655440000"], None, None, True),
    ("lift_police_hold", "POST", "/police-holds/550e8400-e29b-41d4-a716-446655440000/lift", ["550e8400-e29b-41d4-a716-446655440000"], None, None, True),
    ("generate_lookup_otp", "POST", "/player-lookup/otp", [], None, None, True),
    ("request_player_lookup_access", "POST", "/player-lookup/request", ["00ab12cd34ef5"], {"member_id": "00ab12cd34ef5"}, None, True),
    ("list_pending_lookup_requests", "GET", "/player-lookup/pending", [], None, None, True),
    ("get_player_lookup_status", "GET", "/player-lookup/550e8400-e29b-41d4-a716-446655440000/status", ["550e8400-e29b-41d4-a716-446655440000"], None, None, True),
    ("decide_player_lookup_request", "POST", "/player-lookup/550e8400-e29b-41d4-a716-446655440000/decision", ["550e8400-e29b-41d4-a716-446655440000", "approve"], {"decision": "approve"}, None, True),
    ("signal_player_lookup_requester_away", "POST", "/player-lookup/550e8400-e29b-41d4-a716-446655440000/signal-away", ["550e8400-e29b-41d4-a716-446655440000"], None, None, True),
    ("get_profile", "GET", "/profile", [], None, None, True),
    ("update_profile", "PUT", "/profile", [{"note": "fixture"}], {"note": "fixture"}, None, True),
    ("search_uri", "POST", "/uri/search", ["A1B2"], {"lookup_code": "A1B2"}, None, True),
    ("start_store_connection", "POST", "/integrations/store/connections", ["install", "https://shop.example/callback", "challenge"], {"installation_id": "install", "redirect_uri": "https://shop.example/callback", "code_challenge": "challenge"}, None, False),
    ("redeem_store_connection", "POST", "/integrations/store/connections/550e8400-e29b-41d4-a716-446655440000/redeem", ["550e8400-e29b-41d4-a716-446655440000", "verifier", "proof"], {"code_verifier": "verifier", "approval_proof": "proof"}, None, False),
    ("list_oauth_clients", "GET", "/oauth/clients", [{"page": 2}], None, "page=2", True),
    ("get_oauth_client", "GET", "/oauth/clients/550e8400-e29b-41d4-a716-446655440000", ["550e8400-e29b-41d4-a716-446655440000"], None, None, True),
    ("update_oauth_client", "PUT", "/oauth/clients/550e8400-e29b-41d4-a716-446655440000", ["550e8400-e29b-41d4-a716-446655440000", {"note": "fixture"}], {"note": "fixture"}, None, True),
    ("revoke_oauth_client", "DELETE", "/oauth/clients/550e8400-e29b-41d4-a716-446655440000", ["550e8400-e29b-41d4-a716-446655440000"], None, None, True),
    ("get_available_oauth_scopes", "GET", "/oauth/available-scopes", [], None, None, True),
)


class EndpointTests(unittest.TestCase):
    """Check verbs, paths, authentication and body modes without a network."""

    def test_named_endpoints(self) -> None:
        """Capture HTTP requests for the named methods added to the SDK."""
        requests = []

        def capture(request, **_options):
            requests.append(request)
            return FixtureResponse(b'{"ok":true}')

        client = Client(token="fixture-token", base_url="https://app.example.test/api")
        with tempfile.TemporaryDirectory() as directory:
            photo = Path(directory) / "fixture.png"
            photo.write_bytes(b"fixture")
            with patch.object(OpenerDirector, "open", side_effect=capture):
                for name, verb, path, args, payload, encoding, bearer in ENDPOINTS:
                    with self.subTest(name=name):
                        args = [photo if arg == "@photo" else arg for arg in args]
                        self.assertEqual(getattr(client, name)(*args), {"ok": True})
                        request = requests[-1]
                        parsed = urlsplit(request.full_url)
                        self.assertEqual(request.get_method(), verb)
                        self.assertEqual(parsed.path, "/api" + path)
                        self.assertEqual(parsed.query, encoding if encoding not in (None, "multipart") else "")
                        expected_token = "Bearer fixture-token" if bearer else None
                        self.assertEqual(request.get_header("Authorization"), expected_token)
                        if encoding == "multipart":
                            self.assertIn("multipart/form-data; boundary=", request.get_header("Content-type"))
                            self.assertIn(b'name="photo"; filename="fixture.png"', request.data)
                            self.assertIn(b"\r\nfixture\r\n", request.data)
                        elif payload is not None:
                            self.assertEqual(json.loads(request.data), payload)
                        else:
                            self.assertIsNone(request.data)

    def test_disabled_directory_errors(self) -> None:
        """Preserve the API error and make just one request per listing call."""
        client = Client(token="fixture-token", base_url="https://app.example.test/api")
        for method, path, required_message in (
            (client.list_users, "/users", "User ID is required."),
            (client.list_players, "/players", "Member ID is required."),
        ):
            for status in (400, 401, 403, 404, 429, 500):
                with self.subTest(path=path, status=status):
                    message = required_message if status == 400 else f"Fixture HTTP {status}"
                    url = "https://app.example.test/api" + path + "?page=2"
                    body = FixtureResponse(json.dumps({"message": message}).encode(), status)
                    fixture = HTTPError(url, status, message, body.headers, body)
                    with patch.object(OpenerDirector, "open", side_effect=fixture) as opener:
                        with self.assertRaises(ApiError) as result:
                            method({"page": 2})
                        opener.assert_called_once()
                        self.assertEqual(opener.call_args.args[0].full_url, url)
                    self.assertEqual(result.exception.status_code, status)
                    self.assertEqual(result.exception.response, {"message": message})

    def test_invalid_route_id(self) -> None:
        """Reject a route segment that could address a different API resource."""
        with self.assertRaises(ValueError):
            Client().get_player("../admin")

    def test_status_by_member_id(self) -> None:
        """Send the membership string in JSON and the returned UUID in the path."""
        member_id = "00ab12cd34ef5"
        player_id = "550e8400-e29b-41d4-a716-446655440000"
        members = [{"id": player_id, "member_id": member_id}]
        paths = []

        def capture(request, **_options):
            path = urlsplit(request.full_url).path
            paths.append(path)
            if path.endswith("/search-list"):
                self.assertEqual(request.get_method(), "POST")
                self.assertEqual(json.loads(request.data), {"member_id": member_id})
                return FixtureResponse(json.dumps({"members": members}).encode())
            return FixtureResponse(b'{"valid":false}')

        client = Client()
        with patch.object(OpenerDirector, "open", side_effect=capture):
            self.assertEqual(client.player_status_by_member_id(member_id), {"valid": False})
            self.assertEqual(paths, ["/api/players/search-list", f"/api/players/{player_id}/status"])
            members.clear()
            self.assertIsNone(client.player_status_by_member_id(member_id))
            members.extend([{"id": player_id}, {"id": player_id}])
            with self.assertRaisesRegex(TransportError, "matched more than one"):
                client.player_status_by_member_id(member_id)
        self.assertEqual(sum(path.endswith("/status") for path in paths), 1)

