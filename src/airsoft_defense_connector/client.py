"""Synchronous JSON and OAuth client built on Python's standard library."""

import base64
import hashlib
import http.client
import json as jsonlib
import math
import mimetypes
import os
import re
import secrets
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Final, Literal, TypedDict

from .errors import ApiError, TransportError

JsonResponse = dict[str, Any] | list[Any] | None
QueryValue = str | int | float | bool
Query = Mapping[str, QueryValue | Sequence[QueryValue] | None]

_BASE_URL: Final = "https://airsoft-defence.co.uk/api"
_DEMO_BASE_URL: Final = "https://demo.airsoft-defence.co.uk/api"
_LOOPBACK: Final = {"localhost", "127.0.0.1", "::1"}
_METHODS: Final = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
_ROUTE = re.compile(r"(?:/[a-zA-Z0-9_-][a-zA-Z0-9._-]*)+")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Leave redirects visible to the caller and keep credentials on the API."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        """Disable automatic redirect handling in urllib."""
        return None


def _record_id(value: int | str) -> str:
    """Validate a positive decimal ID or UUID as a single route segment."""
    pattern = r"(?:[1-9][0-9]*|[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12})"
    if type(value) not in (int, str) or not re.fullmatch(pattern, str(value), re.IGNORECASE):
        raise ValueError("Provide a positive numeric record ID or UUID.")
    return str(value)

def _normalize_base_url(url: str) -> str:
    """Validate a trusted API URL and allow unencrypted HTTP on loopback only."""
    if not isinstance(url, str) or any(char.isspace() for char in url):
        raise ValueError("Provide an absolute API base URL without whitespace.")
    parsed = urllib.parse.urlsplit(url)
    # Accessing port also rejects malformed port values before any request is made.
    _ = parsed.port
    if (
        not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or "?" in url
        or "#" in url
    ):
        raise ValueError("Provide an API base URL without credentials, a query, or a fragment.")
    if parsed.scheme != "https" and not (
        parsed.scheme == "http" and parsed.hostname in _LOOPBACK
    ):
        raise ValueError("Use HTTPS for the API base URL. HTTP is allowed for loopback.")
    return parsed.geturl().rstrip("/")


def _configured_environment() -> str:
    """Read the application's Airsoft Defence settings from its working directory."""
    path = Path("airsoft_defence.toml")
    try:
        with path.open("rb") as config:
            settings = tomllib.load(config)
    except FileNotFoundError:
        return "production"

    environment = settings.get("environment")
    if not isinstance(environment, str):
        raise ValueError("Set environment to production or demo in airsoft_defence.toml.")
    return environment


class SanctumChallenge(TypedDict):
    """Pending second factor. The temporary token is only valid for verification."""

    status: Literal["two_factor_required"]
    temp_token: str


class SanctumSession(TypedDict):
    """Successful sign-in with a final bearer token and authenticated SDK client."""

    status: Literal["authenticated"]
    token: str
    user: dict[str, Any] | None
    client: "Client"


class Client:
    """Call Airsoft Defence as an anonymous or authenticated API client.

    Network calls can raise ApiError for HTTP errors, or TransportError if the
    exchange fails or a successful response is malformed. The SDK does not retry
    requests or refresh tokens automatically.
    """

    BASE_URL: Final = _BASE_URL
    DEMO_BASE_URL: Final = _DEMO_BASE_URL

    def __init__(
        self,
        token: str | None = None,
        *,
        base_url: str | None = None,
        timeout: float = 30.0,
        environment: str | None = None,
    ) -> None:
        """Configure the client and its socket timeout in seconds.

        An explicit base_url overrides environment and AIRSOFT_DEFENCE_ENV.
        Otherwise read airsoft_defence.toml in the working directory when present.
        """
        if base_url is None:
            selected = environment
            if selected is None:
                selected = os.getenv("AIRSOFT_DEFENCE_ENV") or _configured_environment()
            if selected not in ("production", "demo"):
                raise ValueError("Airsoft Defence environment must be production or demo.")
            base_url = _DEMO_BASE_URL if selected == "demo" else _BASE_URL

        self._base_url = _normalize_base_url(base_url)
        if token is not None and (
            not isinstance(token, str) or not re.fullmatch(r"[!-~]+", token)
        ):
            raise ValueError("A bearer token must contain no whitespace or control characters.")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            raise ValueError("The socket timeout must be a positive number.")
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("The socket timeout must be a positive number.")

        self._token = token
        self._timeout = timeout
        self._opener = urllib.request.build_opener(_NoRedirect)

    def with_token(self, token: str) -> "Client":
        """Return a new client with token and the current URL and timeout."""
        return Client(token, base_url=self._base_url, timeout=self._timeout)

    def ping(self) -> JsonResponse:
        """Check connectivity through the public health endpoint."""
        return self._send("GET", "/ping", authenticate=False)

    def login(self, email: str, password: str) -> JsonResponse:
        """Get an API login token or a requires_2fa response with a temp_token."""
        return self._send(
            "POST", "/login", body={"email": email, "password": password}, authenticate=False
        )

    def verify_two_factor(self, temp_token: str, code: str) -> JsonResponse:
        """Exchange a temporary login token and authenticator code for a login token."""
        return self._send(
            "POST",
            "/two-factor/verify",
            body={"temp_token": temp_token, "code": code},
            authenticate=False,
        )

    def recover_two_factor(self, temp_token: str, recovery_code: str) -> JsonResponse:
        """Complete a two-factor challenge using an unused recovery code."""
        return self._send(
            "POST",
            "/two-factor/recovery",
            body={"temp_token": temp_token, "recovery_code": recovery_code},
            authenticate=False,
        )

    def register_oauth_client(
        self, name: str, redirect_uri: str, description: str | None = None
    ) -> JsonResponse:
        """Register a client using the intended owner's API login token.

        Register once per integration. Store the returned data.client_secret
        server-side and reuse the corresponding client ID for later connections.
        """
        if not self._token:
            raise ValueError("OAuth client registration requires an Airsoft Defence API login token.")
        payload = {"name": name, "redirect_uri": redirect_uri}
        if description is not None:
            payload["description"] = description
        return self.request("POST", "/oauth/clients", json=payload)

    def client_credentials(
        self, client_id: str, client_secret: str, scope: str | None = None
    ) -> JsonResponse:
        """Get an access token for server-to-server calls using space-separated scopes."""
        return self._send(
            "POST",
            "/oauth/token",
            form={
                "grant_type": "client_credentials",
                "client_id": client_id,
                "client_secret": client_secret,
                "scope": scope,
            },
            authenticate=False,
        )

    def authorization_url(
        self,
        client_id: str,
        redirect_uri: str,
        state: str,
        scope: str | None = None,
        code_verifier: str | None = None,
    ) -> str:
        """Build the browser consent URL with optional S256 PKCE.

        Save state and code_verifier in the user's server-side session for this
        attempt. Use the exact registered callback URL in both OAuth steps.
        """
        if not isinstance(state, str) or not state:
            raise ValueError("Provide a non-empty OAuth state value.")
        fields = {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "state": state,
        }
        if scope is not None:
            fields["scope"] = scope
        if code_verifier is not None:
            if not isinstance(code_verifier, str) or not re.fullmatch(
                r"[a-zA-Z0-9._~-]{43,128}", code_verifier
            ):
                raise ValueError("Provide a valid OAuth PKCE verifier.")
            digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
            fields["code_challenge"] = base64.urlsafe_b64encode(digest).decode().rstrip("=")
            fields["code_challenge_method"] = "S256"

        web_base = self._base_url.removesuffix("/api")
        return f"{web_base}/oauth/authorize?{urllib.parse.urlencode(fields)}"

    def exchange_authorization_code(
        self,
        client_id: str,
        client_secret: str,
        redirect_uri: str,
        code: str,
        code_verifier: str | None = None,
    ) -> JsonResponse:
        """Exchange a callback code after the caller verifies the one-time OAuth state."""
        return self._send(
            "POST",
            "/oauth/token",
            form={
                "grant_type": "authorization_code",
                "client_id": client_id,
                "client_secret": client_secret,
                "redirect_uri": redirect_uri,
                "code": code,
                "code_verifier": code_verifier,
            },
            authenticate=False,
        )

    def refresh_oauth_token(
        self, client_id: str, client_secret: str, refresh_token: str
    ) -> JsonResponse:
        """Renew OAuth access and return any replacement refresh token."""
        return self._send(
            "POST",
            "/oauth/token",
            form={
                "grant_type": "refresh_token",
                "client_id": client_id,
                "client_secret": client_secret,
                "refresh_token": refresh_token,
            },
            authenticate=False,
        )

    def sanctum_login(self, email: str, password: str) -> SanctumSession | SanctumChallenge:
        """Return an authenticated Sanctum session or a pending two-factor challenge."""
        response = self.login(email, password)
        if isinstance(response, dict) and response.get("requires_2fa") is True:
            temp_token = response.get("temp_token")
            if isinstance(temp_token, str) and re.fullmatch(r"[!-~]+", temp_token):
                return {"status": "two_factor_required", "temp_token": temp_token}
            raise TransportError("Airsoft Defence returned an invalid two-factor challenge.")
        return self._sanctum_session(response)

    def sanctum_verify_two_factor(self, temp_token: str, code: str) -> SanctumSession:
        """Complete a challenge with a six-digit authenticator code supplied as text."""
        return self._sanctum_session(self.verify_two_factor(temp_token, code))

    def sanctum_recover_two_factor(self, temp_token: str, recovery_code: str) -> SanctumSession:
        """Complete a challenge and consume an unused account recovery code."""
        return self._sanctum_session(self.recover_two_factor(temp_token, recovery_code))

    def _sanctum_session(self, response: JsonResponse) -> SanctumSession:
        """Validate the final bearer credential before returning an authenticated client."""
        if not isinstance(response, dict) or response.get("requires_2fa") is True:
            raise TransportError("Airsoft Defence did not return a final Sanctum sign-in response.")
        token = response.get("token")
        if not isinstance(token, str) or not re.fullmatch(r"[!-~]+", token):
            raise TransportError("Airsoft Defence did not return a valid Sanctum bearer token.")
        user = response.get("user")
        return {
            "status": "authenticated",
            "token": token,
            "user": user if isinstance(user, dict) else None,
            "client": self.with_token(token),
        }

    def session_check(self) -> JsonResponse:
        """Read the authenticated API session state."""
        return self.request("GET", "/session-check")

    def current_user(self) -> JsonResponse:
        """Read the user represented by the attached token."""
        return self.request("GET", "/user")

    def user_details(self) -> JsonResponse:
        """Read the API details visible for the signed-in user."""
        return self.request("GET", "/users/details")

    def list_sites(self, query: Query | None = None) -> JsonResponse:
        """List sites visible to the account, with optional documented filters."""
        return self.request("GET", "/sites", query=query)

    def get_site(self, site_id: int | str) -> JsonResponse:
        """Read a site by record ID."""
        return self.request("GET", f"/sites/{_record_id(site_id)}")

    def list_stores(self, query: Query | None = None) -> JsonResponse:
        """List stores visible to the account, with optional documented filters."""
        return self.request("GET", "/stores", query=query)

    def get_store(self, store_id: int | str) -> JsonResponse:
        """Read a store by record ID."""
        return self.request("GET", f"/stores/{_record_id(store_id)}")

    def list_games(self, page: int = 1, per_page: int = 25) -> JsonResponse:
        """Read a page of games visible to the account."""
        return self.request("GET", "/games", query={"page": page, "per_page": per_page})

    def get_game(self, game_id: int | str) -> JsonResponse:
        """Read a game by record ID."""
        return self.request("GET", f"/games/{_record_id(game_id)}")

    def player_status(self, player_id: int | str) -> JsonResponse:
        """Read the API defence status of a player the account is allowed to check."""
        return self.request("GET", f"/players/{_record_id(player_id)}/status")

    def check_in_player(
        self, site_id: int | str, user_id: int | str, data: dict[str, Any] | None = None
    ) -> JsonResponse:
        """Record an attendee's check-in, optionally supplying play_date in YYYY-MM-DD format."""
        return self.request(
            "POST", f"/games/checkin/{_record_id(site_id)}/{_record_id(user_id)}", json=data
        )

    def self_check_in(self, site_id: int | str, data: dict[str, Any] | None = None) -> JsonResponse:
        """Record the authenticated user's check-in with optional play_date and location."""
        return self.request("POST", f"/games/self-checkin/{_record_id(site_id)}", json=data)

    def legal_versions(self) -> JsonResponse:
        """Read the current legal document versions."""
        return self.request("GET", "/legal/versions")

    def terms_of_service(self) -> JsonResponse:
        """Read the current terms of service."""
        return self.request("GET", "/legal/terms")

    def privacy_policy(self) -> JsonResponse:
        """Read the current privacy policy."""
        return self.request("GET", "/legal/privacy")

    def accept_legal_documents(self) -> JsonResponse:
        """Record the signed-in user's acceptance of the current terms."""
        return self.request("POST", "/legal/accept")

    def list_audits(self, query: Query | None = None) -> JsonResponse:
        """List audit entries visible to the authenticated account."""
        return self.request("GET", "/audits", query=query)

    def list_roles(self, query: Query | None = None) -> JsonResponse:
        """List roles available to the authenticated account."""
        return self.request("GET", "/roles", query=query)

    def get_role(self, role_id: int | str) -> JsonResponse:
        """Read one role."""
        return self.request("GET", f"/roles/{_record_id(role_id)}")

    def update_role(self, role_id: int | str, data: dict[str, Any]) -> JsonResponse:
        """Update a role using the API's role fields."""
        return self.request("PUT", f"/roles/{_record_id(role_id)}", json=data)

    def assign_role(self, user_id: int | str, role_id: int | str) -> JsonResponse:
        """Assign one role to a user."""
        return self.request("POST", f"/roles/assign/{_record_id(user_id)}/{_record_id(role_id)}")

    def replace_user_roles(self, user_id: int | str, roles: list[str]) -> JsonResponse:
        """Replace a user's roles by name."""
        return self.request("POST", f"/roles/assign/{_record_id(user_id)}", json={"roles": roles})

    def create_site(self, data: dict[str, Any]) -> JsonResponse:
        """Create a site using its details and address fields."""
        return self.request("POST", "/sites", json=data)

    def site_count(self) -> JsonResponse:
        """Read the site count visible to the account."""
        return self.request("GET", "/sites/count")

    def update_site(self, site_id: int | str, data: dict[str, Any]) -> JsonResponse:
        """Update a site's details and address fields."""
        return self.request("PUT", f"/sites/{_record_id(site_id)}", json=data)

    def upload_site_photo(self, site_id: int | str, photo: str | Path) -> JsonResponse:
        """Upload a JPEG, PNG or WebP photo for a site."""
        return self._upload_photo(f"/sites/{_record_id(site_id)}/photo", photo)

    def attach_user_to_site(self, site_id: int | str, user_id: int | str) -> JsonResponse:
        """Attach a user to a site."""
        return self.request("POST", f"/sites/{_record_id(site_id)}/attach-user/{_record_id(user_id)}")

    def remove_user_from_site(self, site_id: int | str, user_id: int | str) -> JsonResponse:
        """Remove a user from a site."""
        return self.request("POST", f"/sites/{_record_id(site_id)}/remove-user/{_record_id(user_id)}")

    def site_history(self, site_id: int | str, query: Query | None = None) -> JsonResponse:
        """Read a site's paginated history."""
        return self.request("GET", f"/sites/{_record_id(site_id)}/history", query=query)

    def create_store(self, data: dict[str, Any]) -> JsonResponse:
        """Create a store using its details and address fields."""
        return self.request("POST", "/stores", json=data)

    def store_count(self) -> JsonResponse:
        """Read the store count visible to the account."""
        return self.request("GET", "/stores/count")

    def upload_store_photo(self, store_id: int | str, photo: str | Path) -> JsonResponse:
        """Upload a JPEG, PNG or WebP photo for a store."""
        return self._upload_photo(f"/stores/{_record_id(store_id)}/photo", photo)

    def attach_user_to_store(self, store_id: int | str, user_id: int | str) -> JsonResponse:
        """Attach a user to a store."""
        return self.request("POST", f"/stores/{_record_id(store_id)}/attach-user/{_record_id(user_id)}")

    def remove_user_from_store(self, store_id: int | str, user_id: int | str) -> JsonResponse:
        """Remove a user from a store."""
        return self.request("POST", f"/stores/{_record_id(store_id)}/remove-user/{_record_id(user_id)}")

    def list_users(self, query: Query | None = None) -> JsonResponse:
        """Compatibility wrapper for a disabled bulk route. Use get_user().

        Raises ApiError with HTTP 400 ("User ID is required.") after
        authentication and authorisation.
        """
        return self.request("GET", "/users", query=query)

    def get_user(self, user_id: int | str) -> JsonResponse:
        """Read a user by ID."""
        return self.request("GET", f"/users/{_record_id(user_id)}")

    def change_password(self, old_password: str, password: str) -> JsonResponse:
        """Change the authenticated user's password."""
        return self.request(
            "POST", "/users/password",
            json={"old_password": old_password, "password": password, "password_confirmation": password},
        )

    def game_count(self) -> JsonResponse:
        """Read the game count visible to the account."""
        return self.request("GET", "/games/count")

    def issue_penalty_point(self, data: dict[str, Any]) -> JsonResponse:
        """Issue a penalty point using the game and penalty type IDs."""
        return self.request("POST", "/penalty-points", json=data)

    def update_penalty_point(self, penalty_point_id: int | str, data: dict[str, Any]) -> JsonResponse:
        """Update a penalty point using its editable fields."""
        return self.request("PUT", f"/penalty-points/{_record_id(penalty_point_id)}", json=data)

    def revoke_penalty_point(self, penalty_point_id: int | str) -> JsonResponse:
        """Revoke a penalty point."""
        return self.request("POST", f"/penalty-points/{_record_id(penalty_point_id)}/revoke")

    def reinstate_penalty_point(self, penalty_point_id: int | str) -> JsonResponse:
        """Reinstate a revoked penalty point."""
        return self.request("POST", f"/penalty-points/{_record_id(penalty_point_id)}/reinstate")

    def list_penalty_point_types(self) -> JsonResponse:
        """List the available penalty point types."""
        return self.request("GET", "/penalty-point-types")

    def get_metrics(self, metric: str) -> JsonResponse:
        """Read the history for a metric such as player_count."""
        return self.request("GET", "/metrics", query={"metric": metric})

    def has_active_payment(self, user_id: int | str) -> JsonResponse:
        """Check whether a user has an active membership payment."""
        return self.request("GET", f"/payments/active/{_record_id(user_id)}")

    def get_payment_amount(self) -> JsonResponse:
        """Read the current membership payment amount."""
        return self.request("GET", "/payments/amount")

    def process_payment(self, data: dict[str, Any]) -> JsonResponse:
        """Submit the API's membership payment fields."""
        return self.request("POST", "/payments/process", json=data)

    def get_payment_status(self, payment_id: int | str) -> JsonResponse:
        """Read the status of a payment."""
        return self.request("GET", f"/payments/status/{_record_id(payment_id)}")

    def mark_payment_failed(self, payment_id: int | str, error: str | None = None) -> JsonResponse:
        """Record a payment failure and an optional error code."""
        return self.request(
            "POST", f"/payments/failed/{_record_id(payment_id)}",
            json={} if error is None else {"error": error},
        )

    def list_players(self, query: Query | None = None) -> JsonResponse:
        """Compatibility wrapper for a disabled bulk route. Use get_player().

        Raises ApiError with HTTP 400 ("Member ID is required.") after
        authentication and authorisation.
        """
        return self.request("GET", "/players", query=query)

    def create_player(self, data: dict[str, Any]) -> JsonResponse:
        """Create a player using the API's registration fields."""
        return self.request("POST", "/players", json=data)

    def player_count(self) -> JsonResponse:
        """Read the player count visible to the account."""
        return self.request("GET", "/players/count")

    def search_player(self, data: dict[str, Any]) -> JsonResponse:
        """Search or resolve a player using the account's permitted lookup fields."""
        return self.request("POST", "/players/search", json=data)

    def search_players(self, data: dict[str, Any]) -> JsonResponse:
        """Search by a printed member_id string or a player record id (UUID)."""
        return self.request("POST", "/players/search-list", json=data)

    def player_status_by_member_id(self, member_id: str) -> JsonResponse:
        """Find a player by their printed member ID and check their defence.

        Pass the membership reference as a string, including any leading zeroes.
        Return None when no player matches. Raise TransportError when the match
        is ambiguous or the API response cannot be used.
        """
        if not isinstance(member_id, str):
            raise TypeError("Pass the member ID as a string.")

        lookup = self.search_players({"member_id": member_id})
        members = lookup.get("members") if isinstance(lookup, dict) else None
        if not isinstance(members, list):
            raise TransportError("The API did not return a player list.")
        if not members:
            return None
        if len(members) != 1:
            raise TransportError("The member ID matched more than one player.")

        match = members[0]
        player_id = match.get("id") if isinstance(match, dict) else None
        if type(player_id) not in (str, int):
            raise TransportError("The API did not return a player record ID.")

        status = self.player_status(player_id)
        if not isinstance(status, dict) or not isinstance(status.get("valid"), bool):
            raise TransportError("The API did not return a boolean defence status.")
        return status


    def get_player(self, player_id: int | str) -> JsonResponse:
        """Read one player by ID."""
        return self.request("GET", f"/players/{_record_id(player_id)}")

    def update_player(self, player_id: int | str, data: dict[str, Any]) -> JsonResponse:
        """Update a player using the API's editable fields."""
        return self.request("PUT", f"/players/{_record_id(player_id)}", json=data)

    def validate_player(self, player_id: int | str, verified: dict[str, bool]) -> JsonResponse:
        """Submit the checks that were completed during player validation."""
        return self.request(
            "POST", f"/players/{_record_id(player_id)}/validate",
            json={"verified": verified},
        )

    def site_sponsored_renewal(self, player_id: int | str, site_id: int | str) -> JsonResponse:
        """Renew a player membership under the sponsoring site."""
        return self.request(
            "POST", f"/players/{_record_id(player_id)}/site-sponsored-renewal",
            json={"site_id": site_id},
        )

    def upload_player_photo(self, player_id: int | str, photo: str | Path) -> JsonResponse:
        """Upload a JPEG, PNG or WebP photo for a player."""
        return self._upload_photo(f"/players/{_record_id(player_id)}/photo", photo)

    def list_police_holds(self, player_id: int | str) -> JsonResponse:
        """Read the police holds visible for a player."""
        return self.request("GET", f"/police-holds/{_record_id(player_id)}")

    def create_police_hold(self, data: dict[str, Any]) -> JsonResponse:
        """Create a police hold using its player ID and note fields."""
        return self.request("POST", "/police-holds", json=data)

    def update_police_hold(self, police_hold_id: int | str, data: dict[str, Any]) -> JsonResponse:
        """Update the editable details of a police hold."""
        return self.request("PUT", f"/police-holds/{_record_id(police_hold_id)}", json=data)

    def delete_police_hold(self, police_hold_id: int | str) -> JsonResponse:
        """Delete a police hold."""
        return self.request("DELETE", f"/police-holds/{_record_id(police_hold_id)}")

    def lift_police_hold(self, police_hold_id: int | str) -> JsonResponse:
        """Lift a police hold."""
        return self.request("POST", f"/police-holds/{_record_id(police_hold_id)}/lift")

    def generate_lookup_otp(self) -> JsonResponse:
        """Generate a one-time code for the signed-in player lookup flow."""
        return self.request("POST", "/player-lookup/otp")

    def request_player_lookup_access(self, member_id: str) -> JsonResponse:
        """Request lookup access using the player's member ID."""
        return self.request("POST", "/player-lookup/request", json={"member_id": member_id})

    def list_pending_lookup_requests(self) -> JsonResponse:
        """List pending requests for the authenticated player."""
        return self.request("GET", "/player-lookup/pending")

    def get_player_lookup_status(self, lookup_access_id: int | str) -> JsonResponse:
        """Read the state of a player lookup request."""
        return self.request("GET", f"/player-lookup/{_record_id(lookup_access_id)}/status")

    def decide_player_lookup_request(self, lookup_access_id: int | str, decision: Literal['approve', 'deny']) -> JsonResponse:
        """Approve or deny a player lookup request."""
        return self.request(
            "POST", f"/player-lookup/{_record_id(lookup_access_id)}/decision",
            json={"decision": decision},
        )

    def signal_player_lookup_requester_away(self, lookup_access_id: int | str) -> JsonResponse:
        """Signal that the requester is away."""
        return self.request("POST", f"/player-lookup/{_record_id(lookup_access_id)}/signal-away")

    def get_profile(self) -> JsonResponse:
        """Read the authenticated user's profile."""
        return self.request("GET", "/profile")

    def update_profile(self, data: dict[str, Any]) -> JsonResponse:
        """Update the authenticated user's profile fields."""
        return self.request("PUT", "/profile", json=data)

    def search_uri(self, lookup_code: str) -> JsonResponse:
        """Resolve an Airsoft Defence lookup code."""
        return self.request("POST", "/uri/search", json={"lookup_code": lookup_code})

    def start_store_connection(self, installation_id: str, redirect_uri: str, code_challenge: str) -> JsonResponse:
        """Start hosted retailer approval with an installation ID, callback and PKCE challenge."""
        return self._send(
            "POST", "/integrations/store/connections",
            body={"installation_id": installation_id, "redirect_uri": redirect_uri, "code_challenge": code_challenge},
            authenticate=False,
        )

    def redeem_store_connection(self, attempt_id: int | str, code_verifier: str, approval_proof: str) -> JsonResponse:
        """Redeem hosted retailer approval using the original verifier and one-time proof."""
        return self._send(
            "POST", f"/integrations/store/connections/{_record_id(attempt_id)}/redeem",
            body={"code_verifier": code_verifier, "approval_proof": approval_proof},
            authenticate=False,
        )

    def list_oauth_clients(self, query: Query | None = None) -> JsonResponse:
        """List OAuth clients owned by the authorised account."""
        return self.request("GET", "/oauth/clients", query=query)

    def get_oauth_client(self, client_id: int | str) -> JsonResponse:
        """Read an OAuth client owned by the authorised account."""
        return self.request("GET", f"/oauth/clients/{_record_id(client_id)}")

    def update_oauth_client(self, client_id: int | str, data: dict[str, Any]) -> JsonResponse:
        """Update an OAuth client's permitted settings."""
        return self.request("PUT", f"/oauth/clients/{_record_id(client_id)}", json=data)

    def revoke_oauth_client(self, client_id: int | str) -> JsonResponse:
        """Revoke an owned OAuth client."""
        return self.request("DELETE", f"/oauth/clients/{_record_id(client_id)}")

    def get_available_oauth_scopes(self) -> JsonResponse:
        """Read the OAuth scopes available to the authorised account."""
        return self.request("GET", "/oauth/available-scopes")

    def request(
        self,
        method: str,
        path: str,
        *,
        query: Query | None = None,
        json: dict | list | None = None,
    ) -> JsonResponse:
        """Call a documented JSON route using a relative path such as /legal/versions.

        Pass query parameters separately and supply JSON writes as a dict or
        list. Returns decoded JSON or None for an empty successful response.
        """
        return self._send(method, path, query=query, body=json)

    def _upload_photo(self, path: str, photo: str | Path) -> JsonResponse:
        """Build a single multipart photo upload using the standard library."""
        image = Path(photo)
        filename = re.sub(r"[^A-Za-z0-9_.-]", "_", image.name)
        media_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"
        boundary = secrets.token_hex(24)
        preamble = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="photo"; filename="{filename}"\r\n'
            f"Content-Type: {media_type}\r\n\r\n"
        ).encode("ascii")

        # The endpoint accepts images up to 10 MiB, so read at most one byte over the limit.
        try:
            with image.open("rb") as stream:
                content = stream.read(10 * 1024 * 1024 + 1)
        except OSError as error:
            raise ValueError("Provide the path to a readable image file.") from error
        if len(content) > 10 * 1024 * 1024:
            raise ValueError("The photo must be 10 MiB or smaller.")

        body = preamble + content + f"\r\n--{boundary}--\r\n".encode("ascii")
        return self._send("POST", path, multipart=(body, f"multipart/form-data; boundary={boundary}"))


    def _send(
        self,
        method: str,
        path: str,
        *,
        query: Query | None = None,
        body: dict | list | None = None,
        form: Mapping[str, str | None] | None = None,
        authenticate: bool = True,
        multipart: tuple[bytes, str] | None = None,
    ) -> JsonResponse:
        """Send one request with the documented encoding and classify its response."""
        verb = method.upper()
        if verb not in _METHODS or not _ROUTE.fullmatch(path):
            raise ValueError("Provide a supported HTTP verb and API-relative path.")
        url = self._base_url + path
        pairs = []
        for key, value in (query or {}).items():
            if value is None:
                continue
            entries = (value,) if isinstance(value, str) or not isinstance(value, Sequence) else value
            for entry in entries:
                if isinstance(entry, bool):
                    entry = "true" if entry else "false"
                pairs.append((key, entry))
        if pairs:
            url += "?" + urllib.parse.urlencode(pairs)

        headers = {"Accept": "application/json"}
        if authenticate and self._token is not None:
            headers["Authorization"] = f"Bearer {self._token}"

        data = None
        if multipart is not None:
            data, headers["Content-Type"] = multipart
        elif form is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            fields = {key: value for key, value in form.items() if value is not None}
            data = urllib.parse.urlencode(fields).encode("ascii")
        elif body is not None:
            if not isinstance(body, (dict, list)):
                raise ValueError("Provide a dict or list for the JSON body.")
            headers["Content-Type"] = "application/json"
            data = jsonlib.dumps(body, allow_nan=False).encode("utf-8")
        if data is not None and verb in {"GET", "HEAD"}:
            raise ValueError("GET and HEAD cannot contain a request body.")
        request = urllib.request.Request(url, data=data, headers=headers, method=verb)

        try:
            try:
                response = self._opener.open(request, timeout=self._timeout)
            except urllib.error.HTTPError as error:
                # HTTPError also carries the response body and headers.
                response = error
            with response:
                status = response.status
                retry_after = response.headers.get("Retry-After")
                raw = response.read()
        except (OSError, http.client.HTTPException) as error:
            raise TransportError("Could not complete the Airsoft Defence HTTP request.") from error

        success = 200 <= status < 300
        decoded = None
        if raw:
            try:
                payload = jsonlib.loads(raw)
                if isinstance(payload, (dict, list)):
                    decoded = payload
            except (ValueError, UnicodeError) as error:
                # Keep the HTTP status available when a proxy supplies an HTML error.
                if success:
                    raise TransportError("Airsoft Defence returned invalid JSON.") from error

        if not success:
            raise ApiError(status, decoded, retry_after)
        if raw and decoded is None:
            raise TransportError("Airsoft Defence returned an unexpected JSON response.")
        return decoded
