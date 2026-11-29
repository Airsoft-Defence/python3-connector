"""Framework-independent browser consent helpers for a server-side application."""

import secrets
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import TypedDict

from airsoft_defense_connector import Client
from airsoft_defense_connector.client import JsonResponse


@dataclass(frozen=True)
class OAuthSettings:
    """Registered client settings, held by your application server."""

    client_id: str
    client_secret: str = field(repr=False)
    redirect_uri: str
    scope: str


class Attempt(TypedDict):
    """Single-use OAuth attempt stored in that user's server-side session."""

    state: str
    code_verifier: str
    expires_at: float


def start_connection(client: Client, settings: OAuthSettings) -> tuple[str, Attempt]:
    """Generate state and PKCE data for a new browser consent attempt."""
    attempt: Attempt = {
        "state": secrets.token_hex(32),
        "code_verifier": secrets.token_hex(32),
        "expires_at": time.time() + 600,
    }
    url = client.authorization_url(
        settings.client_id,
        settings.redirect_uri,
        attempt["state"],
        settings.scope,
        attempt["code_verifier"],
    )
    return url, attempt


def finish_connection(
    client: Client,
    settings: OAuthSettings,
    attempt: Attempt | None,
    query: Mapping[str, str],
) -> JsonResponse:
    """Validate state and exchange a code after the caller consumes the attempt."""
    state = query.get("state", "")
    if (
        attempt is None
        or attempt["expires_at"] <= time.time()
        or not secrets.compare_digest(state.encode(), attempt["state"].encode())
    ):
        raise ValueError("The Airsoft Defence connection attempt is invalid or expired.")
    code = query.get("code")
    if "error" in query or not code:
        raise ValueError("Airsoft Defence access was not authorised.")

    return client.exchange_authorization_code(
        settings.client_id,
        settings.client_secret,
        settings.redirect_uri,
        code,
        attempt["code_verifier"],
    )
