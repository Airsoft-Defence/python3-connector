"""Check server-to-server OAuth, or reuse its setup in the other CLI examples."""

import os
import sys

from airsoft_defense_connector import ApiError, Client, TransportError


def connect_with_oauth(default_scope: str) -> Client:
    """Read credentials and scope from the environment and obtain an API client."""
    client_id = os.getenv("AIRSOFT_DEFENCE_CLIENT_ID")
    client_secret = os.getenv("AIRSOFT_DEFENCE_CLIENT_SECRET")
    if not client_id or not client_secret:
        raise ValueError("Set AIRSOFT_DEFENCE_CLIENT_ID and AIRSOFT_DEFENCE_CLIENT_SECRET.")

    base_url = os.getenv("AIRSOFT_DEFENCE_API_BASE_URL") or None
    scope = os.getenv("AIRSOFT_DEFENCE_SCOPE") or default_scope
    client = Client(base_url=base_url)
    tokens = client.client_credentials(client_id, client_secret, scope)
    token = tokens.get("access_token") if isinstance(tokens, dict) else None
    if not isinstance(token, str) or not token:
        raise ValueError("The OAuth response did not contain an access token.")
    return client.with_token(token)


def main() -> int:
    """Confirm OAuth works without displaying the issued token."""
    try:
        connect_with_oauth("store:list")
    except (ApiError, TransportError, ValueError) as error:
        print(error, file=sys.stderr)
        return 1
    print("OAuth connection successful. An access token was issued.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
