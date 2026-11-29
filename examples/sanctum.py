"""Sign in with Sanctum, complete any 2FA challenge, and check the session."""

import json
import os
import sys

from airsoft_defense_connector import ApiError, Client, TransportError


def main() -> int:
    """Exercise sign-in without printing credentials or a bearer token."""
    try:
        email = os.getenv("AIRSOFT_DEFENCE_EMAIL")
        password = os.getenv("AIRSOFT_DEFENCE_PASSWORD")
        if not email or not password:
            raise ValueError("Set AIRSOFT_DEFENCE_EMAIL and AIRSOFT_DEFENCE_PASSWORD.")

        sdk = Client(base_url=os.getenv("AIRSOFT_DEFENCE_API_BASE_URL") or None)
        result = sdk.sanctum_login(email, password)
        if result["status"] == "two_factor_required":
            code = os.getenv("AIRSOFT_DEFENCE_TOTP")
            recovery_code = os.getenv("AIRSOFT_DEFENCE_RECOVERY_CODE")
            if bool(code) == bool(recovery_code):
                raise ValueError("Set either AIRSOFT_DEFENCE_TOTP or AIRSOFT_DEFENCE_RECOVERY_CODE.")
            if code:
                result = sdk.sanctum_verify_two_factor(result["temp_token"], code)
            elif recovery_code:
                result = sdk.sanctum_recover_two_factor(result["temp_token"], recovery_code)

        if result["status"] != "authenticated":
            raise ValueError("The Sanctum challenge is incomplete.")
        print(json.dumps(result["client"].session_check(), indent=2))
    except (ApiError, TransportError, ValueError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
