"""Print the API's defence status for a player the OAuth account may check."""

import argparse
import json
import re
import sys

from airsoft_defense_connector import ApiError, TransportError

from oauth import connect_with_oauth


def main() -> int:
    """Validate the record ID before authenticating and requesting its status."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("player_id", help="Player record ID or UUID")
    args = parser.parse_args()
    pattern = r"(?:[1-9][0-9]*|[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12})"
    if not re.fullmatch(pattern, args.player_id, re.IGNORECASE):
        parser.error("player_id must be a positive numeric ID or UUID")

    try:
        client = connect_with_oauth("user:limited")
        status = client.player_status(args.player_id)
        # A missing status is an API problem rather than an invalid defence.
        if not isinstance(status, dict) or not isinstance(status.get("valid"), bool):
            raise ValueError("The API response did not include a boolean defence status.")
        print(json.dumps({"player_id": args.player_id, "valid": status["valid"]}, indent=2))
    except (ApiError, TransportError, ValueError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
