"""List stores visible to the OAuth account and print the API response as JSON."""

import json
import sys

from airsoft_defense_connector import ApiError, TransportError

from oauth import connect_with_oauth


def main() -> int:
    """Request the directory scope, then use the SDK to list stores."""
    try:
        client = connect_with_oauth("store:list")
        print(json.dumps(client.list_stores(), indent=2))
    except (ApiError, TransportError, ValueError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
