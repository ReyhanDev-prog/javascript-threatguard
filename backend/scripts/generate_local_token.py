"""Generate a cryptographically secure local token for THREATGUARD_LOCAL_TOKEN.

Usage:
    python backend/scripts/generate_local_token.py
"""

from __future__ import annotations

import secrets


def main() -> None:
    # 32 bytes -> 64 hex chars; sufficient entropy for a local shared secret.
    print(secrets.token_hex(32))


if __name__ == "__main__":
    main()
