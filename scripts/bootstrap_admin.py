"""Create the first administrator without embedding a default credential."""
from __future__ import annotations

import argparse
import asyncio
import getpass

from argon2 import PasswordHasher

from chronos.config.settings import get_settings
from chronos.storage.store import PostgresStore


async def _create(username: str, password: str) -> None:
    settings = get_settings()
    if not settings.DATABASE_URL:
        raise SystemExit("AIVA_DATABASE_URL must point to the application database")
    store = PostgresStore(settings.DATABASE_URL)
    try:
        # Bootstrap is permitted only before an admin exists.
        users = await store.list_users()
        if any(user["role"] == "admin" and user["active"] for user in users):
            raise SystemExit("An active administrator already exists")
        await store.create_user(username, PasswordHasher().hash(password), "admin")
        print(f"Created administrator {username}")
    finally:
        await store.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("username")
    args = parser.parse_args()
    password = getpass.getpass("New administrator password (min 12 chars): ")
    confirmation = getpass.getpass("Confirm password: ")
    if password != confirmation or len(password) < 12:
        raise SystemExit("Passwords must match and be at least 12 characters")
    asyncio.run(_create(args.username, password))


if __name__ == "__main__":
    main()
