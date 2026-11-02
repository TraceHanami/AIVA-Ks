#!/usr/bin/env python3
"""Create one Argon2id user object for AIVA_AUTH_USERS_JSON."""
from __future__ import annotations

import argparse
import getpass
import json

from argon2 import PasswordHasher


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--username", required=True)
    parser.add_argument("--role", required=True, choices=("read_only", "analyst", "admin"))
    args = parser.parse_args()
    password = getpass.getpass("Password: ")
    confirmation = getpass.getpass("Confirm password: ")
    if not password or password != confirmation:
        parser.error("passwords must be non-empty and match")
    print(json.dumps({
        "username": args.username,
        "password_hash": PasswordHasher().hash(password),
        "role": args.role,
    }, separators=(",", ":")))


if __name__ == "__main__":
    main()
