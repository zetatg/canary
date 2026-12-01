#!/usr/bin/env python3
"""canary: check passwords against known breaches without sending them.

Uses Have I Been Pwned's Pwned Passwords API with k-anonymity: only the
first 5 characters of the password's SHA-1 hash leave your computer.
Standard library only.
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import sys
import urllib.request

__version__ = "1.0.0"
API = "https://api.pwnedpasswords.com/range/"
USER_AGENT = f"canary-password-checker/{__version__}"


def sha1_hex(password: str) -> str:
    """Uppercase hex SHA-1 of the password."""
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


def count_in_range(body: str, suffix: str) -> int:
    """Times `suffix` appears in a range response ("SUFFIX:COUNT" lines)."""
    for line in body.splitlines():
        found, _, count = line.strip().partition(":")
        if found.upper() == suffix:
            return int(count or 0)
    return 0


def fetch_range(prefix: str, timeout: float = 10) -> str:
    """Download every leaked hash suffix that starts with `prefix`."""
    request = urllib.request.Request(
        API + prefix,
        headers={"Add-Padding": "true", "User-Agent": USER_AGENT},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read().decode("utf-8")


def breach_count(password: str, fetch=None) -> int:
    """How many times the password appears in known breaches (0 = not found)."""
    if not password:
        raise ValueError("empty password")
    digest = sha1_hex(password)
    fetch = fetch or fetch_range
    return count_in_range(fetch(digest[:5]), digest[5:])


def describe(count: int) -> str:
    if count == 0:
        return "OK      not found in any known breach"
    if count < 10:
        return f"LEAKED  seen {count:,} time{'s' if count != 1 else ''}: change it"
    return f"LEAKED  seen {count:,} times: never use it"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="canary",
        description="Check passwords against known breaches. Only 5 hash characters are sent.",
    )
    parser.add_argument("-f", "--file",
                        help="check every line of a file (results show line numbers, never passwords)")
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    try:
        if args.file:
            leaked = 0
            with open(args.file, encoding="utf-8") as fh:
                for number, line in enumerate(fh, 1):
                    password = line.rstrip("\r\n")
                    if not password:
                        continue
                    count = breach_count(password)
                    leaked += count > 0
                    print(f"line {number:>4}  {describe(count)}")
            print(f"\n{leaked} leaked password{'s' if leaked != 1 else ''} found.")
            return 1 if leaked else 0

        print("Type a password to check (hidden). Press Enter on an empty line to quit.")
        while True:
            password = getpass.getpass("> ")
            if not password:
                return 0
            print(describe(breach_count(password)))
    except OSError as err:  # network errors and missing files
        print(f"canary: {err}", file=sys.stderr)
        return 2
    except (KeyboardInterrupt, EOFError):
        print()
        return 0


if __name__ == "__main__":
    sys.exit(main())
