"""Local password-strength assessment using zxcvbn.

This tool estimates guessability. It does not verify whether a password is
safe to reuse, and it never stores, prints, or transmits the password.
"""
from __future__ import annotations

import argparse
import getpass
from pathlib import Path
from typing import Iterable

from zxcvbn import zxcvbn


MAX_PASSWORD_LENGTH = 256
SCORE_LABELS = ("Very weak", "Weak", "Fair", "Strong", "Very strong")


def load_blocklist(path: str | Path | None) -> set[str]:
    """Load a newline-delimited local blocklist; return an empty set if absent."""
    if path is None:
        return set()

    blocklist_path = Path(path)
    if not blocklist_path.is_file():
        raise FileNotFoundError(f"Blocklist not found: {blocklist_path}")

    with blocklist_path.open("r", encoding="utf-8", errors="strict") as handle:
        return {line.strip().casefold() for line in handle if line.strip()}


def assess_password(
    password: str,
    *,
    user_inputs: Iterable[str] | None = None,
    blocklist: set[str] | None = None,
) -> dict:
    """Return a guessability estimate and actionable feedback.

    Passwords are not logged, persisted, or sent over the network.
    """
    if not isinstance(password, str):
        raise TypeError("password must be a string")
    if not password:
        raise ValueError("password must not be empty")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise ValueError(f"password must be at most {MAX_PASSWORD_LENGTH} characters")

    blocked = {item.casefold() for item in (blocklist or set())}
    is_blocklisted = password.casefold() in blocked

    estimate = zxcvbn(password, user_inputs=list(user_inputs or []))
    score = int(estimate["score"])
    feedback = list(estimate.get("feedback", {}).get("suggestions", []))

    if is_blocklisted:
        feedback.insert(0, "This password appears in the configured local blocklist. Choose a different one.")

    return {
        "score": score,
        "label": SCORE_LABELS[score],
        "is_blocklisted": is_blocklisted,
        "feedback": feedback,
        "guesses": int(estimate.get("guesses", 0)),
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Estimate password guessability locally; the password is never displayed."
    )
    parser.add_argument(
        "--blocklist",
        help="Optional local newline-delimited blocklist file. No network lookup is performed.",
    )
    parser.add_argument(
        "--context",
        action="append",
        default=[],
        help="Personal context to penalise (for example, a username); may be repeated.",
    )
    args = parser.parse_args()

    try:
        blocklist = load_blocklist(args.blocklist)
        password = getpass.getpass("Password to assess (input hidden): ")
        result = assess_password(password, user_inputs=args.context, blocklist=blocklist)
    except (OSError, UnicodeError, ValueError, TypeError) as exc:
        parser.error(str(exc))

    print(f"Estimated strength: {result['label']} ({result['score']}/4)")
    if result["is_blocklisted"]:
        print("Blocklist result: MATCH")
    if result["feedback"]:
        print("Suggestions:")
        for suggestion in result["feedback"]:
            print(f"- {suggestion}")
    else:
        print("No additional suggestions from the estimator.")

    print("\nNote: this is a guessability estimate, not a guarantee of account security.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
