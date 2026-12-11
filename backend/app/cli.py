"""Operator commands.

    python -m app.cli create-admin --email ops@example.edu --name "Ops Team"
    python -m app.cli reset-password --email ops@example.edu

Passwords are read from the terminal (or from stdin with --password-stdin), never from
arguments, so they do not end up in shell history or process listings.
"""

import argparse
import getpass
import sys

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_engine
from app.models import Role, User
from app.services import accounts, audit, passwords


def _read_password(from_stdin: bool) -> str:
    if from_stdin:
        return sys.stdin.readline().rstrip("\n")
    first = getpass.getpass("Password: ")
    if first != getpass.getpass("Repeat password: "):
        raise SystemExit("Passwords do not match.")
    return first


def create_admin(args: argparse.Namespace) -> int:
    password = _read_password(args.password_stdin)
    with Session(get_engine()) as db:
        try:
            user, _ = accounts.create_user(
                db,
                email=args.email,
                name=args.name,
                role=Role.ADMIN,
                password=password,
                actor="Command line",
            )
        except accounts.AccountError as exc:
            print(f"error: {exc.detail}", file=sys.stderr)
            return 1
        print(f"Admin {user.email} created. Sign in at /login.")
    return 0


def reset_password(args: argparse.Namespace) -> int:
    password = _read_password(args.password_stdin)
    if problem := passwords.problem(password):
        print(f"error: {problem}", file=sys.stderr)
        return 1
    with Session(get_engine()) as db:
        user = db.scalar(select(User).where(User.email == args.email.strip().lower()))
        if user is None:
            print("error: no account with that email.", file=sys.stderr)
            return 1
        user.password_hash = passwords.hash_password(password)
        user.must_change_password = False
        user.active = True
        audit.record(
            db,
            "user.password_reset",
            f"Reset the password of {user.email} from the command line",
            actor="Command line",
            issuer=user.issuer,
        )
        db.commit()
        print(f"Password for {user.email} updated; the account is active.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m app.cli", description="noForgery operator commands"
    )
    commands = parser.add_subparsers(dest="command", required=True)

    create = commands.add_parser("create-admin", help="create a platform admin account")
    create.add_argument("--email", required=True)
    create.add_argument("--name", required=True)
    create.add_argument(
        "--password-stdin", action="store_true", help="read the password from stdin"
    )
    create.set_defaults(func=create_admin)

    reset = commands.add_parser("reset-password", help="set a new password for any account")
    reset.add_argument("--email", required=True)
    reset.add_argument("--password-stdin", action="store_true", help="read the password from stdin")
    reset.set_defaults(func=reset_password)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
