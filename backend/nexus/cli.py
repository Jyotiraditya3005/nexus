"""
Operator commands.

  python -m nexus.cli gen-keys
  python -m nexus.cli migrate
  python -m nexus.cli create-org   --slug acme --name "Acme"
  python -m nexus.cli create-user  --email you@example.com --role super_admin [--org acme]
  python -m nexus.cli verify-audit [--org acme]
"""
from __future__ import annotations

import argparse
import base64
import getpass
import json
import secrets
import sys


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="nexus", formatter_class=argparse.RawDescriptionHelpFormatter, description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("gen-keys")
    sub.add_parser("migrate")
    org = sub.add_parser("create-org")
    org.add_argument("--slug", required=True)
    org.add_argument("--name", required=True)
    user = sub.add_parser("create-user")
    user.add_argument("--email", required=True)
    user.add_argument("--role", required=True, choices=["super_admin", "org_admin", "security_analyst", "approver"])
    user.add_argument("--org", default="default")
    user.add_argument("--password-stdin", action="store_true")
    sub.add_parser("verify-audit").add_argument("--org", default="default")
    args = parser.parse_args(argv)

    if args.command == "gen-keys":  # must work before anything is configured, or even installed
        print(f"NEXUS_ENCRYPTION_KEY={base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()}")
        print(f"NEXUS_AUDIT_KEY={secrets.token_urlsafe(48)}")
        for name in ("NEXUS_METRICS_TOKEN", "POSTGRES_PASSWORD", "REDIS_PASSWORD", "NEXUS_DB_OWNER_PASSWORD", "NEXUS_DB_APP_PASSWORD"):
            print(f"{name}={secrets.token_urlsafe(32)}")
        return 0

    from sqlalchemy import select
    from sqlalchemy.engine import make_url

    from .api.auth import hash_password
    from .audit.logger import SYSTEM, record, verify
    from .bootstrap import get_or_create_org
    from .config import _secret, get_settings
    from .db.models import Organization, Role, User
    from .db.session import application_role, db_session, grant_application_role, migrate

    if args.command == "migrate":
        # Run with the schema owner's credentials; the application then connects as a lesser role.
        owner = _secret("NEXUS_MIGRATION_DATABASE_URL")
        migrate(owner)
        role = application_role()
        if owner and role and role != make_url(owner).username:
            grant_application_role(owner, role)
            print(f"granted restricted access to '{role}'")
        print("database is up to date")
        return 0
    if get_settings().auto_migrate:
        migrate()
    with db_session() as db:
        get_or_create_org(db, "default", "Default organization")
        if args.command == "create-org":
            print(f"organization {get_or_create_org(db, args.slug, args.name).slug} is ready")
            return 0
        found = db.scalar(select(Organization).where(Organization.slug == args.org))
        if found is None:
            print(f"organization '{args.org}' does not exist", file=sys.stderr)
            return 1
        if args.command == "verify-audit":
            report = verify(db, found.id)
            print(json.dumps(report, indent=2))
            return 0 if report["valid"] else 2
        if db.scalar(select(User.id).where(User.email == args.email.lower())):
            print("this email is already in use", file=sys.stderr)
            return 1
        password = sys.stdin.readline().rstrip("\n") if args.password_stdin else getpass.getpass("Password (12+ characters): ")
        if len(password) < 12:
            print("the password must be at least 12 characters", file=sys.stderr)
            return 1
        db.add(User(org_id=found.id, email=args.email.lower(), role=Role(args.role), password_hash=hash_password(password)))
        record(db, org_id=found.id, event_type="user.created", actor=SYSTEM, detail={"user": args.email, "role": args.role, "via": "cli"})
        print(f"created {args.email} ({args.role})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
