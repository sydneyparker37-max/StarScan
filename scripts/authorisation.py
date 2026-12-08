"""Issue and sign the statements behind manual IP/CIDR approvals.

Manual approval is the one route without DNS to prove control, so it needs a
signature rather than a form field. The authorising party keeps the private key;
the scanner deployment is configured with the public key only:

    python scripts/authorisation.py keygen --private-key-file authorisation.key

Add the printed ``AUTHORISATION_PUBLIC_KEY`` line to the deployment's ``.env``,
keep ``authorisation.key`` with the authoriser (mode 0600, never in git), then
for each range they authorise:

    python scripts/authorisation.py sign --private-key-file authorisation.key \\
        --kind cidr --host 10.0.0.0/24 --ref SIGNED-DOC-42 \\
        --approver "Grace Hopper" --expires-at 2026-12-31T00:00:00Z

The second command prints the statement, its signature and a ready-to-send JSON
body for ``POST /api/targets/<id>/approve``. The expiry cannot exceed the
deployment's verification policy window (``VERIFICATION_TTL_DAYS``, 90 by
default), and the signed statement is what the scope gate re-checks forever
after: rotating the public key invalidates every approval signed with the old
one.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: E402
    Ed25519PrivateKey,
)

from app.authorisation import (  # noqa: E402
    AuthorisationError,
    canonical_statement,
    load_private_key,
    normalise_expiry,
    parse_statement,
    sign_statement,
)


def _write_private_key(key: Ed25519PrivateKey, path: Path) -> None:
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    # Create with 0600 from the start: the file is the authorising party's proof.
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(pem)


def _public_key_line(key: Ed25519PrivateKey) -> str:
    pem = (
        key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("ascii")
    )
    # .env and compose want one line; the loader turns \n back into newlines.
    return 'AUTHORISATION_PUBLIC_KEY="' + pem.strip().replace("\n", "\\n") + '"'


def keygen(args: argparse.Namespace) -> int:
    path = Path(args.private_key_file)
    if path.exists() and not args.force:
        print(
            f"{path} already exists; pass --force to replace it (that invalidates "
            "every approval signed with it)",
            file=sys.stderr,
        )
        return 2
    key = Ed25519PrivateKey.generate()
    _write_private_key(key, path)
    print(f"# Private key written to {path} (mode 0600).")
    print("# Keep it with the authorising party; the scanner never needs it.")
    print("# Add this to the deployment's .env:")
    print(_public_key_line(key))
    return 0


def sign(args: argparse.Namespace) -> int:
    try:
        key = load_private_key(Path(args.private_key_file).read_bytes())
        expires_at = normalise_expiry(
            datetime.fromisoformat(args.expires_at.replace("Z", "+00:00"))
        )
        statement = canonical_statement(
            target_kind=args.kind,
            host=args.host,
            authorisation_ref=args.ref,
            approver_name=args.approver,
            expires_at=expires_at,
        )
        parse_statement(statement)  # refuse a typo now, not after the client signs
    except (OSError, ValueError, AuthorisationError) as exc:
        print(f"cannot sign: {exc}", file=sys.stderr)
        return 2

    signature = sign_statement(statement, key)
    payload = {
        "authorisation_ref": args.ref.strip(),
        "approver_name": args.approver.strip(),
        "expires_at": expires_at.isoformat(),
        "signature": signature,
    }
    print("statement to sign:")
    print(statement)
    print()
    print("body for POST /api/targets/<id>/approve:")
    print(json.dumps(payload, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    subparsers = parser.add_subparsers(dest="command", required=True)

    keygen_parser = subparsers.add_parser("keygen", help="generate an authoriser keypair")
    keygen_parser.add_argument("--private-key-file", default="authorisation.key")
    keygen_parser.add_argument("--force", action="store_true")
    keygen_parser.set_defaults(handler=keygen)

    sign_parser = subparsers.add_parser("sign", help="sign an authorisation statement")
    sign_parser.add_argument("--private-key-file", default="authorisation.key")
    sign_parser.add_argument("--kind", required=True, choices=("ip", "cidr"))
    sign_parser.add_argument("--host", required=True)
    sign_parser.add_argument("--ref", required=True)
    sign_parser.add_argument("--approver", required=True)
    sign_parser.add_argument("--expires-at", required=True, help="ISO-8601, e.g. 2026-12-31T00:00:00Z")
    sign_parser.set_defaults(handler=sign)

    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
