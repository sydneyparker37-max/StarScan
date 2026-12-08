"""Manual authorisation for IP/CIDR targets: a signed statement, not a string.

A domain proves control by publishing a token. An IP range cannot, so the design
document sends it down a manual route: a *signed authorisation document* plus an
explicit approval. Written as free text in a JSON body, that route proves
nothing - whoever holds the operator token can type any reference they like and
approve their own range.

So the document is a detached Ed25519 signature over a canonical statement, and
the deployment is configured with only the authoriser's **public** key
(``AUTHORISATION_PUBLIC_KEY``). The private key never exists on the scanner:
producing an approval requires a secret the operator does not have, which is
what makes the approval a second party's decision rather than a self-assertion.

The statement binds everything the gate later relies on:

* the target kind and host, so a document for one range cannot approve another;
* the authorisation reference, so the paper trail names the same document;
* the approving human, so ``approved_by`` is a signed claim, not a form field;
* an expiry, so a document cannot authorise a scan forever.

``load_scope`` re-verifies the stored statement on every read. A signature that
no longer verifies - because the trusted key was rotated, the record was edited,
or it was written before this route existed - stops counting immediately.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

STATEMENT_VERSION = "starscan-authorisation:v1"
TARGET_KINDS = ("ip", "cidr")
MAX_FIELD_LENGTH = 255


class AuthorisationError(Exception):
    """A refusal with a stable code, like :class:`app.scope.ScopeViolation`."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


AUTHORISATION_KEY_NOT_CONFIGURED = "AUTHORISATION_KEY_NOT_CONFIGURED"
AUTHORISATION_KEY_INVALID = "AUTHORISATION_KEY_INVALID"
AUTHORISATION_STATEMENT_INVALID = "AUTHORISATION_STATEMENT_INVALID"
AUTHORISATION_SIGNATURE_INVALID = "AUTHORISATION_SIGNATURE_INVALID"


def normalise_expiry(value: datetime) -> datetime:
    """UTC, whole seconds: the client signs the same text the server verifies."""

    moment = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).replace(microsecond=0)


@dataclass(frozen=True)
class AuthorisationStatement:
    version: str
    target_kind: str
    host: str
    authorisation_ref: str
    approver_name: str
    expires_at: datetime
    text: str

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.text.encode("utf-8")).hexdigest()


def canonical_statement(
    *,
    target_kind: str,
    host: str,
    authorisation_ref: str,
    approver_name: str,
    expires_at: datetime,
) -> str:
    """The exact bytes the authoriser signs.

    JSON with sorted keys rather than a delimited string: a reference or a name
    containing a newline cannot then smuggle an extra field into the document.
    """

    return json.dumps(
        {
            "approver": approver_name.strip(),
            "expires_at": normalise_expiry(expires_at).isoformat(),
            "host": (host or "").strip().lower().rstrip("."),
            "kind": str(target_kind).strip().lower(),
            "ref": authorisation_ref.strip(),
            "v": STATEMENT_VERSION,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def _check_field(label: str, value: str) -> str:
    text = (value or "").strip()
    if not text:
        raise AuthorisationError(
            AUTHORISATION_STATEMENT_INVALID, f"The statement has no {label}"
        )
    if len(text) > MAX_FIELD_LENGTH:
        raise AuthorisationError(
            AUTHORISATION_STATEMENT_INVALID,
            f"The statement's {label} is longer than {MAX_FIELD_LENGTH} characters",
        )
    return text


def parse_statement(text: str) -> AuthorisationStatement:
    """Parse and validate a canonical statement; never guess at a malformed one."""

    try:
        payload = json.loads(text)
    except (TypeError, ValueError):
        raise AuthorisationError(
            AUTHORISATION_STATEMENT_INVALID, "The authorisation statement is not JSON"
        ) from None
    if not isinstance(payload, dict):
        raise AuthorisationError(
            AUTHORISATION_STATEMENT_INVALID, "The authorisation statement is not an object"
        )

    required = {"v", "kind", "host", "ref", "approver", "expires_at"}
    if set(payload) != required:
        raise AuthorisationError(
            AUTHORISATION_STATEMENT_INVALID,
            "The authorisation statement has unexpected or missing fields",
        )
    for field in required:
        if not isinstance(payload[field], str):
            raise AuthorisationError(
                AUTHORISATION_STATEMENT_INVALID,
                f"The authorisation statement's {field} is not text",
            )

    if payload["v"] != STATEMENT_VERSION:
        raise AuthorisationError(
            AUTHORISATION_STATEMENT_INVALID,
            f"Unsupported authorisation statement version {payload['v']!r}",
        )

    kind = payload["kind"]
    if kind not in TARGET_KINDS:
        raise AuthorisationError(
            AUTHORISATION_STATEMENT_INVALID,
            "Only IP and CIDR targets take the manual route, not " + repr(kind),
        )

    host = payload["host"]
    try:
        if kind == "ip":
            if str(ip_address(host)) != host:
                raise ValueError("not a canonical IP address")
        else:
            if "/" not in host:
                raise ValueError("a CIDR target needs a prefix length")
            network = ip_network(host, strict=True)
            if str(network) != host:
                raise ValueError("not a canonical network")
    except ValueError:
        raise AuthorisationError(
            AUTHORISATION_STATEMENT_INVALID,
            f"The authorisation statement's host {host!r} is not a canonical {kind} target",
        ) from None

    try:
        expires_at = normalise_expiry(datetime.fromisoformat(payload["expires_at"]))
    except (TypeError, ValueError):
        raise AuthorisationError(
            AUTHORISATION_STATEMENT_INVALID,
            "The authorisation statement's expiry is not an ISO-8601 timestamp",
        ) from None

    return AuthorisationStatement(
        version=payload["v"],
        target_kind=kind,
        host=host,
        authorisation_ref=_check_field("reference", payload["ref"]),
        approver_name=_check_field("approver", payload["approver"]),
        expires_at=expires_at,
        text=text,
    )


def load_public_key(pem: str) -> Ed25519PublicKey:
    """The authoriser's public key, as configured. An empty value closes the route."""

    text = (pem or "").strip()
    if not text:
        raise AuthorisationError(
            AUTHORISATION_KEY_NOT_CONFIGURED,
            "AUTHORISATION_PUBLIC_KEY is not set, so no manual approval can be checked",
        )
    # Compose/.env files are single-line; accept the escaped form too.
    text = text.replace("\\n", "\n")
    try:
        key = serialization.load_pem_public_key(text.encode("utf-8"))
    except (TypeError, ValueError):
        raise AuthorisationError(
            AUTHORISATION_KEY_INVALID, "AUTHORISATION_PUBLIC_KEY is not a PEM public key"
        ) from None
    if not isinstance(key, Ed25519PublicKey):
        raise AuthorisationError(
            AUTHORISATION_KEY_INVALID,
            "AUTHORISATION_PUBLIC_KEY must be an Ed25519 public key",
        )
    return key


def load_private_key(pem: str | bytes) -> Ed25519PrivateKey:
    """Only the authoriser (and the tools/CLI that stand in for them) needs this."""

    text = pem.decode("utf-8") if isinstance(pem, bytes) else (pem or "")
    try:
        key = serialization.load_pem_private_key(text.strip().encode("utf-8"), password=None)
    except (TypeError, ValueError):
        raise AuthorisationError(
            AUTHORISATION_KEY_INVALID, "The signing key is not an unencrypted PEM private key"
        ) from None
    if not isinstance(key, Ed25519PrivateKey):
        raise AuthorisationError(
            AUTHORISATION_KEY_INVALID, "The signing key must be an Ed25519 private key"
        )
    return key


def sign_statement(statement: str, private_key: Ed25519PrivateKey | str | bytes) -> str:
    key = (
        private_key
        if isinstance(private_key, Ed25519PrivateKey)
        else load_private_key(private_key)
    )
    return base64.b64encode(key.sign(statement.encode("utf-8"))).decode("ascii")


def verify_signed_statement(
    statement_text: str, signature: str, public_key_pem: str | Ed25519PublicKey
) -> AuthorisationStatement:
    """Verify the detached signature and return what it actually authorises.

    The caller must still compare the returned statement against the target row
    and check its expiry; this function only answers "did the key holder sign
    exactly this text?".
    """

    statement = parse_statement(statement_text)
    key = (
        public_key_pem
        if isinstance(public_key_pem, Ed25519PublicKey)
        else load_public_key(public_key_pem)
    )
    try:
        raw = base64.b64decode((signature or "").strip(), validate=True)
    except (binascii.Error, ValueError):
        raise AuthorisationError(
            AUTHORISATION_SIGNATURE_INVALID,
            "The authorisation signature is not valid base64",
        ) from None
    try:
        key.verify(raw, statement_text.encode("utf-8"))
    except InvalidSignature:
        raise AuthorisationError(
            AUTHORISATION_SIGNATURE_INVALID,
            "The authorisation signature does not match the statement for this target",
        ) from None
    return statement
