"""Manual IP/CIDR authorisation: a signed statement, re-checked by the gate.

A manual approval used to be a reference string and a name - both typed by the
same operator who wanted the scan. These tests pin down what it takes now: a
detached Ed25519 signature the deployment cannot produce, over a statement that
names the target, the reference, the approving human and an expiry, and a gate
that re-verifies the proof on every read instead of trusting a stored boolean.
"""

from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app import authorisation as authz
from app.enums import (
    EngagementState,
    Profile,
    TargetKind,
    TargetState,
    VerificationMethod,
)
from app.models import AuditLog, Engagement, EngagementTarget, Target
from app.scope import TARGET_VERIFICATION_EXPIRED, ScopeViolation, assert_in_scope, load_scope
from app.services import AuthorisationRefused, ServiceError, approve_target_manually

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
EXPIRES = NOW + timedelta(days=30)


def statement(**overrides) -> str:
    fields = dict(
        target_kind="cidr",
        host="10.0.0.0/24",
        authorisation_ref="SIGNED-DOC-42",
        approver_name="Grace Hopper",
        expires_at=EXPIRES,
    )
    fields.update(overrides)
    return authz.canonical_statement(**fields)


@pytest.fixture
def signer(authorisation_private_key):
    """Sign with the authoriser's key, exactly as the CLI does."""

    def _sign(**overrides) -> dict:
        text = statement(**overrides)
        return {
            "statement": text,
            "signature": authz.sign_statement(text, authorisation_private_key),
        }

    return _sign


# --------------------------------------------------------------------------- #
# The statement
# --------------------------------------------------------------------------- #


def test_the_statement_is_canonical_json_bound_to_every_signed_fact():
    payload = json.loads(statement())

    assert payload == {
        "approver": "Grace Hopper",
        "expires_at": EXPIRES.isoformat(),
        "host": "10.0.0.0/24",
        "kind": "cidr",
        "ref": "SIGNED-DOC-42",
        "v": authz.STATEMENT_VERSION,
    }
    # Byte-stable: the authoriser signs exactly what the server rebuilds.
    assert statement() == statement()
    assert statement(host="10.0.0.0/24") == statement()


def test_expiry_is_normalised_to_utc_whole_seconds():
    text = statement(expires_at=datetime(2026, 6, 1, 14, 0, 0, 999999, tzinfo=timezone.utc))
    assert json.loads(text)["expires_at"] == "2026-06-01T14:00:00+00:00"

    naive = statement(expires_at=datetime(2026, 6, 1, 14, 0, 0))
    assert json.loads(naive)["expires_at"] == "2026-06-01T14:00:00+00:00"


def test_a_signature_verifies_and_returns_what_was_signed(signer, authorisation_public_key):
    signed = signer()

    parsed = authz.verify_signed_statement(
        signed["statement"], signed["signature"], authorisation_public_key
    )
    assert parsed.host == "10.0.0.0/24"
    assert parsed.target_kind == "cidr"
    assert parsed.authorisation_ref == "SIGNED-DOC-42"
    assert parsed.approver_name == "Grace Hopper"
    assert parsed.expires_at == EXPIRES
    assert len(parsed.digest) == 64


@pytest.mark.parametrize(
    "changed",
    [
        {"host": "10.1.0.0/24"},
        {"host": "10.0.0.0/16"},
        {"target_kind": "ip", "host": "10.0.0.24"},
        {"authorisation_ref": "OTHER-DOC-1"},
        {"approver_name": "Somebody Else"},
        {"expires_at": EXPIRES + timedelta(days=1)},
    ],
)
def test_editing_any_signed_field_invalidates_the_signature(
    changed, signer, authorisation_public_key
):
    signature = signer()["signature"]

    with pytest.raises(authz.AuthorisationError) as excinfo:
        authz.verify_signed_statement(statement(**changed), signature, authorisation_public_key)
    assert excinfo.value.code == authz.AUTHORISATION_SIGNATURE_INVALID


def test_a_signature_from_another_authoriser_is_refused(signer, authorisation_public_key):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    genuine = signer()
    with pytest.raises(authz.AuthorisationError) as excinfo:
        authz.verify_signed_statement(
            genuine["statement"],
            genuine["signature"],
            Ed25519PrivateKey.generate().public_key(),
        )
    assert excinfo.value.code == authz.AUTHORISATION_SIGNATURE_INVALID
    # The configured key still verifies: the failure is about the key, not the text.
    assert authz.verify_signed_statement(
        genuine["statement"], genuine["signature"], authorisation_public_key
    )


def test_a_malformed_signature_is_refused(signer, authorisation_public_key):
    signed = signer()
    with pytest.raises(authz.AuthorisationError) as excinfo:
        authz.verify_signed_statement(
            signed["statement"], "not base64!!", authorisation_public_key
        )
    assert excinfo.value.code == authz.AUTHORISATION_SIGNATURE_INVALID

    with pytest.raises(authz.AuthorisationError) as excinfo:
        authz.verify_signed_statement(
            signed["statement"], base64.b64encode(b"short").decode(), authorisation_public_key
        )
    assert excinfo.value.code == authz.AUTHORISATION_SIGNATURE_INVALID


def test_an_unconfigured_public_key_closes_the_route(signer):
    signed = signer()
    with pytest.raises(authz.AuthorisationError) as excinfo:
        authz.verify_signed_statement(signed["statement"], signed["signature"], "")
    assert excinfo.value.code == authz.AUTHORISATION_KEY_NOT_CONFIGURED


def test_a_key_that_is_not_an_ed25519_public_key_is_refused(
    signer, authorisation_private_key
):
    from cryptography.hazmat.primitives import serialization

    private_pem = authorisation_private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()
    signed = signer()

    with pytest.raises(authz.AuthorisationError) as excinfo:
        authz.verify_signed_statement(signed["statement"], signed["signature"], private_pem)
    assert excinfo.value.code == authz.AUTHORISATION_KEY_INVALID


@pytest.mark.parametrize(
    "text",
    [
        "not json",
        json.dumps({"v": authz.STATEMENT_VERSION}),
        json.dumps(
            {
                "v": "starscan-authorisation:v2",
                "kind": "cidr",
                "host": "10.0.0.0/24",
                "ref": "R",
                "approver": "A",
                "expires_at": EXPIRES.isoformat(),
            }
        ),
        json.dumps(
            {
                "v": authz.STATEMENT_VERSION,
                "kind": "domain",
                "host": "example.com",
                "ref": "R",
                "approver": "A",
                "expires_at": EXPIRES.isoformat(),
            }
        ),
        json.dumps(
            {
                "v": authz.STATEMENT_VERSION,
                "kind": "cidr",
                "host": "10.0.0.1/24",  # not the network address
                "ref": "R",
                "approver": "A",
                "expires_at": EXPIRES.isoformat(),
            }
        ),
        json.dumps(
            {
                "v": authz.STATEMENT_VERSION,
                "kind": "ip",
                "host": "10.0.0.5",
                "ref": "",
                "approver": "A",
                "expires_at": EXPIRES.isoformat(),
            }
        ),
        json.dumps(
            {
                "v": authz.STATEMENT_VERSION,
                "kind": "ip",
                "host": "10.0.0.5",
                "ref": "R",
                "approver": "A",
                "expires_at": "tomorrow",
            }
        ),
    ],
)
def test_a_malformed_statement_is_refused(text, authorisation_public_key):
    with pytest.raises(authz.AuthorisationError) as excinfo:
        authz.verify_signed_statement(text, "AAAA", authorisation_public_key)
    assert excinfo.value.code == authz.AUTHORISATION_STATEMENT_INVALID


# --------------------------------------------------------------------------- #
# Approval through the service
# --------------------------------------------------------------------------- #


def _target(session, *, kind=TargetKind.CIDR, host="10.0.0.0/24") -> Target:
    target = Target(kind=kind, host=host, state=TargetState.PENDING_VERIFICATION)
    session.add(target)
    session.flush()
    return target


def _approve(session, target, payload) -> Target:
    return approve_target_manually(
        session,
        target=target,
        actor="operator",
        authorisation_ref=payload["authorisation_ref"],
        approver_name=payload["approver_name"],
        expires_at=datetime.fromisoformat(payload["expires_at"]),
        signature=payload["signature"],
    )


def test_approval_records_the_signed_proof(session, approval):
    target = _target(session)
    payload = approval(kind="cidr", host="10.0.0.0/24")

    _approve(session, target, payload)

    assert target.state == TargetState.VERIFIED
    assert target.verification_method == VerificationMethod.MANUAL
    assert target.approved_by == "Grace Hopper"
    assert target.authorisation_ref == "SIGNED-DOC-42"
    assert json.loads(target.authorisation_statement) == {
        "approver": "Grace Hopper",
        "expires_at": payload["expires_at"],
        "host": "10.0.0.0/24",
        "kind": "cidr",
        "ref": "SIGNED-DOC-42",
        "v": authz.STATEMENT_VERSION,
    }
    assert target.authorisation_signature == payload["signature"]
    # The signed document sets the term; the approval cannot invent a longer one.
    assert target.verification_expires_at == datetime.fromisoformat(payload["expires_at"])

    entry = session.execute(
        select(AuditLog).where(AuditLog.action == "target_manually_approved")
    ).scalars().one()
    assert entry.detail["statement"] == target.authorisation_statement
    assert entry.detail["statement_sha256"] == authz.parse_statement(
        target.authorisation_statement
    ).digest
    assert entry.detail["signature_verified"] is True


def test_a_forged_signature_leaves_the_target_unverified_and_audits_it(session, approval):
    target = _target(session)
    payload = approval(kind="cidr", host="10.0.0.0/24")
    payload["signature"] = base64.b64encode(b"\x00" * 64).decode()

    with pytest.raises(AuthorisationRefused) as excinfo:
        _approve(session, target, payload)
    assert excinfo.value.code == authz.AUTHORISATION_SIGNATURE_INVALID

    assert target.state == TargetState.PENDING_VERIFICATION
    assert target.authorisation_statement is None
    assert target.verification_expires_at is None

    entry = session.execute(
        select(AuditLog).where(AuditLog.action == "target_manual_approval_refused")
    ).scalars().one()
    assert entry.detail["code"] == authz.AUTHORISATION_SIGNATURE_INVALID
    assert entry.detail["host"] == "10.0.0.0/24"


def test_a_document_for_one_range_cannot_approve_another(session, approval):
    target = _target(session, host="10.1.0.0/24")
    payload = approval(kind="cidr", host="10.0.0.0/24")

    with pytest.raises(AuthorisationRefused) as excinfo:
        _approve(session, target, payload)
    assert excinfo.value.code == authz.AUTHORISATION_SIGNATURE_INVALID
    assert target.state == TargetState.PENDING_VERIFICATION


def test_approval_cannot_outlive_the_verification_policy(session, approval):
    target = _target(session)
    payload = approval(
        kind="cidr",
        host="10.0.0.0/24",
        expires_at=datetime.now(timezone.utc) + timedelta(days=120),
    )

    with pytest.raises(ServiceError) as excinfo:
        _approve(session, target, payload)
    assert excinfo.value.code == "AUTHORISATION_TERM_TOO_LONG"
    assert target.state == TargetState.PENDING_VERIFICATION


def test_an_expired_document_is_refused(session, approval):
    target = _target(session)
    payload = approval(
        kind="cidr",
        host="10.0.0.0/24",
        expires_at=datetime.now(timezone.utc) - timedelta(hours=1),
    )

    with pytest.raises(ServiceError) as excinfo:
        _approve(session, target, payload)
    assert excinfo.value.code == "AUTHORISATION_EXPIRED"


def test_the_manual_route_is_not_for_domains(session, approval):
    target = _target(session, kind=TargetKind.DOMAIN, host="example.com")
    payload = approval(kind="ip", host="10.0.0.5")

    with pytest.raises(ServiceError) as excinfo:
        _approve(session, target, payload)
    assert excinfo.value.code == "MANUAL_APPROVAL_NOT_APPLICABLE"


# --------------------------------------------------------------------------- #
# The gate re-verifies the proof
# --------------------------------------------------------------------------- #


def _engagement(session, *targets, now=None) -> Engagement:
    moment = now or datetime.now(timezone.utc)
    engagement = Engagement(
        name="Manual authorisation",
        state=EngagementState.ACTIVE,
        allowed_profiles=["discovery"],
        not_before=moment - timedelta(days=1),
        not_after=moment + timedelta(days=1),
        authoriser_name="Ada Byron",
    )
    session.add(engagement)
    session.flush()
    for target in targets:
        session.add(EngagementTarget(engagement_id=engagement.id, target_id=target.id))
    session.flush()
    return engagement


def test_the_gate_accepts_a_properly_signed_approval(session, approval):
    target = _target(session, kind=TargetKind.IP, host="10.0.0.5")
    _approve(session, target, approval(kind="ip", host="10.0.0.5"))
    session.flush()

    scope = load_scope(session, _engagement(session, target).id)

    assert scope.verified_hosts == frozenset({"10.0.0.5"})
    assert assert_in_scope(scope, "10.0.0.5", None, Profile.DISCOVERY) is None


def test_a_manual_target_without_a_proof_no_longer_counts(session):
    """What the old endpoint produced: verified, manual, and nothing behind it."""

    now = datetime.now(timezone.utc)
    legacy = Target(
        kind=TargetKind.IP,
        host="10.0.0.5",
        state=TargetState.VERIFIED,
        verification_method=VerificationMethod.MANUAL,
        verified_at=now,
        verification_expires_at=now + timedelta(days=30),
    )
    session.add(legacy)
    session.flush()
    scope = load_scope(session, _engagement(session, legacy).id)

    assert scope.verified_hosts == frozenset()
    assert "10.0.0.5" in scope.expired_hosts


def test_an_edited_signature_removes_the_host_from_scope(session, approval):
    now = datetime.now(timezone.utc)
    witness = Target(
        kind=TargetKind.DOMAIN,
        host="example.com",
        state=TargetState.VERIFIED,
        verification_method=VerificationMethod.DNS_TXT,
        verified_at=now,
        verification_expires_at=now + timedelta(days=30),
    )
    session.add(witness)
    session.flush()
    target = _target(session, kind=TargetKind.IP, host="10.0.0.5")
    _approve(session, target, approval(kind="ip", host="10.0.0.5"))
    engagement = _engagement(session, target, witness)
    session.flush()
    assert load_scope(session, engagement.id).verified_hosts == frozenset(
        {"10.0.0.5", "example.com"}
    )

    target.authorisation_signature = base64.b64encode(b"\x00" * 64).decode()
    session.flush()

    scope = load_scope(session, engagement.id)
    assert scope.verified_hosts == frozenset({"example.com"})
    assert "10.0.0.5" in scope.expired_hosts
    with pytest.raises(ScopeViolation) as excinfo:
        assert_in_scope(scope, "10.0.0.5", None, Profile.DISCOVERY)
    assert excinfo.value.code == TARGET_VERIFICATION_EXPIRED


def test_rotating_the_trusted_key_voids_earlier_approvals(session, approval, settings):
    from tests.conftest import rekey

    target = _target(session, kind=TargetKind.IP, host="10.0.0.5")
    _approve(session, target, approval(kind="ip", host="10.0.0.5"))
    engagement = _engagement(session, target)
    session.flush()

    settings.authorisation_public_key = rekey()
    session.expire_all()

    assert load_scope(session, engagement.id).verified_hosts == frozenset()
