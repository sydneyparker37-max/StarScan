"""manual authorisation proof

A manual IP/CIDR approval used to be two strings: a reference and a name. That
proves nothing, because the same operator could type both. The proof is now a
detached Ed25519 signature over a canonical statement, re-verified by the scope
gate on every read, so the row has to keep the statement and the signature.

Existing manual approvals have no proof and therefore stop counting; they must
be re-approved with a signed document. That is deliberate: a fail-closed
upgrade beats silently honouring a self-asserted authorisation.

Revision ID: 8a4c2d9e6f01
Revises: 6b1e0f4a9c2d
Create Date: 2026-12-08
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "8a4c2d9e6f01"
down_revision = "6b1e0f4a9c2d"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("targets", sa.Column("authorisation_statement", sa.Text(), nullable=True))
    op.add_column("targets", sa.Column("authorisation_signature", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("targets", "authorisation_signature")
    op.drop_column("targets", "authorisation_statement")
