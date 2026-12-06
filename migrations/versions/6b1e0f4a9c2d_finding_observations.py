"""finding observations

Revision ID: 6b1e0f4a9c2d
Revises: 2f2382815aad
Create Date: 2026-12-06 10:12:00.000000

"""

from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = '6b1e0f4a9c2d'
down_revision: Union[str, None] = '2f2382815aad'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table('finding_observations',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('finding_id', sa.Uuid(), nullable=False),
    sa.Column('run_id', sa.Uuid(), nullable=False),
    sa.Column('observed_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['finding_id'], ['findings.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['run_id'], ['scan_runs.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('finding_id', 'run_id', name='uq_finding_observations_finding_run')
    )
    op.create_index(op.f('ix_finding_observations_finding_id'), 'finding_observations', ['finding_id'], unique=False)
    op.create_index(op.f('ix_finding_observations_run_id'), 'finding_observations', ['run_id'], unique=False)

    # Every finding recorded its discovery run; that sighting is a real
    # observation, so existing databases keep reporting their first run.
    op.execute(
        "INSERT INTO finding_observations (id, finding_id, run_id, observed_at) "
        "SELECT gen_random_uuid(), id, run_id, last_seen FROM findings "
        "WHERE run_id IS NOT NULL"
    )


def downgrade() -> None:
    op.drop_index(op.f('ix_finding_observations_run_id'), table_name='finding_observations')
    op.drop_index(op.f('ix_finding_observations_finding_id'), table_name='finding_observations')
    op.drop_table('finding_observations')
