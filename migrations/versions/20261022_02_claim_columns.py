"""Add atomic action claims and explicit audit lock grants."""
import os
import re

from alembic import op

revision = "20261022_02"
down_revision = "20261022_01"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE response_action_records ADD COLUMN IF NOT EXISTS execution_claimed_at timestamptz")
    op.execute("ALTER TABLE response_action_records ADD COLUMN IF NOT EXISTS rollback_claimed_at timestamptz")
    app_role = os.getenv("AIVA_APP_DB_USER", "")
    if app_role:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", app_role):
            raise RuntimeError("AIVA_APP_DB_USER must be a simple PostgreSQL role name")
        role = f'"{app_role}"'
        op.execute(f"GRANT SELECT, UPDATE ON aiva_audit_chain_lock TO {role}")
        op.execute(f"REVOKE UPDATE, DELETE, TRUNCATE ON audit_entries FROM {role}")
        op.execute(f"GRANT SELECT, INSERT ON audit_entries TO {role}")


def downgrade() -> None:
    op.execute("ALTER TABLE response_action_records DROP COLUMN IF EXISTS rollback_claimed_at")
    op.execute("ALTER TABLE response_action_records DROP COLUMN IF EXISTS execution_claimed_at")
