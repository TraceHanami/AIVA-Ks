"""Create durable event, graph, cases, actions, audit, auth and throttle state."""
import os
import re

from alembic import op

revision = "20261022_01"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS timescaledb")
    op.execute("CREATE EXTENSION IF NOT EXISTS \"uuid-ossp\"")
    op.execute("""
        CREATE TABLE IF NOT EXISTS users (
            user_id uuid PRIMARY KEY DEFAULT uuid_generate_v4(),
            username text NOT NULL UNIQUE,
            password_hash text NOT NULL,
            role text NOT NULL DEFAULT 'read_only',
            created_at timestamptz NOT NULL DEFAULT now(),
            last_login_at timestamptz,
            active boolean NOT NULL DEFAULT true
        )
    """)
    op.execute("""
        CREATE TABLE IF NOT EXISTS telemetry_event_ids (
            event_id varchar(64) PRIMARY KEY,
            occurred_at timestamptz NOT NULL
        )
    """)
    op.execute("""
        CREATE TABLE IF NOT EXISTS telemetry_events (
            occurred_at timestamptz NOT NULL,
            event_id varchar(64) NOT NULL,
            host_id varchar(255) NOT NULL,
            payload jsonb NOT NULL,
            PRIMARY KEY (occurred_at, event_id)
        )
    """)
    op.execute("SELECT create_hypertable('telemetry_events', 'occurred_at', if_not_exists => TRUE)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_telemetry_events_host_time ON telemetry_events (host_id, occurred_at DESC)")
    op.execute("SELECT add_retention_policy('telemetry_events', INTERVAL '90 days', if_not_exists => TRUE)")
    op.execute("""
        CREATE TABLE IF NOT EXISTS graph_snapshots (
            snapshot_id bigserial PRIMARY KEY,
            host_id varchar(255) NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            graph_json jsonb NOT NULL,
            state_json jsonb NOT NULL,
            risk_score double precision NOT NULL DEFAULT 0
        )
    """)
    op.execute("CREATE INDEX IF NOT EXISTS ix_graph_snapshots_latest ON graph_snapshots (host_id, created_at DESC)")
    op.execute("""
        CREATE TABLE IF NOT EXISTS case_records (
            case_id varchar(128) PRIMARY KEY,
            updated_at timestamptz NOT NULL DEFAULT now(),
            payload jsonb NOT NULL
        )
    """)
    op.execute("""
        CREATE TABLE IF NOT EXISTS response_action_records (
            action_id varchar(128) PRIMARY KEY,
            host_id varchar(255) NOT NULL,
            status varchar(32) NOT NULL,
            updated_at timestamptz NOT NULL DEFAULT now(),
            payload jsonb NOT NULL
        )
    """)
    op.execute("CREATE INDEX IF NOT EXISTS ix_response_actions_host_status ON response_action_records (host_id, status)")
    op.execute("""
        CREATE TABLE IF NOT EXISTS audit_entries (
            sequence bigserial PRIMARY KEY,
            entry_id varchar(128) NOT NULL UNIQUE,
            occurred_at timestamptz NOT NULL,
            previous_hash char(64) NOT NULL,
            record_hash char(64) NOT NULL UNIQUE,
            payload jsonb NOT NULL
        )
    """)
    op.execute("""
        CREATE OR REPLACE FUNCTION reject_audit_mutation() RETURNS trigger AS $$
        BEGIN RAISE EXCEPTION 'audit_entries is append-only'; END;
        $$ LANGUAGE plpgsql
    """)
    op.execute("DROP TRIGGER IF EXISTS audit_entries_no_mutation ON audit_entries")
    op.execute("""
        CREATE TRIGGER audit_entries_no_mutation
        BEFORE UPDATE OR DELETE ON audit_entries
        FOR EACH ROW EXECUTE FUNCTION reject_audit_mutation()
    """)
    op.execute("REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_entries FROM PUBLIC")
    app_role = os.getenv("AIVA_APP_DB_USER", "")
    if app_role:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", app_role):
            raise RuntimeError("AIVA_APP_DB_USER must be a simple PostgreSQL role name")
        role = f'"{app_role}"'
        op.execute(f"GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO {role}")
        op.execute(f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {role}")
        op.execute(f"REVOKE UPDATE, DELETE, TRUNCATE ON audit_entries FROM {role}")
        op.execute(f"GRANT SELECT, INSERT ON audit_entries TO {role}")
    op.execute("""
        CREATE TABLE IF NOT EXISTS token_revocations (
            jti varchar(128) PRIMARY KEY,
            expires_at timestamptz NOT NULL
        )
    """)
    op.execute("CREATE INDEX IF NOT EXISTS ix_token_revocations_expiry ON token_revocations (expires_at)")
    op.execute("""
        CREATE TABLE IF NOT EXISTS rate_limit_state (
            bucket_key varchar(512) PRIMARY KEY,
            attempts jsonb NOT NULL DEFAULT '[]'::jsonb,
            blocked_until timestamptz
        )
    """)
    op.execute("""
        CREATE TABLE IF NOT EXISTS websocket_tickets (
            ticket_hash char(64) PRIMARY KEY,
            username varchar(128) NOT NULL,
            role varchar(32) NOT NULL,
            origin varchar(512) NOT NULL,
            expires_at timestamptz NOT NULL,
            consumed_at timestamptz
        )
    """)
    op.execute("CREATE INDEX IF NOT EXISTS ix_websocket_tickets_expiry ON websocket_tickets (expires_at)")
    op.execute("""
        CREATE TABLE IF NOT EXISTS aiva_audit_chain_lock (
            id smallint PRIMARY KEY CHECK (id = 1),
            updated_at timestamptz NOT NULL DEFAULT now()
        )
    """)
    op.execute("INSERT INTO aiva_audit_chain_lock (id) VALUES (1) ON CONFLICT DO NOTHING")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS websocket_tickets")
    op.execute("DROP TABLE IF EXISTS rate_limit_state")
    op.execute("DROP TABLE IF EXISTS token_revocations")
    op.execute("DROP TABLE IF EXISTS audit_entries")
    op.execute("DROP FUNCTION IF EXISTS reject_audit_mutation()")
    op.execute("DROP TABLE IF EXISTS aiva_audit_chain_lock")
    op.execute("DROP TABLE IF EXISTS response_action_records")
    op.execute("DROP TABLE IF EXISTS case_records")
    op.execute("DROP TABLE IF EXISTS graph_snapshots")
    op.execute("DROP TABLE IF EXISTS telemetry_events")
    op.execute("DROP TABLE IF EXISTS telemetry_event_ids")
