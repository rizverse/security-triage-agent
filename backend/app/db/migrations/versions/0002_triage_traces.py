"""Persist triage reports and their trace steps."""

from alembic import op

revision = "0002_triage_traces"
down_revision = "0001_mitre_techniques"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Create the two Phase 5 tables and their lookup indexes."""
    op.execute("""
        CREATE TABLE triage_runs (
            id uuid PRIMARY KEY,
            alert_hash text NOT NULL,
            input_redacted jsonb NOT NULL,
            report_json jsonb NOT NULL,
            status text NOT NULL,
            verdict text NOT NULL,
            severity text NOT NULL,
            cache_status text NOT NULL,
            model text NOT NULL,
            tokens_in integer NOT NULL,
            tokens_out integer NOT NULL,
            cost_usd double precision NOT NULL,
            duration_ms double precision NOT NULL,
            created_at timestamptz NOT NULL
        )
    """)
    op.execute("""
        CREATE TABLE trace_steps (
            id text NOT NULL,
            trace_id uuid NOT NULL REFERENCES triage_runs(id) ON DELETE CASCADE,
            parent_id text,
            type text NOT NULL,
            name text NOT NULL,
            input_json jsonb NOT NULL,
            output_json jsonb NOT NULL,
            status text NOT NULL,
            error text,
            provider text,
            model text,
            tokens_in integer,
            tokens_out integer,
            cost_usd double precision,
            started_at timestamptz NOT NULL,
            duration_ms double precision NOT NULL,
            cache text,
            fallback_reason text,
            PRIMARY KEY (id, trace_id),
            FOREIGN KEY (trace_id, parent_id)
                REFERENCES trace_steps(trace_id, id) DEFERRABLE INITIALLY DEFERRED
        )
    """)
    op.create_index("ix_triage_runs_alert_hash", "triage_runs", ["alert_hash"])
    op.create_index("ix_triage_runs_created_at", "triage_runs", ["created_at"])
    op.create_index("ix_trace_steps_trace_id", "trace_steps", ["trace_id"])


def downgrade() -> None:
    """Remove the Phase 5 trace and report tables."""
    op.drop_table("trace_steps")
    op.drop_table("triage_runs")
