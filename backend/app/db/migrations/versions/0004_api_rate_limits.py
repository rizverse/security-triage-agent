"""Add shared HTTP request limits."""

from alembic import op

revision = "0004_api_rate_limits"
down_revision = "0003_caches"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Create one counter per rate-limit scope and hashed identity."""
    op.execute("""
        CREATE TABLE api_rate_limits (
            scope text NOT NULL,
            subject text NOT NULL,
            window_start bigint NOT NULL,
            hits integer NOT NULL,
            PRIMARY KEY (scope, subject)
        )
    """)


def downgrade() -> None:
    """Remove HTTP rate-limit state."""
    op.drop_table("api_rate_limits")
