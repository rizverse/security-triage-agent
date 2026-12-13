"""Create the versioned ATT&CK pgvector index."""

from alembic import op

revision = "0001_mitre_techniques"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Enable pgvector and create the technique catalog."""
    op.execute("CREATE EXTENSION IF NOT EXISTS vector")
    op.execute("""
        CREATE TABLE mitre_techniques (
            technique_id text NOT NULL,
            name text NOT NULL,
            tactics text[] NOT NULL,
            description text NOT NULL,
            platforms text[] NOT NULL,
            attack_version text NOT NULL,
            embedding_model text NOT NULL,
            embedding vector(1536) NOT NULL,
            PRIMARY KEY (attack_version, embedding_model, technique_id)
        )
    """)


def downgrade() -> None:
    """Remove the technique catalog while retaining the shared extension."""
    op.drop_table("mitre_techniques")
