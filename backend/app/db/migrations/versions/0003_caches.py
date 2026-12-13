"""Add versioned exact, semantic and tool-result caches."""

from alembic import op

from app.config import Settings

revision = "0003_caches"
down_revision = "0002_triage_traces"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Create both cache tables and a cosine HNSW index for the configured dimension."""
    dimension = Settings().cache_embedding_dimension
    op.execute("""
        CREATE TABLE semantic_cache (
            id text PRIMARY KEY,
            namespace text NOT NULL,
            alert_embedding vector,
            ioc_set text[] NOT NULL,
            context_set text[] NOT NULL,
            report_json jsonb NOT NULL,
            prompt_version text NOT NULL,
            schema_version text NOT NULL,
            model_config_id text NOT NULL,
            embedding_model text NOT NULL,
            embedding_dimension integer NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            expires_at timestamptz NOT NULL,
            hit_count bigint NOT NULL DEFAULT 0,
            last_hit_at timestamptz,
            CHECK (alert_embedding IS NULL OR vector_dims(alert_embedding) = embedding_dimension)
        )
    """)
    op.execute(f"""
        CREATE INDEX ix_semantic_cache_embedding ON semantic_cache USING hnsw
        ((alert_embedding::vector({dimension})) vector_cosine_ops)
        WHERE embedding_dimension = {dimension} AND alert_embedding IS NOT NULL
    """)
    op.execute("CREATE INDEX ix_semantic_cache_namespace ON semantic_cache (namespace, expires_at)")
    op.execute("""
        CREATE TABLE tool_cache (
            key text PRIMARY KEY,
            tool text NOT NULL,
            provider text,
            result_json jsonb NOT NULL,
            versions jsonb NOT NULL,
            expires_at timestamptz NOT NULL
        )
    """)
    op.execute("CREATE INDEX ix_tool_cache_expiry ON tool_cache (expires_at)")


def downgrade() -> None:
    """Drop the cache tables and their indexes."""
    op.drop_table("tool_cache")
    op.drop_table("semantic_cache")
