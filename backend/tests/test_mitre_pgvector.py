import pytest

from app.config import Settings
from app.tools.executor import ToolExecutor
from app.tools.mitre import MitreRetriever
from app.tools.mitre.embeddings import FakeEmbedder
from app.tools.mitre.index import PostgresMitreIndex


@pytest.mark.asyncio
async def test_seeded_pgvector_index_matches_offline_results() -> None:
    settings = Settings()
    url = settings.database_url
    if url is None or not url.get_secret_value().strip():
        pytest.skip("DATABASE_URL is unset")
    embedder = FakeEmbedder()
    index = PostgresMitreIndex(url, settings.mitre_version, embedder.model_id)
    retriever = MitreRetriever(index, embedder, ToolExecutor(), provider="pgvector")
    result = await retriever.retrieve("repeated failed SSH logins", 3)
    assert result.ok and result.data is not None, "Apply the migration and seed the offline fixture"
    assert result.data.matches[0].technique_id == "T1110"
    assert {"T1110", "T1059.001"} <= await index.allowed_technique_ids()
