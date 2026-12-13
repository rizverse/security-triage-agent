import json
from pathlib import Path

import httpx
import pytest
import respx
from pydantic import SecretStr

from app.config import Settings
from app.tools.executor import ToolExecutor
from app.tools.mitre import MitreRetriever, allowed_technique_ids, retrieve_mitre_techniques
from app.tools.mitre.embeddings import DIMENSIONS, OPENAI_EMBEDDINGS, FakeEmbedder, OpenAIEmbedder
from app.tools.mitre.index import FIXTURE_PATH, MemoryMitreIndex
from app.tools.mitre.models import RetrievalEnvelope
from scripts.seed_mitre import parse_stix, seed


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("repeated failed SSH logins", "T1110"),
        ("PowerShell encoded command", "T1059.001"),
    ],
)
async def test_fixture_retrieval_is_deterministic(query: str, expected: str) -> None:
    embedder = FakeEmbedder()
    index = MemoryMitreIndex.from_json(FIXTURE_PATH, embedder)
    retriever = MitreRetriever(index, embedder, ToolExecutor(clock=lambda: 0))
    result = await retriever.retrieve(query, 3)
    assert result.ok and result.data is not None
    assert result.data.matches[0].technique_id == expected
    assert result == await retriever.retrieve(query, 3)
    assert 35 <= len(await index.allowed_technique_ids()) <= 45
    assert (await retriever.retrieve(query, 11)).error == "invalid_input"


@pytest.mark.asyncio
async def test_tool_uses_matching_fixture_ids(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "")
    response = await retrieve_mitre_techniques.ainvoke(
        {"query": "repeated failed SSH logins", "top_k": 1}
    )
    result = RetrievalEnvelope.model_validate_json(response)
    assert result.data is not None and result.data.matches[0].technique_id == "T1110"
    assert {"T1110", "T1059.001", "T1566", "T1071", "T1078", "T1021", "T1486"} <= (
        await allowed_technique_ids()
    )


def _pattern(technique_id: str, **updates: object) -> dict[str, object]:
    return {
        "type": "attack-pattern",
        "id": f"attack-pattern--{technique_id}",
        "name": "Fixture technique",
        "description": "Fixture description",
        "x_mitre_platforms": ["Windows"],
        "kill_chain_phases": [
            {"kill_chain_name": "mitre-attack", "phase_name": "execution"},
            {"kill_chain_name": "another-chain", "phase_name": "ignored"},
        ],
        "external_references": [{"source_name": "mitre-attack", "external_id": technique_id}],
        **updates,
    }


def test_parse_stix_filters_non_enterprise_inactive_and_duplicate_versions() -> None:
    techniques = parse_stix(
        {
            "objects": [
                _pattern("T1110"),
                _pattern("T1059.001", x_mitre_is_subtechnique=True),
                _pattern("T1071", x_mitre_deprecated=True),
                _pattern("T1021", modified="2024-01-01T12:00:00Z"),
                _pattern("T1021", modified="2025-01-01T12:00:00Z", revoked=True),
                _pattern(
                    "T1234",
                    external_references=[{"source_name": "another", "external_id": "T1234"}],
                ),
                {"type": "malware"},
            ],
        },
        "18.1",
    )
    assert [item.technique_id for item in techniques] == ["T1059.001", "T1110"]
    assert all(item.attack_version == "18.1" for item in techniques)
    assert techniques[0].tactics == ["execution"]
    assert techniques[0].platforms == ["Windows"]


@pytest.mark.asyncio
async def test_seed_uses_pinned_enterprise_bundle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("DATABASE_URL", "")
    output = tmp_path / "catalog.json"
    with respx.mock as mock:
        endpoint = (
            "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
            "enterprise-attack/enterprise-attack-18.1.json"
        )
        mock.get(endpoint).respond(200, json={"objects": [_pattern("T1110")]})
        count = await seed(Settings(), offline=False, stix_file=None, output=output)
    assert count == 1
    assert json.loads(output.read_text(encoding="utf-8"))[0]["technique_id"] == "T1110"


@pytest.mark.asyncio
async def test_openai_embeddings_use_fixed_endpoint_and_validate_order() -> None:
    vector = [1.0, *([0.0] * (DIMENSIONS - 1))]
    other = list(reversed(vector))
    async with httpx.AsyncClient() as client, respx.mock as mock:
        route = mock.post(OPENAI_EMBEDDINGS).respond(
            200,
            json={
                "data": [{"index": 1, "embedding": other}, {"index": 0, "embedding": vector}],
            },
        )
        embedder = OpenAIEmbedder(client, SecretStr("fixture-key"), "text-embedding-3-small", 1)
        assert await embedder.embed(["one", "two"]) == [vector, other]
    request = route.calls.last.request
    assert json.loads(request.content) == {
        "input": ["one", "two"],
        "model": "text-embedding-3-small",
        "dimensions": DIMENSIONS,
    }
