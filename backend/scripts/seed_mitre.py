"""Seed the versioned ATT&CK catalog from enterprise STIX or the bundled fixture."""

import argparse
import json
from pathlib import Path
from typing import Literal

import httpx
from pydantic import BaseModel, Field, field_validator

from app.asyncio_compat import run_async
from app.config import Settings
from app.tools.mitre.embeddings import FakeEmbedder, configured_embedder
from app.tools.mitre.index import (
    FIXTURE_PATH,
    PostgresMitreIndex,
    embed_techniques,
    read_techniques,
)
from app.tools.mitre.models import Technique
from app.tools.network import request_json

_STIX_BASE = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack"
)


class _Reference(BaseModel):
    source_name: str
    external_id: str | None = None


class _Phase(BaseModel):
    kill_chain_name: str
    phase_name: str


class _AttackPattern(BaseModel):
    type: Literal["attack-pattern"]
    id: str
    name: str
    description: str = ""
    modified: str = ""
    revoked: bool = False
    x_mitre_deprecated: bool = False
    x_mitre_platforms: list[str] = Field(default_factory=list)
    external_references: list[_Reference] = Field(default_factory=list)
    kill_chain_phases: list[_Phase] = Field(default_factory=list)


class _Bundle(BaseModel):
    objects: list[object]

    @field_validator("objects")
    @classmethod
    def require_objects(cls, value: list[object]) -> list[object]:
        """Reject an empty STIX bundle."""
        if not value:
            raise ValueError("Empty ATT&CK bundle")
        return value


def parse_stix(bundle: object, attack_version: str) -> list[Technique]:
    """Extract active enterprise techniques and sub-techniques from a STIX bundle."""
    newest: dict[str, _AttackPattern] = {}
    for item in _Bundle.model_validate(bundle).objects:
        if not isinstance(item, dict) or item.get("type") != "attack-pattern":
            continue
        pattern = _AttackPattern.model_validate(item)
        existing = newest.get(pattern.id)
        if existing is None or existing.modified < pattern.modified:
            newest[pattern.id] = pattern

    techniques: dict[str, Technique] = {}
    for pattern in newest.values():
        if pattern.revoked or pattern.x_mitre_deprecated:
            continue
        technique_id = next(
            (
                ref.external_id
                for ref in pattern.external_references
                if ref.source_name == "mitre-attack" and ref.external_id
            ),
            None,
        )
        if technique_id is None:
            continue
        techniques[technique_id] = Technique(
            technique_id=technique_id,
            name=pattern.name,
            tactics=sorted(
                {
                    phase.phase_name
                    for phase in pattern.kill_chain_phases
                    if phase.kill_chain_name == "mitre-attack"
                }
            ),
            description=pattern.description,
            platforms=sorted(set(pattern.x_mitre_platforms)),
            attack_version=attack_version,
        )
    if not techniques:
        raise ValueError("No active enterprise techniques in the bundle")
    return [techniques[key] for key in sorted(techniques)]


async def seed(
    settings: Settings,
    *,
    offline: bool,
    stix_file: Path | None,
    output: Path | None,
) -> int:
    """Write an exported JSON catalog and/or seed the configured database atomically."""
    url = settings.database_url
    if (not url or not url.get_secret_value().strip()) and output is None:
        raise ValueError("Set DATABASE_URL or supply --output")
    if offline and stix_file is not None:
        raise ValueError("Choose --offline or --stix-file")
    async with httpx.AsyncClient(timeout=120, trust_env=False) as client:
        if offline:
            techniques = read_techniques(FIXTURE_PATH)
        else:
            version = settings.mitre_version
            bundle = (
                json.loads(stix_file.read_bytes())
                if stix_file is not None
                else await request_json(
                    client,
                    "GET",
                    f"{_STIX_BASE}/enterprise-attack-{version}.json",
                    timeout=120,
                )
            )
            techniques = parse_stix(bundle, version)

        if url and url.get_secret_value().strip():
            embedder = FakeEmbedder() if offline else configured_embedder(settings, client)
            index = PostgresMitreIndex(url, techniques[0].attack_version, embedder.model_id)
            await index.replace(await embed_techniques(techniques, embedder))
        if output is not None:
            data = [item.model_dump(mode="json") for item in techniques]
            output.write_text(
                json.dumps(data, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
                newline="\n",
            )
        return len(techniques)


def main() -> None:
    """Run the ATT&CK seed command and avoid printing provider or database secrets."""
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument(
        "--offline", action="store_true", help="Use the bundled fake-embedding catalog"
    )
    source.add_argument("--stix-file", type=Path, help="Read a local enterprise ATT&CK STIX bundle")
    parser.add_argument("--output", type=Path, help="Also export the catalog as a JSON file")
    args = parser.parse_args()
    try:
        count = run_async(
            seed(
                Settings(),
                offline=args.offline,
                stix_file=args.stix_file,
                output=args.output,
            )
        )
    except Exception as error:
        parser.exit(
            1, f"MITRE seed failed ({type(error).__name__}). Check configuration and migration.\n"
        )
    print(f"Prepared {count} ATT&CK techniques.")


if __name__ == "__main__":
    main()
