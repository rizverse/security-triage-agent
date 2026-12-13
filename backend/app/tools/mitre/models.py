"""ATT&CK records and retrieval contracts."""

from typing import Annotated

from pydantic import Field, StringConstraints, field_validator

from app.domain.schemas import DomainModel, ToolResult

type TechniqueID = Annotated[str, StringConstraints(pattern=r"^T[0-9]{4}(\.[0-9]{3})?$")]


class Technique(DomainModel):
    """Technique or sub-technique metadata from a pinned ATT&CK release."""

    technique_id: TechniqueID
    name: str = Field(min_length=1)
    tactics: list[str]
    description: str
    platforms: list[str]
    attack_version: str = Field(pattern=r"^[0-9]+\.[0-9]+$")


class RetrievalInput(DomainModel):
    """Bounded semantic search query and requested result count."""

    query: str = Field(min_length=1, max_length=4000)
    top_k: int = Field(default=5, ge=1, le=10)

    @field_validator("query")
    @classmethod
    def trim_query(cls, value: str) -> str:
        """Reject whitespace-only queries."""
        if not (query := value.strip()):
            raise ValueError("Query must contain text")
        return query


class TechniqueMatch(DomainModel):
    """Technique matched by cosine similarity."""

    technique_id: TechniqueID
    name: str
    tactics: list[str]
    snippet: str
    score: float = Field(ge=-1, le=1, allow_inf_nan=False)

    @classmethod
    def from_technique(cls, technique: Technique, score: float) -> "TechniqueMatch":
        """Build a bounded display snippet from the technique description."""
        return cls(
            technique_id=technique.technique_id,
            name=technique.name,
            tactics=technique.tactics,
            snippet=" ".join(technique.description.split())[:320],
            score=max(-1.0, min(1.0, score)),
        )


class RetrievalResult(DomainModel):
    """Sorted ATT&CK technique matches."""

    matches: list[TechniqueMatch]


class RetrievalEnvelope(ToolResult[RetrievalResult]):
    """Validated ATT&CK tool response."""
