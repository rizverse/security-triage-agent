"""Associate report claims with the successful tool results that support them."""

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from langchain_core.messages import BaseMessage, HumanMessage, ToolMessage
from pydantic import ValidationError

from app.agent.prompts import unwrap_data, wrap_data
from app.domain.enums import IOCType, Reputation
from app.domain.schemas import IOC, TimelineEvent, ToolResult, TriageReport
from app.tools.log_parser import ParseLogsResult
from app.tools.log_parser.models import NormalizedEvent
from app.tools.mitre.models import RetrievalEnvelope, TechniqueMatch
from app.tools.reputation.models import IPInput, ReputationEnvelope, URLInput

type Envelope = ParseLogsResult | ReputationEnvelope | RetrievalEnvelope | ToolResult[None]

SCHEMAS: dict[str, type[ParseLogsResult] | type[ReputationEnvelope] | type[RetrievalEnvelope]] = {
    "parse_logs": ParseLogsResult,
    "lookup_ip_reputation": ReputationEnvelope,
    "lookup_url_reputation": ReputationEnvelope,
    "retrieve_mitre_techniques": RetrievalEnvelope,
}
_REPUTATION = frozenset({"lookup_ip_reputation", "lookup_url_reputation"})


def canonical_target(name: str, value: str) -> str:
    """Match an IOC using the same validation and canonicalization as its tool."""
    if name == "lookup_ip_reputation":
        return IPInput(ip=value).ip
    return URLInput(url=value).url


@dataclass(frozen=True)
class Outcome:
    """The result presented to the model with an assigned evidence ID."""

    name: str
    step_id: str
    result: Envelope
    target: str | None = None

    def as_data(self) -> dict[str, object]:
        """Return the provider-neutral content for a tool outcome."""
        return {
            "name": self.name,
            "step_id": self.step_id,
            "target": self.target,
            "result": self.result.model_dump(mode="json"),
        }

    def tool_message(self, call_id: str) -> ToolMessage:
        """Keep untrusted result text delimited in the model conversation."""
        return ToolMessage(
            name=self.name,
            tool_call_id=call_id,
            content=wrap_data(self.as_data(), "TOOL_DATA"),
            status="success" if self.result.ok else "error",
        )


class Evidence:
    """Inspect the unique tool outcomes for one run."""

    def __init__(self) -> None:
        self.outcomes: list[Outcome] = []

    def synthesis_message(self) -> HumanMessage:
        """Pass gathered evidence without transferring provider-specific tool protocol."""
        return HumanMessage(
            content=wrap_data({"evidence": [item.as_data() for item in self.outcomes]}, "TOOL_DATA")
        )

    @classmethod
    def from_messages(cls, messages: list[BaseMessage]) -> "Evidence":
        """Reconstruct evidence from either tool history or a synthesis snapshot."""
        evidence = cls()
        seen: set[str] = set()
        for message in messages:
            if not isinstance(message.content, str) or not message.content.startswith(
                "<TOOL_DATA>"
            ):
                continue
            data = unwrap_data(message.content, "TOOL_DATA")
            items = data.get("evidence") if isinstance(message, HumanMessage) else [data]
            if not isinstance(items, list):
                continue
            for item in items:
                if not isinstance(item, dict):
                    continue
                name, step_id, target = item.get("name"), item.get("step_id"), item.get("target")
                if not isinstance(name, str) or not isinstance(step_id, str) or step_id in seen:
                    continue
                schema: type[Any] = SCHEMAS.get(name, ToolResult[None])
                try:
                    result = schema.model_validate(item.get("result"))
                except ValidationError:
                    continue
                evidence.outcomes.append(
                    Outcome(
                        name,
                        step_id,
                        result,
                        target if isinstance(target, str) else None,
                    )
                )
                seen.add(step_id)
        return evidence

    def events(self) -> list[NormalizedEvent]:
        """Read normalized events from successful parser results."""
        return [
            event
            for outcome in self.outcomes
            if isinstance(outcome.result, ParseLogsResult)
            and outcome.result.ok
            and outcome.result.data is not None
            for event in outcome.result.data.events
        ]

    def timeline(self) -> list[TimelineEvent]:
        """Summarize parsed events without copying untrusted messages to the timeline."""
        labels = {
            "ssh_failed_login": "Failed SSH login recorded.",
            "ssh_accepted_login": "Successful SSH login recorded.",
            "url_click": "URL click recorded.",
            "authorized_scan": "Authorized scanner event recorded.",
        }
        timeline = []
        for event in self.events()[:10]:
            try:
                timestamp = datetime.fromisoformat(event.timestamp or "")
            except ValueError:
                timestamp = None
            timeline.append(
                TimelineEvent(
                    ts=timestamp,
                    event=labels.get(event.event_type, f"Parsed a {event.source.value} record."),
                )
            )
        return timeline

    def parsed_iocs(self) -> list[IOC]:
        """Read reportable indicators with their original parser evidence."""
        findings = {}
        for outcome in self.outcomes:
            result = outcome.result
            if not isinstance(result, ParseLogsResult) or not result.ok or result.data is None:
                continue
            for entry in [*result.data.iocs, *result.data.internal]:
                if entry.type == "port":
                    continue
                kind = IOCType(entry.type)
                key = kind, entry.refanged
                if key not in findings:
                    findings[key] = IOC(
                        type=kind,
                        value=entry.refanged,
                        reputation=Reputation.UNKNOWN,
                        evidence_ref=outcome.step_id,
                    )
        return [findings[key] for key in sorted(findings)]

    def lookup_targets(self) -> set[tuple[str, str]]:
        """Return eligible canonical reputation targets from parser evidence."""
        targets = set()
        for item in self.parsed_iocs():
            if item.type not in {IOCType.IP, IOCType.URL, IOCType.DOMAIN}:
                continue
            name = "lookup_ip_reputation" if item.type == IOCType.IP else "lookup_url_reputation"
            try:
                targets.add((name, canonical_target(name, item.value)))
            except ValueError:
                continue
        return targets

    def supported_iocs(self) -> list[IOC]:
        """Combine parser evidence with successful reputation results."""
        lookups = {
            (item.name, item.target): item
            for item in self.outcomes
            if isinstance(item.result, ReputationEnvelope)
            and item.result.ok
            and item.result.data
            and item.result.data.verdict not in {"internal", "unknown"}
        }
        upgraded = []
        for ioc in self.parsed_iocs():
            if ioc.type not in {IOCType.IP, IOCType.URL, IOCType.DOMAIN}:
                continue
            name = "lookup_ip_reputation" if ioc.type == IOCType.IP else "lookup_url_reputation"
            try:
                outcome = lookups.get((name, canonical_target(name, ioc.value)))
            except ValueError:
                continue
            if outcome and isinstance(outcome.result, ReputationEnvelope) and outcome.result.data:
                upgraded.append(
                    IOC(
                        type=ioc.type,
                        value=ioc.value,
                        reputation=Reputation(outcome.result.data.verdict),
                        evidence_ref=outcome.step_id,
                    )
                )
        return upgraded

    def best_iocs(self) -> list[IOC]:
        """Prefer known reputation over parser-only presence for each IOC."""
        return list(
            {
                (item.type, item.value): item
                for item in [
                    *self.parsed_iocs(),
                    *self.supported_iocs(),
                ]
            }.values()
        )

    def matches(self) -> list[tuple[str, TechniqueMatch]]:
        """Return retrieved techniques and the step that returned each one."""
        return [
            (item.step_id, match)
            for item in self.outcomes
            if isinstance(item.result, RetrievalEnvelope) and item.result.ok and item.result.data
            for match in item.result.data.matches
        ]

    def limitations(self) -> list[str]:
        """Make failed and unknown tool outcomes visible without raw provider errors."""
        notes = set()
        for item in self.outcomes:
            result = item.result
            unknown = (
                isinstance(result, ReputationEnvelope)
                and result.data is not None
                and result.data.verdict == "unknown"
            )
            no_matches = (
                isinstance(result, RetrievalEnvelope)
                and result.data is not None
                and not result.data.matches
            )
            if not result.ok or unknown or no_matches:
                label = item.name if item.name in SCHEMAS else "requested tool"
                notes.add(f"{label} did not provide usable evidence.")
        return sorted(notes)

    def validate_citations(self, report: TriageReport) -> None:
        """Require typed claims to agree with the tool data they cite."""
        iocs = {
            (item.type, item.value, item.reputation, item.evidence_ref)
            for item in [*self.parsed_iocs(), *self.supported_iocs()]
        }
        for item in report.iocs:
            if (item.type, item.value, item.reputation, item.evidence_ref) not in iocs:
                raise ValueError("An IOC claim is not supported by its cited tool result.")

        mappings = {(step_id, match.technique_id): match for step_id, match in self.matches()}
        for mapping in report.mitre:
            match = mappings.get((mapping.evidence_ref, mapping.technique_id))
            tactic = mapping.tactic.lower().strip().replace(" ", "-")
            if match is None or match.name != mapping.name or tactic not in match.tactics:
                raise ValueError("An ATT&CK claim is not supported by its cited retrieval result.")
