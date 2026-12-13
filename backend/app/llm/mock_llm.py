"""Scripted offline chat model using LangChain tool calls and structured output."""

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, override

from langchain_core.callbacks import CallbackManagerForLLMRun
from langchain_core.language_models import BaseChatModel, LanguageModelInput
from langchain_core.messages import AIMessage, BaseMessage
from langchain_core.messages.tool import ToolCall
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.runnables import Runnable
from langchain_core.tools import BaseTool
from langchain_core.utils.function_calling import convert_to_openai_tool

from app.agent.evidence import Evidence
from app.domain.enums import Severity, Verdict


@dataclass(frozen=True)
class _Scenario:
    verdict: Verdict
    severity: Severity
    confidence: float
    summary: str
    hypothesis: str
    query: str
    technique: str | None = None
    limitation: str | None = None


_SCENARIOS = {
    "ssh": _Scenario(
        Verdict.SUSPICIOUS,
        Severity.HIGH,
        0.85,
        "Repeated failed SSH logins were observed.",
        "Repeated authentication failures suggest password guessing.",
        "repeated failed SSH logins brute force",
        "T1110",
    ),
    "powershell": _Scenario(
        Verdict.SUSPICIOUS,
        Severity.HIGH,
        0.75,
        "A Windows process event recorded an encoded PowerShell command.",
        "PowerShell was invoked with encoded arguments, which merit analyst review.",
        "PowerShell encoded command",
        "T1059.001",
    ),
    "phishing": _Scenario(
        Verdict.SUSPICIOUS,
        Severity.MEDIUM,
        0.75,
        "A user opened a URL from a reported phishing email.",
        "The recorded click may be part of a phishing attempt.",
        "phishing deceptive email recipient link attachment",
        "T1566",
    ),
    "outbound": _Scenario(
        Verdict.SUSPICIOUS,
        Severity.MEDIUM,
        0.6,
        "The simulated network alert describes periodic outbound traffic.",
        "The pattern merits review for application-layer beaconing.",
        "application layer protocol command and control network traffic",
        "T1071",
        "The destination is a documentation address in a synthetic alert.",
    ),
    "scanner": _Scenario(
        Verdict.BENIGN,
        Severity.LOW,
        0.85,
        "The event describes an authorized internal scanner during scheduled maintenance.",
        "Approved internal scanning accounts for the alert.",
        "authorized internal network service discovery",
    ),
    "malformed": _Scenario(
        Verdict.INCONCLUSIVE,
        Severity.INFO,
        0.25,
        "The parser could not identify a supported log format.",
        "The available records do not establish a cause.",
        "unclassified security log event",
        limitation="No supported log records were available for a confident assessment.",
    ),
    "other": _Scenario(
        Verdict.INCONCLUSIVE,
        Severity.INFO,
        0.35,
        "The parsed records do not establish malicious activity.",
        "The activity needs additional context before a verdict can be confirmed.",
        "unclassified security log event",
        limitation="There is insufficient corroborating evidence to determine intent.",
    ),
}


def _scenario(evidence: Evidence) -> _Scenario:
    events = evidence.events()
    names = [event.event_type for event in events]
    if names.count("ssh_failed_login") >= 2:
        return _SCENARIOS["ssh"]
    if any(
        event.source == "windows_event"
        and isinstance(command := event.fields.get("CommandLine"), str)
        and "powershell" in command.lower()
        and "-encodedcommand" in command.lower()
        for event in events
    ):
        return _SCENARIOS["powershell"]
    if any(
        event.event_type == "url_click" and "phishing" in event.message.lower() for event in events
    ):
        return _SCENARIOS["phishing"]
    if any(
        event.source == "cef" and "beacon-like periodic" in event.message.lower()
        for event in events
    ):
        return _SCENARIOS["outbound"]
    if "authorized_scan" in names:
        ips = [item for item in evidence.outcomes if item.name == "lookup_ip_reputation"]
        if ips and all(getattr(item.result.data, "verdict", None) == "internal" for item in ips):
            return _SCENARIOS["scanner"]
    return _SCENARIOS["other" if any(name != "unparsed" for name in names) else "malformed"]


def _call(name: str, args: dict[str, Any], call_id: str) -> ToolCall:
    return ToolCall(name=name, args=args, id=call_id, type="tool_call")


_MAX_TOOL_CALLS = 8


class MockLLM(BaseChatModel):
    """Replay tool-call plans from observed events, with deterministic usage."""

    @property
    @override
    def _llm_type(self) -> str:
        return "astta-mock"

    @override
    def bind_tools(
        self,
        tools: Sequence[dict[str, Any] | type | Callable[..., Any] | BaseTool],
        *,
        tool_choice: str | None = None,
        **kwargs: Any,
    ) -> Runnable[LanguageModelInput, AIMessage]:
        """Bind the tool schemas used by planning and inherited structured output."""
        names = tuple(convert_to_openai_tool(tool)["function"]["name"] for tool in tools)
        return self.bind(mock_tools=names, **kwargs)

    @staticmethod
    def maximum_usage(message_count: int) -> int:
        """Bound scripted token usage before a model call starts."""
        return 48 + 7 * message_count + 24 + 5 * _MAX_TOOL_CALLS

    def _plan(self, evidence: Evidence) -> list[ToolCall]:
        if not any(item.name == "parse_logs" for item in evidence.outcomes):
            return [_call("parse_logs", {"raw_text": "USE_CURRENT_ALERT"}, "mock-parse")]
        observed = {(item.name, item.target) for item in evidence.outcomes}
        pending = sorted(evidence.lookup_targets() - observed)[:_MAX_TOOL_CALLS]
        if pending and not any(name.startswith("lookup_") for name, _ in observed):
            return [
                _call(
                    name,
                    {"ip" if name == "lookup_ip_reputation" else "url": target},
                    f"mock-rep-{i}",
                )
                for i, (name, target) in enumerate(pending, start=1)
            ]
        if not any(item.name == "retrieve_mitre_techniques" for item in evidence.outcomes):
            return [
                _call(
                    "retrieve_mitre_techniques",
                    {"query": _scenario(evidence).query, "top_k": 5},
                    "mock-mitre",
                )
            ]
        return []

    def _report(self, evidence: Evidence) -> dict[str, Any]:
        scenario = _scenario(evidence)
        notes = evidence.limitations()
        confidence = min(0.65, scenario.confidence) if notes else scenario.confidence
        if scenario.limitation:
            notes.append(scenario.limitation)
        matches = [
            {
                "technique_id": match.technique_id,
                "name": match.name,
                "tactic": match.tactics[0],
                "rationale": scenario.hypothesis,
                "evidence_ref": step_id,
            }
            for step_id, match in evidence.matches()
            if match.technique_id == scenario.technique and match.tactics
        ]
        if scenario.technique and not matches:
            notes.append("The relevant ATT&CK technique was absent from the retrieval results.")
            confidence = min(confidence, 0.65)
        return {
            "schema_version": "1.0",
            "alert_id": "runtime",
            "status": "complete",
            "verdict": scenario.verdict,
            "severity": scenario.severity,
            "confidence": confidence,
            "summary": scenario.summary,
            "root_cause_hypothesis": scenario.hypothesis,
            "iocs": [item.model_dump(mode="json") for item in evidence.best_iocs()[:30]],
            "mitre": matches[:1],
            "timeline": [item.model_dump(mode="json") for item in evidence.timeline()],
            "limitations": notes,
            "recommended_actions": [
                {
                    "priority": 1,
                    "action": "Review the original event in its operational context.",
                    "rationale": "Corroborate the alert with related events and approved activity.",
                }
            ],
            "meta": {
                "trace_id": "00000000-0000-0000-0000-000000000000",
                "model": "mock",
                "cache": "bypass",
                "total_tokens": 0,
                "cost_usd": 0,
                "duration_ms": 0,
            },
        }

    @override
    def _generate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: CallbackManagerForLLMRun | None = None,
        **kwargs: Any,
    ) -> ChatResult:
        evidence = Evidence.from_messages(messages)
        tools = kwargs.get("mock_tools", ())
        calls = (
            [_call("TriageReport", self._report(evidence), "mock-report")]
            if "TriageReport" in tools
            else [call for call in self._plan(evidence) if call["name"] in tools]
        )
        input_tokens, output_tokens = 48 + 7 * len(messages), 24 + 5 * len(calls)
        message = AIMessage(
            content="" if calls else "Ready for report synthesis.",
            tool_calls=calls,
            usage_metadata={
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
                "total_tokens": input_tokens + output_tokens,
            },
        )
        return ChatResult(generations=[ChatGeneration(message=message)])
