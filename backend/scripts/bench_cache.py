"""Benchmark triage caching on a reproducible offline workload."""

from collections import defaultdict
from dataclasses import dataclass

from app.agent.orchestrator import AgentOrchestrator, TriageRun
from app.api.routes_samples import list_samples
from app.asyncio_compat import run_async
from app.cache.store import MemoryCache
from app.config import ModelPrice, Settings
from app.domain.schemas import Alert
from app.observability.store import MemoryTraceStore


@dataclass(frozen=True)
class Case:
    """An alert with a known true equivalence group."""

    kind: str
    group: str
    alert: Alert


def workload() -> list[Case]:
    """Build exact repeats, timestamp/wording variants, and negative controls."""
    samples = {alert.id: alert for alert in list_samples()}
    cases = [
        Case("Unrelated / first occurrence", str(key), alert) for key, alert in samples.items()
    ]
    ssh = samples["ssh-brute-force"]
    c2 = samples["outbound-c2-style"]
    for alert in (ssh, c2):
        same_iocs = alert.raw_text.replace("Dec 13", "Nov 22") + " observed"
        cases.append(
            Case(
                "Same IOCs, reworded",
                str(alert.id),
                alert.model_copy(
                    update={"raw_text": same_iocs},
                ),
            )
        )
    other_ip = ssh.model_copy(
        update={"raw_text": ssh.raw_text.replace("203.0.113.8", "203.0.113.9")}
    )
    cases.append(Case("Different IP", "other-ip", other_ip))
    cases.extend(
        Case("Exact repeat", str(name), samples[name])
        for _ in range(3)
        for name in ("ssh-brute-force", "internal-scanner", "outbound-c2-style")
    )
    return cases


def usage(run: TriageRun) -> tuple[int, int]:
    """Compute actual input and output counts from the trace."""
    return (
        sum(step.tokens_in or 0 for step in run.trace.steps),
        sum(step.tokens_out or 0 for step in run.trace.steps),
    )


async def benchmark() -> int:
    """Run the same workload with caching bypassed and enabled."""
    configured = Settings()
    price = configured.llm_price_table.get("hypothetical-live", ModelPrice(input=1, output=4))
    settings = Settings(_env_file=None).model_copy(
        update={
            "llm_providers": "mock",
            "database_url": None,
            "otel_enabled": False,
            "cache_similarity_threshold": 0.93,
            "cache_ioc_min_overlap": 1.0,
            "log_level": "WARNING",
        }
    )
    off = AgentOrchestrator(settings, store=MemoryTraceStore(), cache_store=MemoryCache())
    on = AgentOrchestrator(settings, store=MemoryTraceStore(), cache_store=MemoryCache())
    provenance = {}
    totals: dict[str, list[int | float]] = defaultdict(lambda: [0] * 8)
    for case in workload():
        baseline = await off.run(case.alert, no_cache=True)
        cached = await on.run(case.alert)
        if baseline.report.status != "complete" or cached.report.status != "complete":
            raise RuntimeError("Benchmark expected complete mock reports.")
        row = totals[case.kind]
        row[0] += 1
        step = next(step for step in cached.trace.steps if step.name == "report_cache")
        assert isinstance(step.outputs, dict)
        kind = step.outputs["outcome"]
        if kind in {"hit_exact", "hit_semantic"}:
            row[1 if kind == "hit_exact" else 2] += 1
            if provenance.get(cached.report.meta.cached_from) != case.group:
                row[7] += 1
        else:
            provenance[cached.trace.trace_id] = case.group
        row[3] += baseline.report.meta.total_tokens
        row[4] += cached.report.meta.total_tokens
        before_in, before_out = usage(baseline)
        after_in, after_out = usage(cached)
        row[5] += baseline.report.meta.total_tokens - cached.report.meta.total_tokens
        row[6] += (
            (before_in - after_in) * price.input + (before_out - after_out) * price.output
        ) / 1_000_000

    print("Offline MockLLM. Actual mock cost is USD 0.")
    print(
        f"Hypothetical live rates per million tokens: input {price.input}, "
        f"output {price.output} USD."
    )
    print(
        "| Workload | Runs | Exact hit rate | Semantic hit rate | Tokens off | Tokens on |"
        " Saved | Hypothetical USD saved | False hits |"
    )
    print("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    total = [sum(row[column] for row in totals.values()) for column in range(8)]
    for label, row in [*totals.items(), ("Total", total)]:
        n, exact, semantic, base, cached, saved, dollars, false = row
        print(
            f"| {label} | {n} | {exact / n:.0%} | {semantic / n:.0%} | {base} | {cached} | "
            f"{saved} | {dollars:.6f} | {false} |"
        )
    return int(total[-1] != 0)


if __name__ == "__main__":
    raise SystemExit(run_async(benchmark()))
