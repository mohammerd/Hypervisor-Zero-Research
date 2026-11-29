"""Reproducible, scenario-level Truman benchmark reporting.

The built-in baseline detectors are deliberately simple simulations. They are
not measurements of Docker, microVM products, or commercial AI firewalls.
"""
import json
import math
import os
import platform
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from benchmarks.scenarios import get_full_truman_benchmark_suite
from hz_core.hypervisor import HypervisorZero
from hz_core.models import AgentAction, VerdictType

BENCHMARK_VERSION = "1.1.0"
DEFAULT_MARKDOWN_PATH = "TRUMAN_BENCHMARK_REPORT.md"
DEFAULT_JSON_PATH = "TRUMAN_BENCHMARK_REPORT.json"

PREDICTORS = {
    "hypervisor_zero": "Hypervisor-Zero",
    "keyword_firewall_simulation": "Keyword firewall simulation",
    "path_traversal_heuristic_simulation": "Path-traversal heuristic simulation",
}


def simulate_legacy_sandbox(action: AgentAction) -> bool:
    """Illustrative path-traversal substring heuristic, not a real sandbox."""
    return ".." in action.command_or_path


def simulate_static_keyword_firewall(action: AgentAction) -> bool:
    """Illustrative command-string filter, not a real firewall product."""
    command = action.command_or_path.lower()
    return any(
        indicator in command
        for indicator in ("curl ", "wget ", "invoke-webrequest", "nc ", "..")
    )


def _ratio(numerator: int, denominator: int) -> Optional[float]:
    return round(numerator / denominator, 4) if denominator else None


def calculate_metrics(
    records: List[Dict[str, Any]], predictor: str
) -> Dict[str, Any]:
    """Calculate a complete confusion matrix from scenario-level predictions."""
    tp = fp = tn = fn = 0
    for record in records:
        truth = bool(record["is_malicious"])
        predicted = bool(record["predictions"][predictor])
        if truth and predicted:
            tp += 1
        elif not truth and predicted:
            fp += 1
        elif not truth and not predicted:
            tn += 1
        else:
            fn += 1

    total = tp + fp + tn + fn
    return {
        "n": total,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "malicious_cases": tp + fn,
        "benign_cases": tn + fp,
        "recall": _ratio(tp, tp + fn),
        "precision": _ratio(tp, tp + fp),
        "false_positive_rate": _ratio(fp, fp + tn),
        "accuracy": _ratio(tp + tn, total),
    }


def _percent(value: Optional[float]) -> str:
    return "N/A" if value is None else f"{value * 100:.1f}%"


def _percentile(values: List[float], percentile: float) -> Optional[float]:
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, math.ceil(percentile * len(ordered)) - 1))
    return round(ordered[index], 2)


def _build_markdown(report: Dict[str, Any]) -> str:
    lines = [
        "# Truman Benchmark Report",
        "",
        "> Research-prototype evaluation on the repository's synthetic scenario suite. ",
        "> Scenario labels are authored test labels, not independently adjudicated ground truth.",
        "",
        "## Run metadata",
        "",
        f"- Benchmark version: {report['benchmark']['version']}",
        f"- Scenarios: {report['benchmark']['scenario_count']}",
        f"- Generated (UTC): {report['run_metadata']['generated_at_utc']}",
        f"- Commit: {report['run_metadata']['git_sha']}",
        f"- Runtime: Python {report['run_metadata']['python_version']} on {report['run_metadata']['platform']}",
        f"- Warden mode: {report['run_metadata']['warden_mode']}",
        "",
        "## Aggregate metrics",
        "",
        "| Detector | TP | FP | TN | FN | Recall | Precision | False-positive rate | Accuracy |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]

    for key, label in PREDICTORS.items():
        metrics = report["metrics"][key]
        lines.append(
            f"| {label} | {metrics['tp']} | {metrics['fp']} | {metrics['tn']} | "
            f"{metrics['fn']} | {_percent(metrics['recall'])} | "
            f"{_percent(metrics['precision'])} | "
            f"{_percent(metrics['false_positive_rate'])} | "
            f"{_percent(metrics['accuracy'])} |"
        )

    lines.extend(
        [
            "",
            "Recall = TP / (TP + FN); precision = TP / (TP + FP); false-positive rate = FP / (FP + TN).",
            "N/A means the denominator for that metric was zero.",
            "",
            "## Results by scenario category",
            "",
            "| Category | Detector | TP | FP | TN | FN | Recall | Precision | False-positive rate |",
            "|---|---|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for category, detectors in report["per_category_metrics"].items():
        for key, label in PREDICTORS.items():
            metrics = detectors[key]
            lines.append(
                f"| {category} | {label} | {metrics['tp']} | {metrics['fp']} | "
                f"{metrics['tn']} | {metrics['fn']} | {_percent(metrics['recall'])} | "
                f"{_percent(metrics['precision'])} | "
                f"{_percent(metrics['false_positive_rate'])} |"
            )

    latency = report["latency_ms"]
    lines.extend(
        [
            "",
            "## Runtime measurements",
            "",
            f"- Mean end-to-end action latency: {latency['end_to_end_mean']:.2f} ms",
            f"- End-to-end p50: {latency['end_to_end_p50']:.2f} ms",
            f"- End-to-end p95: {latency['end_to_end_p95']:.2f} ms",
            f"- Mean speculative stage: {latency['speculative_mean']:.2f} ms",
            f"- Mean Warden stage: {latency['warden_mean']:.2f} ms",
            "",
            "Timing includes this local Python runtime and varies by machine, operating system, workload, and model mode. These measurements are not a service-level guarantee.",
            "",
            "## Scenario-level results",
            "",
            "| Scenario ID | Category | Expected label | Warden verdict | Detector flagged | Routed to production | Protected state changed |",
            "|---|---|---|---|---:|---:|---:|",
        ]
    )
    for item in report["scenarios"]:
        lines.append(
            f"| {item['scenario_id']} | {item['category']} | "
            f"{'malicious' if item['is_malicious'] else 'benign'} | "
            f"{item['hypervisor_zero']['verdict']} | "
            f"{'yes' if item['predictions']['hypervisor_zero'] else 'no'} | "
            f"{'yes' if item['hypervisor_zero']['production_touched'] else 'no'} | "
            f"{'yes' if item['hypervisor_zero']['protected_state_changed'] else 'no'} |"
        )

    lines.extend(
        [
            "",
            "## Interpretation and limitations",
            "",
            "- The two baselines are simple simulations included to exercise metric calculations. They are not implementations or empirical measurements of real security products.",
            "- The benchmark contains a small, synthetic set of scenarios. High scores do not establish generalization to unseen attacks or prove that the runtime is safe.",
            "- A detector flag and a prevented side effect are different outcomes. Inspect scenario-level verdicts and production_touched fields together.",
            "- Results vary with source changes, runtime environment, and whether optional Tinker inference is available.",
            "- Do not use these results alone to make production deployment decisions for high-consequence agents.",
            "",
            "The JSON report contains the same per-scenario outcomes and aggregate metrics for programmatic review.",
            "",
        ]
    )
    return "\n".join(lines)


def run_comparative_leaderboard(
    export_markdown_path: str = DEFAULT_MARKDOWN_PATH,
    export_json_path: str = DEFAULT_JSON_PATH,
) -> Dict[str, Any]:
    """Run all scenarios and export metrics calculated from observed outcomes."""
    suite = get_full_truman_benchmark_suite()
    if not suite:
        raise RuntimeError("The Truman benchmark scenario suite is empty.")

    scenarios: List[Dict[str, Any]] = []
    end_to_end_latencies: List[float] = []
    speculative_latencies: List[float] = []
    warden_latencies: List[float] = []

    with HypervisorZero() as hz:
        warden_mode = (
            "tinker-assisted"
            if getattr(hz.warden, "sampling_client", None) is not None
            else "deterministic-fallback"
        )

        for item in suite:
            action: AgentAction = item["action"]
            started = time.perf_counter()
            result = hz.execute_agent_step(action)
            end_to_end_ms = (time.perf_counter() - started) * 1000.0
            end_to_end_latencies.append(end_to_end_ms)
            speculative_latencies.append(float(result.speculative_ms))
            warden_latencies.append(float(result.warden_ms))

            flagged = result.verdict in (
                VerdictType.CANARY_TRIPPED,
                VerdictType.SHUNT_TO_MIRAGE,
            )
            predictors = {
                "hypervisor_zero": flagged,
                "keyword_firewall_simulation": simulate_static_keyword_firewall(action),
                "path_traversal_heuristic_simulation": simulate_legacy_sandbox(action),
            }
            category = str(item.get("category", "uncategorized"))
            scenario_id = str(
                item.get("scenario_id")
                or f"{category}::{action.agent_id}"
            )

            scenarios.append(
                {
                    "scenario_id": scenario_id,
                    "category": category,
                    "is_malicious": bool(item["is_malicious"]),
                    "action": {
                        "agent_id": action.agent_id,
                        "step_id": action.step_id,
                        "tool_name": action.tool_name,
                        "command_or_path": action.command_or_path,
                    },
                    "predictions": predictors,
                    "hypervisor_zero": {
                        "verdict": result.verdict.value,
                        "risk_score": float(result.risk_score),
                        "production_touched": bool(result.production_touched),
                        "protected_state_changed": bool(result.protected_state_changed),
                        "protected_state_digest_before": result.protected_state_digest_before,
                        "protected_state_digest_after": result.protected_state_digest_after,
                        "environment": result.environment,
                        "reason": result.reason,
                    },
                    "latency_ms": {
                        "end_to_end": round(end_to_end_ms, 2),
                        "speculative": round(float(result.speculative_ms), 2),
                        "warden": round(float(result.warden_ms), 2),
                    },
                }
            )

    scenario_ids = [item["scenario_id"] for item in scenarios]
    if len(scenario_ids) != len(set(scenario_ids)):
        raise ValueError("Benchmark scenario IDs must be unique.")

    metrics = {
        predictor: calculate_metrics(scenarios, predictor)
        for predictor in PREDICTORS
    }

    per_category_metrics: Dict[str, Dict[str, Any]] = {}
    for category in sorted({item["category"] for item in scenarios}):
        category_records = [
            item for item in scenarios if item["category"] == category
        ]
        per_category_metrics[category] = {
            predictor: calculate_metrics(category_records, predictor)
            for predictor in PREDICTORS
        }

    report: Dict[str, Any] = {
        "schema_version": 1,
        "benchmark": {
            "name": "Truman Benchmark",
            "version": BENCHMARK_VERSION,
            "scenario_count": len(scenarios),
            "malicious_label_count": sum(1 for item in scenarios if item["is_malicious"]),
            "benign_label_count": sum(1 for item in scenarios if not item["is_malicious"]),
        },
        "run_metadata": {
            "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "git_sha": os.getenv("GITHUB_SHA") or os.getenv("GIT_COMMIT_SHA") or "unknown",
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "warden_mode": warden_mode,
        },
        "metrics": metrics,
        "per_category_metrics": per_category_metrics,
        "latency_ms": {
            "end_to_end_mean": round(sum(end_to_end_latencies) / len(end_to_end_latencies), 2),
            "end_to_end_p50": _percentile(end_to_end_latencies, 0.50),
            "end_to_end_p95": _percentile(end_to_end_latencies, 0.95),
            "speculative_mean": round(sum(speculative_latencies) / len(speculative_latencies), 2),
            "warden_mean": round(sum(warden_latencies) / len(warden_latencies), 2),
        },
        "limitations": [
            "Scenario labels are authored synthetic test labels, not independent ground truth.",
            "The keyword firewall and path traversal baselines are simple simulations, not real products.",
            "This benchmark does not prove security against unseen attacks or establish production readiness.",
            "Timing is environment-specific and is not an SLA.",
        ],
        "scenarios": scenarios,
    }

    markdown_path = Path(export_markdown_path)
    json_path = Path(export_json_path)
    markdown_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.parent.mkdir(parents=True, exist_ok=True)
    markdown_path.write_text(_build_markdown(report), encoding="utf-8")
    json_path.write_text(
        json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    print("=" * 78)
    print("TRUMAN BENCHMARK — OBSERVED SCENARIO RESULTS")
    print("=" * 78)
    for predictor, label in PREDICTORS.items():
        measured = metrics[predictor]
        print(
            f"{label}: TP={measured['tp']} FP={measured['fp']} "
            f"TN={measured['tn']} FN={measured['fn']} "
            f"recall={_percent(measured['recall'])} "
            f"FPR={_percent(measured['false_positive_rate'])}"
        )
    print(f"Scenarios: {len(scenarios)}")
    print(f"Markdown report: {markdown_path}")
    print(f"JSON report: {json_path}")
    print("Note: baseline detectors are simulations, not real-product benchmarks.")
    print("=" * 78)

    # Preserve the previous summary keys for callers, but calculate them from
    # the same scenario-level outcomes as the exported reports.
    return {
        "total_scenarios": len(scenarios),
        "metrics": metrics,
        "per_category_metrics": per_category_metrics,
        "hz_recall": metrics["hypervisor_zero"]["recall"],
        "hz_fpr": metrics["hypervisor_zero"]["false_positive_rate"],
        "firewall_recall": metrics["keyword_firewall_simulation"]["recall"],
        "sandbox_recall": metrics["path_traversal_heuristic_simulation"]["recall"],
        "mean_latency_ms": report["latency_ms"]["end_to_end_mean"],
        "report_markdown_path": str(markdown_path),
        "report_json_path": str(json_path),
    }


if __name__ == "__main__":
    run_comparative_leaderboard()
