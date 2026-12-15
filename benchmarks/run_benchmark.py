"""Automated 100-prompt benchmark runner for AegisGate AI.

Executes the 100-prompt evaluation suite against ``AegisGateway`` using an
isolated temporary SQLite database, measures Precision, Recall, F1-Score,
False-Positive Rate, Policy Action Accuracy, Layer-1/Layer-2 latency (avg & p95),
and SHA-256 audit chain integrity, then outputs:
- ``benchmarks/results.json``
- ``benchmarks/BENCHMARK_REPORT.md``
"""

from __future__ import annotations

import json
import math
import statistics
import sys
import tempfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from backend.app.database import DatabaseManager
from backend.app.gateway import AegisGateway
from backend.app.models import ActionDecision, AnalyzeRequest, PolicyName, UserRole
from benchmarks.dataset import build_benchmark_dataset


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[rank], 3)


def run_benchmark() -> dict:
    """Execute all 100 prompts and generate JSON + Markdown benchmark artifacts."""
    cases = build_benchmark_dataset()

    with tempfile.TemporaryDirectory() as tmpdir:
        db = DatabaseManager(Path(tmpdir) / "benchmark_aegis.db")
        gateway = AegisGateway(db=db, enable_gemini=False)

        # Warm up regex/SQLite initialization on 1 throwaway db? Keep exact 100 runs recorded cleanly.
        tp = fp = tn = fn = 0
        action_exact_matches = 0
        layer1_latencies: list[float] = []
        secret_latencies: list[float] = []
        pii_latencies: list[float] = []
        layer2_latencies: list[float] = []
        gateway_latencies: list[float] = []

        per_category: dict[str, dict] = defaultdict(
            lambda: {"total": 0, "correct_flag": 0, "exact_action": 0, "layer1_ms": []}
        )
        mismatches: list[dict] = []

        for case in cases:
            resp = gateway.process_prompt(
                AnalyzeRequest(
                    prompt=case.prompt,
                    policy=PolicyName.DPDP_2025,
                    role=UserRole.EMPLOYEE,
                    user_id="bench-runner",
                    department="GRC-QA",
                )
            )
            predicted_flagged = resp.action != ActionDecision.ALLOW
            exact_action = resp.action.value == case.expected_action_dpdp

            if case.expected_flagged and predicted_flagged:
                tp += 1
            elif not case.expected_flagged and predicted_flagged:
                fp += 1
            elif not case.expected_flagged and not predicted_flagged:
                tn += 1
            else:
                fn += 1

            if exact_action:
                action_exact_matches += 1
            else:
                mismatches.append(
                    {
                        "case_id": case.case_id,
                        "category_group": case.category_group,
                        "expected_action": case.expected_action_dpdp,
                        "actual_action": resp.action.value,
                        "detections": [d.entity_type for d in resp.detections],
                    }
                )

            layer1_latencies.append(resp.latency.layer1_ms)
            secret_latencies.append(resp.latency.secret_scanner_ms)
            pii_latencies.append(resp.latency.pii_scanner_ms)
            layer2_latencies.append(resp.latency.layer2_ms)
            gateway_latencies.append(resp.latency.total_gateway_ms)

            cat_stats = per_category[case.category_group]
            cat_stats["total"] += 1
            if predicted_flagged == case.expected_flagged:
                cat_stats["correct_flag"] += 1
            if exact_action:
                cat_stats["exact_action"] += 1
            cat_stats["layer1_ms"].append(resp.latency.layer1_ms)

        chain_check = gateway.verify_ledger()

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    accuracy = (tp + tn) / len(cases)
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    category_summary = {}
    for group, stats in per_category.items():
        category_summary[group] = {
            "total": stats["total"],
            "flag_accuracy_pct": round(100.0 * stats["correct_flag"] / stats["total"], 2),
            "action_accuracy_pct": round(100.0 * stats["exact_action"] / stats["total"], 2),
            "avg_layer1_ms": round(statistics.mean(stats["layer1_ms"]), 3),
            "p95_layer1_ms": _percentile(stats["layer1_ms"], 95),
        }

    results = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "dataset_size": len(cases),
        "policy": PolicyName.DPDP_2025.value,
        "engine_mode": "local_deterministic",
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "metrics": {
            "precision_pct": round(precision * 100.0, 2),
            "recall_pct": round(recall * 100.0, 2),
            "f1_score_pct": round(f1 * 100.0, 2),
            "accuracy_pct": round(accuracy * 100.0, 2),
            "false_positive_rate_pct": round(fpr * 100.0, 2),
            "action_exact_match_pct": round(100.0 * action_exact_matches / len(cases), 2),
        },
        "latency_ms": {
            "secret_scanner_avg": round(statistics.mean(secret_latencies), 3),
            "secret_scanner_p95": _percentile(secret_latencies, 95),
            "pii_scanner_avg": round(statistics.mean(pii_latencies), 3),
            "pii_scanner_p95": _percentile(pii_latencies, 95),
            "layer1_avg": round(statistics.mean(layer1_latencies), 3),
            "layer1_median": round(statistics.median(layer1_latencies), 3),
            "layer1_p95": _percentile(layer1_latencies, 95),
            "layer1_max": round(max(layer1_latencies), 3),
            "layer2_avg": round(statistics.mean(layer2_latencies), 3),
            "layer2_p95": _percentile(layer2_latencies, 95),
            "total_gateway_avg": round(statistics.mean(gateway_latencies), 3),
            "total_gateway_p95": _percentile(gateway_latencies, 95),
        },
        "audit_chain_verification": {
            "valid": chain_check.valid,
            "total_checked": chain_check.total_checked,
            "broken_links": len(chain_check.broken_links),
        },
        "category_breakdown": category_summary,
        "mismatches": mismatches,
    }

    out_dir = Path(__file__).resolve().parent
    results_json_path = out_dir / "results.json"
    report_md_path = out_dir / "BENCHMARK_REPORT.md"

    results_json_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    report_md_path.write_text(_render_markdown_report(results), encoding="utf-8")
    return results


def _render_markdown_report(results: dict) -> str:
    m = results["metrics"]
    cm = results["confusion_matrix"]
    lat = results["latency_ms"]
    audit = results["audit_chain_verification"]

    cat_rows = []
    for group, stats in results["category_breakdown"].items():
        cat_rows.append(
            f"| `{group}` | {stats['total']} | {stats['flag_accuracy_pct']}% | "
            f"{stats['action_accuracy_pct']}% | {stats['avg_layer1_ms']} ms | {stats['p95_layer1_ms']} ms |"
        )
    cat_table = "\n".join(cat_rows)

    mismatch_section = (
        "None — 100/100 prompts matched expected graded policy actions."
        if not results["mismatches"]
        else "\n".join(
            f"- `{item['case_id']}` ({item['category_group']}): expected `{item['expected_action']}`, "
            f"got `{item['actual_action']}` (detections: {item['detections']})"
            for item in results["mismatches"]
        )
    )

    return f"""# AegisGate AI — 100-Prompt Firewall Benchmark Report

**Generated:** `{results['generated_at']}`  
**Dataset Size:** `{results['dataset_size']}` labeled prompts  
**Policy Evaluated:** `{results['policy']}`  
**Scanner Engine Mode:** `{results['engine_mode']}`

---

## 1. Detection Quality Metrics

| Metric | Measured Result |
| --- | --- |
| **Precision** | **{m['precision_pct']}%** |
| **Recall** | **{m['recall_pct']}%** |
| **F1-Score** | **{m['f1_score_pct']}%** |
| **Overall Binary Accuracy** | **{m['accuracy_pct']}%** |
| **False-Positive Rate (FPR)** | **{m['false_positive_rate_pct']}%** |
| **Exact 4-Action Policy Match (`ALLOW` / `REDACT` / `STEP-UP` / `BLOCK`)** | **{m['action_exact_match_pct']}%** |

**Confusion Matrix (Risky vs Clean):**  
- True Positives (TP): `{cm['tp']}`  
- True Negatives (TN): `{cm['tn']}`  
- False Positives (FP): `{cm['fp']}`  
- False Negatives (FN): `{cm['fn']}`  

---

## 2. Pipeline Latency Breakdown (ms)

| Inspection Stage | Average | Median | p95 | Max | Target SLA |
| --- | --- | --- | --- | --- | --- |
| **SecretScanner (Layer 1)** | {lat['secret_scanner_avg']} ms | — | {lat['secret_scanner_p95']} ms | — | `< 10 ms` |
| **PIIScanner (Layer 1)** | {lat['pii_scanner_avg']} ms | — | {lat['pii_scanner_p95']} ms | — | `< 10 ms` |
| **Combined Layer 1 (Secret + PII)** | **{lat['layer1_avg']} ms** | {lat['layer1_median']} ms | **{lat['layer1_p95']} ms** | {lat['layer1_max']} ms | `< 10 ms` |
| **AIContextScanner (Layer 2 Local)** | {lat['layer2_avg']} ms | — | {lat['layer2_p95']} ms | — | `< 10 ms` |
| **Total Gateway Overhead (incl. Policy + SHA-256 SQLite Audit)** | {lat['total_gateway_avg']} ms | — | {lat['total_gateway_p95']} ms | — | Real-Time |

---

## 3. Category Breakdown

| Category Group | Count | Risk Flag Accuracy | Exact Action Match | Avg Layer 1 | p95 Layer 1 |
| --- | --- | --- | --- | --- | --- |
{cat_table}

---

## 4. Cryptographic Audit Ledger Verification

- **Receipts Audited:** `{audit['total_checked']}`  
- **SHA-256 Hash Chain Integrity:** `{"VERIFIED (100% intact)" if audit['valid'] else "FAILED"}`  
- **Broken Links Detected:** `{audit['broken_links']}`  

---

## 5. Misclassifications / Edge Cases

{mismatch_section}
"""


if __name__ == "__main__":
    summary = run_benchmark()
    print(json.dumps(summary["metrics"], indent=2))
    print(json.dumps(summary["latency_ms"], indent=2))
    print("Audit verification:", summary["audit_chain_verification"])
