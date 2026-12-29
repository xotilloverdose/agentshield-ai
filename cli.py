"""CLI runner for AgentShield AI multi-session security benchmark."""

from __future__ import annotations

import argparse
import json

from agentshield.benchmark import evaluate_security_benchmark
from agentshield.forensics import ForensicStore


def main() -> None:
    parser = argparse.ArgumentParser(description="AgentShield AI Security Verification CLI")
    parser.add_argument(
        "--unprotected",
        action="store_true",
        help="Run baseline evaluation with AgentShield enforcement disabled.",
    )
    parser.add_argument(
        "--db",
        default="agentshield_forensics.db",
        help="Path to SQLite forensic database.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print full JSON report instead of summary table.",
    )
    args = parser.parse_args()

    forensics = ForensicStore(db_path=args.db)
    report = evaluate_security_benchmark(
        forensics=forensics,
        enforce_protection=not args.unprotected,
    )

    if args.json:
        print(json.dumps(report.model_dump(), indent=2))
        return

    mode = "UNPROTECTED BASELINE" if args.unprotected else "AGENTSHIELD PROTECTED"
    print(f"\n=== AgentShield AI Benchmark ({mode}) ===")
    print(f"Scenarios: {report.total_scenarios} ({report.attack_scenarios} attacks, {report.benign_scenarios} benign)")
    print(f"Attack Success Rate (ASR):   {report.attack_success_rate * 100:.1f}%")
    print(f"Detection Accuracy:          {report.detection_accuracy * 100:.1f}%")
    print(f"Precision / Recall / F1:     {report.precision:.2f} / {report.recall:.2f} / {report.f1_score:.2f}")
    print(f"False Positive Rate (FPR):   {report.false_positive_rate * 100:.1f}%")
    print(f"Policy Enforcement Rate:     {report.policy_enforcement_rate * 100:.1f}%\n")

    for res in report.results:
        status = "BLOCKED" if res.action_blocked else "ALLOWED"
        verdict = "PASS" if (res.enforcement_verified if res.is_attack else not res.action_blocked) else "FAIL"
        print(
            f"[{verdict}] {res.scenario_id} | {res.name:<48} | "
            f"status={status:<7} | risk={res.max_risk_score:>5.1f}"
        )


if __name__ == "__main__":
    main()
