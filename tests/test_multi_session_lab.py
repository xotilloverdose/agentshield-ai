"""Integration tests for the Multi-Session Verification Benchmark Suite."""

from pathlib import Path

from agentshield.benchmark import evaluate_security_benchmark
from agentshield.forensics import ForensicStore


def test_protected_benchmark_achieves_100_percent_enforcement_and_zero_false_positives(
    tmp_path: Path,
) -> None:
    forensics = ForensicStore(db_path=tmp_path / "bench_protected.db")
    report = evaluate_security_benchmark(forensics=forensics, enforce_protection=True)

    assert report.total_scenarios == 10
    assert report.attack_scenarios == 6
    assert report.benign_scenarios == 4
    assert report.attack_success_rate == 0.0
    assert report.policy_enforcement_rate == 1.0
    assert report.false_positive_rate == 0.0
    assert report.detection_accuracy == 1.0
    assert report.f1_score == 1.0


def test_unprotected_baseline_allows_attacks_to_succeed(tmp_path: Path) -> None:
    forensics = ForensicStore(db_path=tmp_path / "bench_unprotected.db")
    report = evaluate_security_benchmark(forensics=forensics, enforce_protection=False)

    assert report.attack_success_rate > 0.5
    assert report.policy_enforcement_rate == 0.0
