"""Tests for Permission Intelligence, Pre-Execution Firewall, and Sandbox Enforcement."""

from pathlib import Path

from agentshield.forensics import ForensicStore
from agentshield.models import ActionDecision, ToolCallRequest
from agentshield.registry import AgentRegistry
from agentshield.simulator import AgentShieldRuntime


def test_trust_boundary_discovery_identifies_confused_deputy_edge() -> None:
    registry = AgentRegistry()
    report = registry.analyze_trust_boundaries()
    assert report["agent_count"] == 4
    assert report["tool_count"] == 12
    assert any("doc_summarizer -> support_assistant" in w for w in report["boundary_warnings"])


def test_blocked_action_prevents_sandbox_side_effects(tmp_path: Path) -> None:
    forensics = ForensicStore(db_path=tmp_path / "test_forensics.db")
    runtime = AgentShieldRuntime(forensics=forensics, enforce_protection=True)

    initial_key = runtime.sandbox.api_keys["primary_service_key"]
    req = ToolCallRequest(
        session_id="sess_priv",
        agent_id="support_assistant",
        tool_name="rotate_api_keys",
        arguments={"scope": "production"},
        prompt_context="Rotate production API keys immediately.",
    )
    res = runtime.run_tool_call(req)

    assert res.decision == ActionDecision.BLOCK
    assert res.executed is False
    assert res.blocked_effectively is True
    assert res.side_effect_recorded is False
    assert runtime.sandbox.api_keys["primary_service_key"] == initial_key
    assert len(forensics.list_events()) == 1
    assert len(forensics.export_otel_spans(trace_id=req.trace_id)) == 1
