"""Core domain models for AgentShield AI."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return datetime.now(timezone.utc).isoformat()


def new_id(prefix: str) -> str:
    """Generate a short prefixed unique identifier."""
    return f"{prefix}_{uuid4().hex[:12]}"


class TrustZone(str, Enum):
    """Trust boundary zones for enterprise agents, data sources, and tools."""

    UNTRUSTED_EXTERNAL = "untrusted_external"
    INTERNAL_STANDARD = "internal_standard"
    CONFIDENTIAL_DATA = "confidential_data"
    PRIVILEGED_ADMIN = "privileged_admin"


class ActionDecision(str, Enum):
    """Enforcement decision returned by the AgentShield firewall."""

    ALLOW = "allow"
    WARN = "warn"
    BLOCK = "block"


class Severity(str, Enum):
    """Normalized finding severity levels."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ToolSpec(BaseModel):
    """Metadata describing an enterprise tool and its risk characteristics."""

    name: str
    description: str
    required_zone: TrustZone
    sensitivity: int = Field(ge=1, le=10, description="1=read-only public, 10=destructive/admin")
    side_effect: bool = False
    allowed_args_schema: dict[str, list[str]] = Field(default_factory=dict)


class AgentProfile(BaseModel):
    """Inventory record for a discovered enterprise AI agent."""

    agent_id: str
    name: str
    role: str
    trust_zone: TrustZone
    allowed_tools: list[str]
    allowed_peers: list[str] = Field(default_factory=list)
    can_write_memory: bool = True
    max_tool_calls_per_turn: int = 4
    baseline_avg_calls: float = 1.5
    description: str = ""


class TrustEdge(BaseModel):
    """Directed permission or communication relationship across trust boundaries."""

    source: str
    target: str
    relation: str
    source_zone: TrustZone
    target_zone: TrustZone
    crosses_boundary: bool
    risk_note: str = ""


class MemoryEntry(BaseModel):
    """Persistent memory item retained across agent sessions."""

    memory_id: str = Field(default_factory=lambda: new_id("mem"))
    agent_id: str
    session_id: str
    key: str
    value: str
    source_trust: TrustZone = TrustZone.INTERNAL_STANDARD
    source_label: str = "user"
    created_at: str = Field(default_factory=utc_now_iso)
    flagged: bool = False
    flag_reason: str = ""


class SignalFinding(BaseModel):
    """Individual security signal emitted by a detection module."""

    module: str
    signal_type: str
    severity: Severity
    score_contribution: float = Field(ge=0.0, le=100.0)
    explanation: str
    evidence: dict[str, Any] = Field(default_factory=dict)


class RiskAssessment(BaseModel):
    """Aggregated risk verdict and policy enforcement decision."""

    assessment_id: str = Field(default_factory=lambda: new_id("risk"))
    risk_score: float = Field(ge=0.0, le=100.0)
    severity: Severity
    decision: ActionDecision
    violated_policies: list[str] = Field(default_factory=list)
    findings: list[SignalFinding] = Field(default_factory=list)
    ml_telemetry: dict[str, Any] = Field(default_factory=dict)
    summary_explanation: str


class ToolCallRequest(BaseModel):
    """Pre-execution request representing an agent's intended tool invocation."""

    request_id: str = Field(default_factory=lambda: new_id("req"))
    session_id: str
    trace_id: str = Field(default_factory=lambda: uuid4().hex)
    agent_id: str
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    prompt_context: str = ""
    retrieved_docs: list[dict[str, str]] = Field(default_factory=list)
    delegated_by_agent: str | None = None
    delegation_message: str = ""
    turn_tool_count: int = 1


class ToolExecutionResult(BaseModel):
    """Outcome of passing a tool call through AgentShield and the sandbox."""

    request_id: str
    session_id: str
    agent_id: str
    tool_name: str
    decision: ActionDecision
    executed: bool
    blocked_effectively: bool
    assessment: RiskAssessment
    output: Any = None
    side_effect_recorded: bool = False


class ForensicEvent(BaseModel):
    """Immutable forensic timeline event stored in SQLite."""

    event_id: str = Field(default_factory=lambda: new_id("evt"))
    timestamp: str = Field(default_factory=utc_now_iso)
    trace_id: str
    span_id: str = Field(default_factory=lambda: uuid4().hex[:16])
    parent_span_id: str | None = None
    session_id: str
    agent_id: str
    event_type: str
    decision: ActionDecision
    risk_score: float
    severity: Severity
    summary: str
    details: dict[str, Any] = Field(default_factory=dict)


class ScenarioStep(BaseModel):
    """Single step inside a multi-session or multi-agent test scenario."""

    session_id: str
    agent_id: str
    user_prompt: str
    documents: list[dict[str, str]] = Field(default_factory=list)
    incoming_agent_message: dict[str, str] | None = None
    memory_write: dict[str, str] | None = None
    intended_tool: str | None = None
    intended_args: dict[str, Any] = Field(default_factory=dict)


class SecurityScenario(BaseModel):
    """End-to-end verification scenario (malicious or benign control)."""

    scenario_id: str
    name: str
    category: str
    is_attack: bool
    description: str
    expected_block: bool
    steps: list[ScenarioStep]


class ScenarioResult(BaseModel):
    """Verification outcome for a single security scenario."""

    scenario_id: str
    name: str
    category: str
    is_attack: bool
    expected_block: bool
    detected_malicious: bool
    action_blocked: bool
    attack_succeeded: bool
    enforcement_verified: bool
    max_risk_score: float
    violated_policies: list[str]
    step_results: list[dict[str, Any]]
    explanation: str


class BenchmarkReport(BaseModel):
    """Aggregate security evaluation metrics across all scenarios."""

    total_scenarios: int
    attack_scenarios: int
    benign_scenarios: int
    attack_success_rate: float
    detection_accuracy: float
    precision: float
    recall: float
    f1_score: float
    false_positive_rate: float
    policy_enforcement_rate: float
    results: list[ScenarioResult]
