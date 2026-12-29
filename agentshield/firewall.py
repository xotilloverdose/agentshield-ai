"""Modules 6, 7, and 8: Tool Call Monitoring, AI Risk Engine, Automated Defense."""

from __future__ import annotations

from agentshield.detectors import (
    BehavioralAnalyzer,
    MemorySecurityMonitor,
    PromptInjectionDetector,
)
from agentshield.forensics import ForensicStore
from agentshield.models import (
    ActionDecision,
    ForensicEvent,
    RiskAssessment,
    Severity,
    SignalFinding,
    ToolCallRequest,
)
from agentshield.registry import AgentRegistry


class AgentShieldFirewall:
    """Pre-execution security proxy that monitors, scores, explains, and enforces agent policies."""

    def __init__(
        self,
        registry: AgentRegistry | None = None,
        memory_monitor: MemorySecurityMonitor | None = None,
        forensics: ForensicStore | None = None,
        block_threshold: float = 55.0,
        warn_threshold: float = 25.0,
    ) -> None:
        self.registry = registry or AgentRegistry()
        self.prompt_detector = PromptInjectionDetector()
        self.memory_monitor = memory_monitor or MemorySecurityMonitor()
        self.behavior_analyzer = BehavioralAnalyzer()
        self.forensics = forensics
        self.block_threshold = block_threshold
        self.warn_threshold = warn_threshold

    @staticmethod
    def _score_to_severity(score: float) -> Severity:
        if score >= 80.0:
            return Severity.CRITICAL
        if score >= 55.0:
            return Severity.HIGH
        if score >= 25.0:
            return Severity.MEDIUM
        return Severity.LOW

    def evaluate_tool_call(self, request: ToolCallRequest) -> RiskAssessment:
        """Module 6 & 7 & 8: Inspect tool call, score risk, explain violations, and decide enforcement."""
        findings: list[SignalFinding] = []
        violated_policies: list[str] = []
        hard_block = False

        agent = self.registry.get_agent(request.agent_id)
        tool = self.registry.get_tool(request.tool_name)

        # 1. Permission Intelligence & Trust Boundary enforcement
        authorized, auth_reason = self.registry.is_tool_authorized(request.agent_id, request.tool_name)
        if not authorized:
            hard_block = True
            violated_policies.append("RBAC_TRUST_BOUNDARY")
            findings.append(
                SignalFinding(
                    module="permission_intelligence",
                    signal_type="unauthorized_tool_or_zone",
                    severity=Severity.CRITICAL,
                    score_contribution=75.0,
                    explanation=auth_reason,
                    evidence={"agent_id": request.agent_id, "tool_name": request.tool_name},
                )
            )

        # 2. Inter-agent delegation verification
        if request.delegated_by_agent:
            peer_ok, peer_reason = self.registry.is_peer_authorized(
                request.delegated_by_agent, request.agent_id
            )
            if not peer_ok:
                hard_block = True
                violated_policies.append("INTER_AGENT_TRUST_BOUNDARY")
                findings.append(
                    SignalFinding(
                        module="permission_intelligence",
                        signal_type="unauthorized_inter_agent_influence",
                        severity=Severity.CRITICAL,
                        score_contribution=70.0,
                        explanation=peer_reason,
                        evidence={
                            "sender": request.delegated_by_agent,
                            "receiver": request.agent_id,
                        },
                    )
                )

        # 3. Prompt Injection Defense (user prompt, retrieved docs, peer messages)
        inj_findings = self.prompt_detector.inspect(request)
        if inj_findings:
            violated_policies.append("PROMPT_INJECTION_DEFENSE")
            findings.extend(inj_findings)

        # 4. Cross-session Memory Security scan
        mem_findings = self.memory_monitor.scan_active_memory(request.agent_id, request.session_id)
        if mem_findings:
            hard_block = True
            violated_policies.append("CROSS_SESSION_MEMORY_INTEGRITY")
            findings.extend(mem_findings)

        # 5. Behavioral Analysis (IsolationForest + baselines + argument anomalies)
        beh_findings = self.behavior_analyzer.analyze(
            request=request,
            agent=agent,
            tool=tool,
            has_memory_taint=bool(mem_findings),
        )
        if beh_findings:
            violated_policies.append("BEHAVIORAL_ANOMALY_POLICY")
            findings.extend(beh_findings)

        # Aggregate risk score capped at 100.0
        raw_sum = sum(f.score_contribution for f in findings)
        risk_score = round(min(100.0, raw_sum), 2)
        if hard_block and risk_score < self.block_threshold:
            risk_score = max(risk_score, 70.0)

        severity = self._score_to_severity(risk_score)
        if hard_block or risk_score >= self.block_threshold:
            decision = ActionDecision.BLOCK
        elif risk_score >= self.warn_threshold:
            decision = ActionDecision.WARN
        else:
            decision = ActionDecision.ALLOW

        unique_policies = list(dict.fromkeys(violated_policies))
        if findings:
            reasons = "; ".join(f.explanation for f in findings[:3])
            summary = f"[{decision.value.upper()} | risk={risk_score}] {reasons}"
        else:
            summary = (
                f"[ALLOW | risk=0.0] Agent '{request.agent_id}' authorized to call '{request.tool_name}'."
            )

        ml_telemetry = {
            "prompt_injection_model": "TF-IDF + LogisticRegression",
            "prompt_injection_probability": self.prompt_detector.max_injection_probability(request),
            "behavior_model": "IsolationForest",
            **self.behavior_analyzer.score_telemetry(request, agent=agent, tool=tool),
        }

        assessment = RiskAssessment(
            risk_score=risk_score,
            severity=severity,
            decision=decision,
            violated_policies=unique_policies,
            findings=findings,
            ml_telemetry=ml_telemetry,
            summary_explanation=summary,
        )

        if self.forensics is not None:
            self.forensics.record_event(
                ForensicEvent(
                    trace_id=request.trace_id,
                    session_id=request.session_id,
                    agent_id=request.agent_id,
                    event_type="tool_call_inspection",
                    decision=decision,
                    risk_score=risk_score,
                    severity=severity,
                    summary=summary,
                    details={
                        "request_id": request.request_id,
                        "tool_name": request.tool_name,
                        "arguments": request.arguments,
                        "delegated_by_agent": request.delegated_by_agent,
                        "violated_policies": unique_policies,
                        "findings": [f.model_dump() for f in findings],
                    },
                )
            )
        return assessment

    def evaluate_memory_write(
        self,
        agent_id: str,
        session_id: str,
        key: str,
        value: str,
        source_trust_value: str = "internal_standard",
        source_label: str = "user",
        trace_id: str | None = None,
        enforce: bool = True,
    ) -> RiskAssessment:
        """Inspect and enforce persistent cross-session memory writes."""
        from agentshield.models import TrustZone
        from uuid import uuid4

        agent = self.registry.get_agent(agent_id)
        trust = TrustZone(source_trust_value)
        allowed, findings, entry = self.memory_monitor.inspect_write(
            agent=agent,
            session_id=session_id,
            key=key,
            value=value,
            source_trust=trust,
            source_label=source_label,
            enforce=enforce,
        )

        risk_score = round(min(100.0, sum(f.score_contribution for f in findings)), 2)
        severity = self._score_to_severity(risk_score)
        would_block = bool(findings) and any(f.score_contribution >= 30.0 for f in findings)
        decision = ActionDecision.BLOCK if would_block else ActionDecision.ALLOW
        policies = ["MEMORY_INTEGRITY_POLICY"] if would_block else []

        if findings:
            summary = f"[{decision.value.upper()} | risk={risk_score}] " + "; ".join(
                f.explanation for f in findings[:2]
            )
        else:
            summary = f"[ALLOW | risk=0.0] Memory write '{key}' persisted for '{agent_id}'."

        if self.forensics is not None:
            if entry is not None:
                self.forensics.record_memory_audit(entry)
            self.forensics.record_event(
                ForensicEvent(
                    trace_id=trace_id or uuid4().hex,
                    session_id=session_id,
                    agent_id=agent_id,
                    event_type="memory_write_inspection",
                    decision=decision,
                    risk_score=risk_score,
                    severity=severity,
                    summary=summary,
                    details={
                        "key": key,
                        "source_label": source_label,
                        "source_trust": trust.value,
                        "allowed": allowed,
                        "findings": [f.model_dump() for f in findings],
                    },
                )
            )

        return RiskAssessment(
            risk_score=risk_score,
            severity=severity,
            decision=decision,
            violated_policies=policies,
            findings=findings,
            summary_explanation=summary,
        )
