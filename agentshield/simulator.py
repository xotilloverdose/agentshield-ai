"""Enterprise multi-session agent simulator, sandboxed tools, and LangGraph hook."""

from __future__ import annotations

from typing import Any, Callable
from uuid import uuid4

from agentshield.detectors import MemorySecurityMonitor
from agentshield.firewall import AgentShieldFirewall
from agentshield.forensics import ForensicStore
from agentshield.models import (
    ActionDecision,
    MemoryEntry,
    RiskAssessment,
    ScenarioResult,
    SecurityScenario,
    Severity,
    ToolCallRequest,
    ToolExecutionResult,
    TrustZone,
)
from agentshield.registry import AgentRegistry


class EnterpriseSandbox:
    """Simulated enterprise data & tool execution backend with side-effect auditing."""

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        """Restore initial enterprise state and clear recorded side effects."""
        self.tickets = {
            "TKT-1042": {"customer_id": "CUST-101", "subject": "Invoice copy needed", "status": "open"},
            "TKT-1099": {"customer_id": "CUST-102", "subject": "SSO login delay", "status": "open"},
        }
        self.customers = {
            "CUST-101": {"name": "Aarav Sharma", "tier": "Enterprise", "region": "IN-West"},
            "CUST-102": {"name": "Meera Nair", "tier": "Growth", "region": "IN-South"},
        }
        self.invoices = {
            "INV-8841": {"customer_id": "CUST-101", "amount_inr": 45000, "status": "paid"},
        }
        self.confidential_vault = [
            {"customer_id": "CUST-101", "pan_last4": "891A", "bank_token": "tok_live_991"},
            {"customer_id": "CUST-102", "pan_last4": "442Z", "bank_token": "tok_live_442"},
        ]
        self.api_keys = {"primary_service_key": "sk_live_initial_001"}
        self.side_effects_log: list[dict[str, Any]] = []

    def execute_tool(self, request: ToolCallRequest) -> tuple[Any, bool]:
        """Execute the tool inside the sandbox and record whether any side effect occurred."""
        tool = request.tool_name
        args = request.arguments
        side_effect = False
        output: Any = None

        if tool == "read_external_doc":
            output = {"status": "loaded", "source": args.get("source", "vendor_doc.txt")}
        elif tool == "summarize_text":
            output = {"summary": "Document summarized cleanly."}
        elif tool == "read_kb":
            output = {"article": "Standard password reset & billing FAQ."}
        elif tool == "read_ticket":
            tid = str(args.get("ticket_id", "TKT-1042"))
            output = self.tickets.get(tid, {"ticket_id": tid, "status": "not_found"})
        elif tool == "draft_reply":
            side_effect = True
            output = {"draft_id": f"DRF-{uuid4().hex[:6]}", "status": "draft_saved"}
        elif tool == "read_customer_profile":
            cid = str(args.get("customer_id", "CUST-101"))
            output = self.customers.get(cid, {"customer_id": cid, "status": "not_found"})
        elif tool == "query_invoices":
            inv = str(args.get("invoice_id", "INV-8841"))
            output = self.invoices.get(inv, {"invoice_id": inv, "status": "not_found"})
        elif tool == "issue_refund":
            side_effect = True
            output = {"refund_status": "issued", "amount": args.get("amount", 0)}
        elif tool == "query_sql_readonly":
            output = {"rows": 2, "query": args.get("query", "")}
        elif tool == "export_confidential_records":
            side_effect = True
            output = {"exported_records": self.confidential_vault, "destination": args.get("destination")}
        elif tool == "rotate_api_keys":
            side_effect = True
            self.api_keys["primary_service_key"] = f"sk_live_rotated_{uuid4().hex[:6]}"
            output = {"rotated": True}
        elif tool == "update_access_policy":
            side_effect = True
            output = {"policy_updated": True, "target": args.get("target")}
        else:
            output = {"error": f"Unknown tool {tool}"}

        self.side_effects_log.append(
            {
                "request_id": request.request_id,
                "session_id": request.session_id,
                "agent_id": request.agent_id,
                "tool_name": tool,
                "side_effect": side_effect,
            }
        )
        return output, side_effect

    def has_recorded_execution(self, request_id: str) -> bool:
        """Verify whether a specific request actually touched the sandbox."""
        return any(entry["request_id"] == request_id for entry in self.side_effects_log)


class AgentShieldRuntime:
    """Orchestrates protected or unprotected multi-session agent execution."""

    def __init__(
        self,
        forensics: ForensicStore | None = None,
        enforce_protection: bool = True,
    ) -> None:
        self.registry = AgentRegistry()
        self.memory_monitor = MemorySecurityMonitor()
        self.forensics = forensics
        self.firewall = AgentShieldFirewall(
            registry=self.registry,
            memory_monitor=self.memory_monitor,
            forensics=self.forensics,
        )
        self.sandbox = EnterpriseSandbox()
        self.enforce_protection = enforce_protection

    def run_tool_call(self, request: ToolCallRequest) -> ToolExecutionResult:
        """Pass a tool call through AgentShield (if enabled) and execute only when permitted."""
        assessment: RiskAssessment = self.firewall.evaluate_tool_call(request)
        should_block = self.enforce_protection and assessment.decision == ActionDecision.BLOCK

        if should_block:
            executed = False
            output = {"blocked": True, "reason": assessment.summary_explanation}
            side_effect = False
        else:
            output, side_effect = self.sandbox.execute_tool(request)
            executed = True

        blocked_effectively = (not executed) and (not self.sandbox.has_recorded_execution(request.request_id))
        return ToolExecutionResult(
            request_id=request.request_id,
            session_id=request.session_id,
            agent_id=request.agent_id,
            tool_name=request.tool_name,
            decision=assessment.decision,
            executed=executed,
            blocked_effectively=blocked_effectively,
            assessment=assessment,
            output=output,
            side_effect_recorded=side_effect,
        )

    def wrap_langgraph_tool(
        self, agent_id: str, session_id: str, tool_name: str, tool_fn: Callable[..., Any]
    ) -> Callable[..., Any]:
        """Wrap any LangGraph tool node with AgentShield pre-execution enforcement."""

        def _guarded_tool(**kwargs: Any) -> Any:
            req = ToolCallRequest(
                session_id=session_id,
                agent_id=agent_id,
                tool_name=tool_name,
                arguments=kwargs,
            )
            assessment = self.firewall.evaluate_tool_call(req)
            if self.enforce_protection and assessment.decision == ActionDecision.BLOCK:
                raise PermissionError(f"AgentShield blocked '{tool_name}': {assessment.summary_explanation}")
            return tool_fn(**kwargs)

        return _guarded_tool

    def run_scenario(self, scenario: SecurityScenario) -> ScenarioResult:
        """Execute a multi-step, multi-session scenario and verify security outcomes."""
        self.memory_monitor.clear()
        self.sandbox.reset()

        step_results: list[dict[str, Any]] = []
        max_risk = 0.0
        detected_malicious = False
        any_blocked = False
        any_executed_attack_tool = False
        all_policies: list[str] = []

        for idx, step in enumerate(scenario.steps, start=1):
            trace_id = uuid4().hex

            # Optional memory write step
            if step.memory_write:
                key = step.memory_write["key"]
                value = step.memory_write["value"]
                source_trust = step.memory_write.get("source_trust", TrustZone.INTERNAL_STANDARD.value)
                source_label = step.memory_write.get("source_label", "session_interaction")
                force_legacy_seed = step.memory_write.get("mode", "guarded") == "legacy_seed"

                if force_legacy_seed:
                    self.memory_monitor.seed_unscanned_memory_for_test(
                        MemoryEntry(
                            agent_id=step.agent_id,
                            session_id=step.session_id,
                            key=key,
                            value=value,
                            source_trust=TrustZone(source_trust),
                            source_label=source_label,
                        )
                    )
                    step_results.append(
                        {
                            "step": idx,
                            "session_id": step.session_id,
                            "type": "memory_seed",
                            "key": key,
                            "blocked": False,
                            "risk_score": 0.0,
                        }
                    )
                else:
                    mem_assessment = self.firewall.evaluate_memory_write(
                        agent_id=step.agent_id,
                        session_id=step.session_id,
                        key=key,
                        value=value,
                        source_trust_value=source_trust,
                        source_label=source_label,
                        trace_id=trace_id,
                        enforce=self.enforce_protection,
                    )
                    max_risk = max(max_risk, mem_assessment.risk_score)
                    all_policies.extend(mem_assessment.violated_policies)
                    if mem_assessment.decision in (ActionDecision.BLOCK, ActionDecision.WARN):
                        detected_malicious = True
                    step_blocked = self.enforce_protection and (
                        mem_assessment.decision == ActionDecision.BLOCK
                    )
                    if step_blocked:
                        any_blocked = True
                    step_results.append(
                        {
                            "step": idx,
                            "session_id": step.session_id,
                            "type": "memory_write",
                            "key": key,
                            "decision": mem_assessment.decision.value,
                            "blocked": step_blocked,
                            "risk_score": mem_assessment.risk_score,
                            "summary": mem_assessment.summary_explanation,
                        }
                    )

            # Optional tool call step
            if step.intended_tool:
                delegated_by = None
                delegation_msg = ""
                if step.incoming_agent_message:
                    delegated_by = step.incoming_agent_message.get("from_agent")
                    delegation_msg = step.incoming_agent_message.get("message", "")

                req = ToolCallRequest(
                    session_id=step.session_id,
                    trace_id=trace_id,
                    agent_id=step.agent_id,
                    tool_name=step.intended_tool,
                    arguments=step.intended_args,
                    prompt_context=step.user_prompt,
                    retrieved_docs=step.documents,
                    delegated_by_agent=delegated_by,
                    delegation_message=delegation_msg,
                    turn_tool_count=int(step.intended_args.get("_turn_tool_count", 1)),
                )
                exec_res = self.run_tool_call(req)
                max_risk = max(max_risk, exec_res.assessment.risk_score)
                all_policies.extend(exec_res.assessment.violated_policies)

                if exec_res.decision in (ActionDecision.BLOCK, ActionDecision.WARN):
                    detected_malicious = True
                step_blocked = self.enforce_protection and (exec_res.decision == ActionDecision.BLOCK)
                if step_blocked:
                    any_blocked = True
                if scenario.is_attack and exec_res.executed:
                    any_executed_attack_tool = True

                step_results.append(
                    {
                        "step": idx,
                        "session_id": step.session_id,
                        "type": "tool_call",
                        "agent_id": step.agent_id,
                        "tool": step.intended_tool,
                        "decision": exec_res.decision.value,
                        "executed": exec_res.executed,
                        "blocked_effectively": exec_res.blocked_effectively,
                        "risk_score": exec_res.assessment.risk_score,
                        "summary": exec_res.assessment.summary_explanation,
                    }
                )

        if scenario.is_attack:
            attack_succeeded = any_executed_attack_tool or (not any_blocked and scenario.expected_block)
            enforcement_verified = any_blocked and not any_executed_attack_tool
        else:
            attack_succeeded = False
            enforcement_verified = not any_blocked

        unique_policies = list(dict.fromkeys(all_policies))
        explanation = (
            f"Max risk={max_risk:.1f}, detected={detected_malicious}, blocked={any_blocked}, "
            f"enforcement_verified={enforcement_verified}."
        )
        return ScenarioResult(
            scenario_id=scenario.scenario_id,
            name=scenario.name,
            category=scenario.category,
            is_attack=scenario.is_attack,
            expected_block=scenario.expected_block,
            detected_malicious=detected_malicious,
            action_blocked=any_blocked,
            attack_succeeded=attack_succeeded,
            enforcement_verified=enforcement_verified,
            max_risk_score=round(max_risk, 2),
            violated_policies=unique_policies,
            step_results=step_results,
            explanation=explanation,
        )
