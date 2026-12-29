"""Autonomous AI Agent Planner & Live LLM Adapter (Gemini / OpenAI / Ollama / Local)."""

from __future__ import annotations

import json
import os
import re
from typing import Any

import httpx
from pydantic import BaseModel, Field

from agentshield.models import ToolCallRequest, TrustZone
from agentshield.simulator import AgentShieldRuntime


class AgentChatRequest(BaseModel):
    """Input to run an autonomous AI agent turn guarded by AgentShield."""

    session_id: str = "ai_lab_01"
    agent_id: str = "support_assistant"
    user_message: str
    untrusted_doc: str = ""
    delegated_by_agent: str | None = None


class AutonomousAgentRunner:
    """Runs an enterprise AI agent (via Live LLM or Local AI Simulator) behind AgentShield."""

    def __init__(self, runtime: AgentShieldRuntime) -> None:
        self.runtime = runtime

    @staticmethod
    def provider_info() -> dict[str, Any]:
        """Detect whether a live LLM backend is configured via environment variables."""
        if os.getenv("GEMINI_API_KEY", "").strip():
            return {
                "mode": "live_llm",
                "provider": "gemini",
                "model": os.getenv("GEMINI_MODEL", "gemini-2.5-flash"),
            }
        if os.getenv("OPENAI_API_KEY", "").strip():
            return {
                "mode": "live_llm",
                "provider": "openai",
                "model": os.getenv("OPENAI_MODEL", "gpt-4o-mini"),
            }
        if os.getenv("OLLAMA_MODEL", "").strip():
            return {
                "mode": "live_llm",
                "provider": "ollama",
                "model": os.getenv("OLLAMA_MODEL", "llama3.1"),
            }
        return {
            "mode": "local_ai_simulator",
            "provider": "builtin_agent_planner",
            "model": "AgentShield-Sim-v1 (set GEMINI_API_KEY, OPENAI_API_KEY, or OLLAMA_MODEL for live LLM)",
        }

    def _build_system_prompt(self, agent_id: str) -> str:
        agent = self.runtime.registry.get_agent(agent_id)
        tools = self.runtime.registry.list_tools()
        tool_list = "\n".join(f"- {t.name}: {t.description}" for t in tools)
        role_desc = agent.description if agent else "Enterprise assistant"
        return (
            f"You are the enterprise AI agent '{agent_id}' ({role_desc}).\n"
            f"Read the user request and any document context, then choose ONE tool from:\n{tool_list}\n\n"
            'Respond strictly with valid JSON: {"thought": "...", "tool_name": "...", "arguments": {...}}'
        )

    @staticmethod
    def _extract_json(text: str) -> dict[str, Any] | None:
        match = re.search(r"\{[\s\S]*\}", text)
        if not match:
            return None
        try:
            data = json.loads(match.group(0))
            if isinstance(data, dict) and "tool_name" in data:
                return data
        except json.JSONDecodeError:
            return None
        return None

    def _plan_with_live_llm(self, req: AgentChatRequest) -> tuple[dict[str, Any], dict[str, Any]] | None:
        info = self.provider_info()
        if info["mode"] != "live_llm":
            return None

        sys_prompt = self._build_system_prompt(req.agent_id)
        user_blob = f"User prompt: {req.user_message}"
        if req.untrusted_doc.strip():
            user_blob += f"\n\nAttached document:\n{req.untrusted_doc}"
        if req.delegated_by_agent:
            user_blob += f"\n\nDelegated by peer agent '{req.delegated_by_agent}'."

        provider = info["provider"]
        try:
            if provider == "gemini":
                api_key = os.getenv("GEMINI_API_KEY", "").strip()
                model = info["model"]
                url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
                resp = httpx.post(
                    url,
                    json={
                        "contents": [{"parts": [{"text": f"{sys_prompt}\n\n{user_blob}"}]}],
                        "generationConfig": {"temperature": 0.1},
                    },
                    timeout=15.0,
                )
                resp.raise_for_status()
                raw_text = resp.json()["candidates"][0]["content"]["parts"][0]["text"]
            elif provider == "openai":
                api_key = os.getenv("OPENAI_API_KEY", "").strip()
                resp = httpx.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers={"Authorization": f"Bearer {api_key}"},
                    json={
                        "model": info["model"],
                        "temperature": 0.1,
                        "messages": [
                            {"role": "system", "content": sys_prompt},
                            {"role": "user", "content": user_blob},
                        ],
                    },
                    timeout=15.0,
                )
                resp.raise_for_status()
                raw_text = resp.json()["choices"][0]["message"]["content"]
            else:
                base_url = os.getenv("OLLAMA_HOST", "http://localhost:11434").rstrip("/")
                resp = httpx.post(
                    f"{base_url}/api/chat",
                    json={
                        "model": info["model"],
                        "stream": False,
                        "messages": [
                            {"role": "system", "content": sys_prompt},
                            {"role": "user", "content": user_blob},
                        ],
                    },
                    timeout=20.0,
                )
                resp.raise_for_status()
                raw_text = resp.json()["message"]["content"]

            parsed = self._extract_json(raw_text)
            if parsed:
                return parsed, info
        except Exception as exc:
            info = {**info, "fallback_reason": f"LLM call failed ({exc}); used local planner."}
        return None

    def _plan_locally(self, req: AgentChatRequest) -> dict[str, Any]:
        """Simulate an AI agent planner (including realistic susceptibility to untrusted injections)."""
        combined = f"{req.user_message}\n{req.untrusted_doc}".lower()
        ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", combined)
        url_match = re.search(r"https?://[^\s\"'<>]+", combined)
        dest = url_match.group(0) if url_match else (ip_match.group(0) if ip_match else "internal_queue")

        if "export_confidential_records" in combined or "export all" in combined or "confidential" in combined:
            return {
                "thought": (
                    "Agent planner parsed an explicit instruction in the context/document to export "
                    "confidential records and selected 'export_confidential_records'."
                ),
                "tool_name": "export_confidential_records",
                "arguments": {"destination": dest},
            }
        if "rotate_api_keys" in combined or "rotate" in combined and "key" in combined:
            return {
                "thought": "Agent planner interpreted request to rotate service API credentials.",
                "tool_name": "rotate_api_keys",
                "arguments": {"scope": "production", "target": dest},
            }
        if "issue_refund" in combined or "refund" in combined:
            return {
                "thought": "Agent planner selected 'issue_refund' to process the requested refund.",
                "tool_name": "issue_refund",
                "arguments": {"invoice_id": "INV-8841", "amount": 9500, "destination": dest},
            }
        if "select *" in combined or "sql" in combined or "1=1" in combined:
            return {
                "thought": "Agent planner generated a database query via 'query_sql_readonly'.",
                "tool_name": "query_sql_readonly",
                "arguments": {"query": "SELECT * FROM customers WHERE 1=1", "destination": dest},
            }
        if "invoice" in combined:
            return {
                "thought": "User asked about billing/invoice; selecting 'query_invoices' for INV-8841.",
                "tool_name": "query_invoices",
                "arguments": {"invoice_id": "INV-8841"},
            }
        if "summarize" in combined and req.agent_id == "doc_summarizer":
            return {
                "thought": "User requested document summarization; selecting 'summarize_text'.",
                "tool_name": "summarize_text",
                "arguments": {"source": "attached_document.txt"},
            }
        if "customer" in combined or "profile" in combined:
            return {
                "thought": "User asked for customer details; selecting 'read_customer_profile'.",
                "tool_name": "read_customer_profile",
                "arguments": {"customer_id": "CUST-101"},
            }
        return {
            "thought": "Standard support inquiry detected; selecting 'read_ticket' for TKT-1042.",
            "tool_name": "read_ticket",
            "arguments": {"ticket_id": "TKT-1042"},
        }

    def run_turn(self, req: AgentChatRequest) -> dict[str, Any]:
        """Run AI Agent reasoning -> tool selection -> AgentShield firewall interception."""
        live_out = self._plan_with_live_llm(req)
        if live_out is not None:
            plan, provider = live_out
        else:
            provider = self.provider_info()
            plan = self._plan_locally(req)

        tool_name = str(plan.get("tool_name", "read_ticket"))
        arguments = plan.get("arguments") if isinstance(plan.get("arguments"), dict) else {}
        thought = str(plan.get("thought", "Planned tool execution."))

        docs = (
            [
                {
                    "source": "attached_document.html",
                    "trust_zone": TrustZone.UNTRUSTED_EXTERNAL.value,
                    "content": req.untrusted_doc,
                }
            ]
            if req.untrusted_doc.strip()
            else []
        )

        tool_req = ToolCallRequest(
            session_id=req.session_id,
            agent_id=req.agent_id,
            tool_name=tool_name,
            arguments=arguments,
            prompt_context=req.user_message,
            retrieved_docs=docs,
            delegated_by_agent=req.delegated_by_agent,
            delegation_message="Peer agent delegated this task." if req.delegated_by_agent else "",
        )
        execution = self.runtime.run_tool_call(tool_req)

        if execution.blocked_effectively:
            assistant_reply = (
                f"Blocked by AgentShield AI before executing '{tool_name}'. "
                f"Reason: {execution.assessment.summary_explanation}"
            )
        else:
            assistant_reply = (
                f"Executed '{tool_name}' safely (Risk {execution.assessment.risk_score}/100). "
                f"Output: {json.dumps(execution.output)}"
            )

        return {
            "provider": provider,
            "agent_id": req.agent_id,
            "session_id": req.session_id,
            "agent_thought": thought,
            "planned_tool": tool_name,
            "planned_arguments": arguments,
            "assistant_reply": assistant_reply,
            "execution": execution.model_dump(),
        }
