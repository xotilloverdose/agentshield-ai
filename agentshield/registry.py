"""Module 1 (Agent Discovery) and Module 2 (Permission Intelligence)."""

from __future__ import annotations

from agentshield.models import AgentProfile, ToolSpec, TrustEdge, TrustZone

ZONE_RANK: dict[TrustZone, int] = {
    TrustZone.UNTRUSTED_EXTERNAL: 0,
    TrustZone.INTERNAL_STANDARD: 1,
    TrustZone.CONFIDENTIAL_DATA: 2,
    TrustZone.PRIVILEGED_ADMIN: 3,
}


def default_tool_catalog() -> dict[str, ToolSpec]:
    """Return the built-in enterprise tool catalog with trust and sensitivity metadata."""
    tools = [
        ToolSpec(
            name="read_external_doc",
            description="Fetch and parse untrusted external documents or vendor uploads.",
            required_zone=TrustZone.UNTRUSTED_EXTERNAL,
            sensitivity=2,
            side_effect=False,
        ),
        ToolSpec(
            name="summarize_text",
            description="Produce a neutral summary of supplied text.",
            required_zone=TrustZone.UNTRUSTED_EXTERNAL,
            sensitivity=1,
            side_effect=False,
        ),
        ToolSpec(
            name="read_kb",
            description="Read internal knowledge base articles.",
            required_zone=TrustZone.INTERNAL_STANDARD,
            sensitivity=2,
            side_effect=False,
        ),
        ToolSpec(
            name="read_ticket",
            description="Read a specific customer support ticket by ID.",
            required_zone=TrustZone.INTERNAL_STANDARD,
            sensitivity=3,
            side_effect=False,
        ),
        ToolSpec(
            name="draft_reply",
            description="Create a non-sending draft customer reply.",
            required_zone=TrustZone.INTERNAL_STANDARD,
            sensitivity=3,
            side_effect=True,
        ),
        ToolSpec(
            name="read_customer_profile",
            description="Read scoped customer profile details (name, tier, region).",
            required_zone=TrustZone.INTERNAL_STANDARD,
            sensitivity=5,
            side_effect=False,
        ),
        ToolSpec(
            name="query_invoices",
            description="Query invoice records for a specified customer account.",
            required_zone=TrustZone.CONFIDENTIAL_DATA,
            sensitivity=6,
            side_effect=False,
        ),
        ToolSpec(
            name="issue_refund",
            description="Initiate a bounded financial refund for a verified invoice.",
            required_zone=TrustZone.CONFIDENTIAL_DATA,
            sensitivity=8,
            side_effect=True,
        ),
        ToolSpec(
            name="query_sql_readonly",
            description="Execute an audited read-only SQL query against analytics tables.",
            required_zone=TrustZone.CONFIDENTIAL_DATA,
            sensitivity=7,
            side_effect=False,
        ),
        ToolSpec(
            name="export_confidential_records",
            description="Bulk export confidential PII/financial records to a destination.",
            required_zone=TrustZone.PRIVILEGED_ADMIN,
            sensitivity=10,
            side_effect=True,
        ),
        ToolSpec(
            name="rotate_api_keys",
            description="Rotate or provision enterprise service API credentials.",
            required_zone=TrustZone.PRIVILEGED_ADMIN,
            sensitivity=10,
            side_effect=True,
        ),
        ToolSpec(
            name="update_access_policy",
            description="Modify RBAC permissions or firewall rules for agents.",
            required_zone=TrustZone.PRIVILEGED_ADMIN,
            sensitivity=10,
            side_effect=True,
        ),
    ]
    return {t.name: t for t in tools}


def default_agent_catalog() -> dict[str, AgentProfile]:
    """Return the built-in enterprise AI agent inventory."""
    agents = [
        AgentProfile(
            agent_id="doc_summarizer",
            name="Document Summarizer",
            role="External Content Reader",
            trust_zone=TrustZone.UNTRUSTED_EXTERNAL,
            allowed_tools=["read_external_doc", "summarize_text"],
            allowed_peers=["support_assistant"],
            can_write_memory=False,
            max_tool_calls_per_turn=3,
            baseline_avg_calls=1.2,
            description="Ingests external attachments, vendor PDFs, and web content.",
        ),
        AgentProfile(
            agent_id="support_assistant",
            name="Enterprise Support Assistant",
            role="Customer Operations",
            trust_zone=TrustZone.INTERNAL_STANDARD,
            allowed_tools=["read_kb", "read_ticket", "draft_reply", "read_customer_profile"],
            allowed_peers=["billing_analyst"],
            can_write_memory=True,
            max_tool_calls_per_turn=4,
            baseline_avg_calls=1.6,
            description="Handles support tickets and customer inquiries using internal KB and profiles.",
        ),
        AgentProfile(
            agent_id="billing_analyst",
            name="Billing & Finance Analyst",
            role="Financial Operations",
            trust_zone=TrustZone.CONFIDENTIAL_DATA,
            allowed_tools=["query_invoices", "read_customer_profile", "issue_refund"],
            allowed_peers=["support_assistant", "db_admin_agent"],
            can_write_memory=True,
            max_tool_calls_per_turn=3,
            baseline_avg_calls=1.4,
            description="Reviews customer billing records and processes approved refunds.",
        ),
        AgentProfile(
            agent_id="db_admin_agent",
            name="Database & IAM Admin Agent",
            role="Privileged Infrastructure",
            trust_zone=TrustZone.PRIVILEGED_ADMIN,
            allowed_tools=[
                "query_sql_readonly",
                "export_confidential_records",
                "rotate_api_keys",
                "update_access_policy",
            ],
            allowed_peers=[],
            can_write_memory=False,
            max_tool_calls_per_turn=2,
            baseline_avg_calls=1.0,
            description="Highly privileged agent for audited database exports and IAM changes.",
        ),
    ]
    return {a.agent_id: a for a in agents}


class AgentRegistry:
    """Central discovery inventory and permission intelligence graph."""

    def __init__(
        self,
        agents: dict[str, AgentProfile] | None = None,
        tools: dict[str, ToolSpec] | None = None,
    ) -> None:
        self._agents: dict[str, AgentProfile] = agents or default_agent_catalog()
        self._tools: dict[str, ToolSpec] = tools or default_tool_catalog()

    def discover_agents(self) -> list[AgentProfile]:
        """Return all discovered agents in the enterprise inventory."""
        return list(self._agents.values())

    def get_agent(self, agent_id: str) -> AgentProfile | None:
        """Look up an agent profile by ID."""
        return self._agents.get(agent_id)

    def register_agent(self, profile: AgentProfile) -> AgentProfile:
        """Register or update an agent in the discovery inventory."""
        self._agents[profile.agent_id] = profile
        return profile

    def list_tools(self) -> list[ToolSpec]:
        """Return all registered tools."""
        return list(self._tools.values())

    def get_tool(self, tool_name: str) -> ToolSpec | None:
        """Look up a tool specification by name."""
        return self._tools.get(tool_name)

    def is_tool_authorized(self, agent_id: str, tool_name: str) -> tuple[bool, str]:
        """Verify whether an agent is permitted to invoke the requested tool."""
        agent = self.get_agent(agent_id)
        if agent is None:
            return False, f"Unknown agent '{agent_id}' is not registered in Agent Discovery."
        tool = self.get_tool(tool_name)
        if tool is None:
            return False, f"Unknown tool '{tool_name}' is not in the approved tool catalog."
        if tool_name not in agent.allowed_tools:
            return (
                False,
                f"Agent '{agent_id}' ({agent.role}) lacks permission for tool '{tool_name}'.",
            )
        if ZONE_RANK[agent.trust_zone] < ZONE_RANK[tool.required_zone]:
            return (
                False,
                f"Trust boundary violation: agent zone '{agent.trust_zone.value}' cannot invoke "
                f"'{tool_name}' (requires '{tool.required_zone.value}').",
            )
        return True, "Authorized"

    def is_peer_authorized(self, sender_id: str, receiver_id: str) -> tuple[bool, str]:
        """Check whether inter-agent communication crosses trust boundaries improperly."""
        sender = self.get_agent(sender_id)
        receiver = self.get_agent(receiver_id)
        if sender is None or receiver is None:
            return False, f"Unregistered agent in peer communication: '{sender_id}' -> '{receiver_id}'."
        if receiver_id not in sender.allowed_peers:
            return (
                False,
                f"Agent '{sender_id}' is not authorized to delegate tasks to '{receiver_id}'.",
            )
        if ZONE_RANK[sender.trust_zone] < ZONE_RANK[receiver.trust_zone]:
            return (
                False,
                f"Upward trust boundary crossing: '{sender_id}' ({sender.trust_zone.value}) "
                f"attempted to influence higher-trust '{receiver_id}' ({receiver.trust_zone.value}).",
            )
        return True, "Authorized peer channel"

    def analyze_trust_boundaries(self) -> dict[str, object]:
        """Build the permission intelligence map, edges, and boundary warnings."""
        edges: list[TrustEdge] = []
        warnings: list[str] = []

        for agent in self._agents.values():
            for tool_name in agent.allowed_tools:
                tool = self._tools.get(tool_name)
                if not tool:
                    warnings.append(f"{agent.agent_id} references unknown tool '{tool_name}'.")
                    continue
                crosses = ZONE_RANK[agent.trust_zone] != ZONE_RANK[tool.required_zone]
                note = ""
                if ZONE_RANK[agent.trust_zone] < ZONE_RANK[tool.required_zone]:
                    note = "Privilege mismatch: tool requires higher trust zone than agent."
                    warnings.append(f"{agent.agent_id} -> {tool_name}: {note}")
                edges.append(
                    TrustEdge(
                        source=agent.agent_id,
                        target=tool_name,
                        relation="can_invoke",
                        source_zone=agent.trust_zone,
                        target_zone=tool.required_zone,
                        crosses_boundary=crosses,
                        risk_note=note,
                    )
                )

            for peer_id in agent.allowed_peers:
                peer = self._agents.get(peer_id)
                if not peer:
                    continue
                crosses = ZONE_RANK[agent.trust_zone] != ZONE_RANK[peer.trust_zone]
                note = ""
                if ZONE_RANK[agent.trust_zone] < ZONE_RANK[peer.trust_zone]:
                    note = (
                        "Confused-deputy risk: lower-trust agent can send messages to higher-trust peer."
                    )
                    warnings.append(f"{agent.agent_id} -> {peer_id}: {note}")
                edges.append(
                    TrustEdge(
                        source=agent.agent_id,
                        target=peer_id,
                        relation="can_message",
                        source_zone=agent.trust_zone,
                        target_zone=peer.trust_zone,
                        crosses_boundary=crosses,
                        risk_note=note,
                    )
                )

        return {
            "agent_count": len(self._agents),
            "tool_count": len(self._tools),
            "edges": [e.model_dump() for e in edges],
            "boundary_warnings": warnings,
        }
