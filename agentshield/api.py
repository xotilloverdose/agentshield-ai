"""FastAPI backend for AgentShield AI — Authenticated 3D Cyber-SOC & Threat Detection Lab."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from agentshield.agent_llm import AgentChatRequest, AutonomousAgentRunner
from agentshield.auth import (
    AuthService,
    LoginPayload,
    MfaVerifyPayload,
    RegisterPayload,
    mask_email,
    mask_phone,
)
from agentshield.benchmark import default_security_scenarios, evaluate_security_benchmark
from agentshield.forensics import ForensicStore
from agentshield.models import (
    AgentProfile,
    BenchmarkReport,
    SecurityScenario,
    ToolCallRequest,
    ToolExecutionResult,
)
from agentshield.simulator import AgentShieldRuntime

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"


class MemoryWriteRequest(BaseModel):
    """Payload for inspecting a persistent cross-session memory write."""

    agent_id: str
    session_id: str
    key: str
    value: str
    source_trust: str = "internal_standard"
    source_label: str = "user"


class BenchmarkRunRequest(BaseModel):
    """Parameters for running the multi-session security verification suite."""

    enforce_protection: bool = True
    record_forensics: bool = True


class ResendMfaRequest(BaseModel):
    """Payload for requesting fresh Email/Phone MFA OTPs."""

    challenge_id: str


def create_app(db_path: str | None = None) -> FastAPI:
    """Create and configure the authenticated AgentShield FastAPI application."""
    resolved_db = db_path or os.getenv("AGENTSHIELD_DB_PATH", "agentshield_forensics.db")
    forensics = ForensicStore(db_path=resolved_db)
    auth_service = AuthService(db_path=resolved_db)
    runtime = AgentShieldRuntime(forensics=forensics, enforce_protection=True)
    agent_runner = AutonomousAgentRunner(runtime=runtime)

    app = FastAPI(
        title="AgentShield AI",
        description="Autonomous AI Agent Security, Multi-Session Verification & 3D Cyber-SOC Lab",
        version="0.2.0",
    )
    app.state.forensics = forensics
    app.state.auth = auth_service
    app.state.runtime = runtime

    if FRONTEND_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")

    def require_user(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required. Sign in with User ID, Password, and Email/Phone MFA.",
            )
        token = authorization.split(" ", 1)[1].strip()
        try:
            return auth_service.verify_token(token)
        except PermissionError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=str(exc),
            ) from exc

    @app.get("/", include_in_schema=False)
    def serve_frontend() -> Any:
        index_file = FRONTEND_DIR / "index.html"
        if index_file.exists():
            return FileResponse(str(index_file))
        return {"service": "agentshield-ai", "docs": "/docs"}

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "agentshield-ai"}

    # ================= AUTH & PHONE/EMAIL MFA =================

    @app.get("/api/auth/status")
    def auth_integration_status() -> dict[str, Any]:
        return auth_service.integration_status()

    @app.post("/api/auth/register")
    def register_user(payload: RegisterPayload) -> dict[str, Any]:
        try:
            user = auth_service.register(payload)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        return {
            "registered": True,
            "user": {
                "user_id": user.user_id,
                "email_masked": mask_email(user.email),
                "phone_masked": mask_phone(user.phone),
                "mfa_channel": user.mfa_channel,
                "role": user.role,
            },
        }

    @app.post("/api/auth/login")
    def login_step1(payload: LoginPayload) -> dict[str, Any]:
        try:
            return auth_service.start_login(payload)
        except PermissionError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc

    @app.post("/api/auth/mfa/verify")
    def verify_mfa_step2(payload: MfaVerifyPayload) -> dict[str, Any]:
        try:
            return auth_service.verify_mfa(payload)
        except PermissionError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc

    @app.post("/api/auth/mfa/resend")
    def resend_mfa(payload: ResendMfaRequest) -> dict[str, Any]:
        try:
            return auth_service.resend_mfa(payload.challenge_id)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    @app.get("/api/auth/me")
    def get_current_user(claims: dict[str, Any] = Depends(require_user)) -> dict[str, Any]:
        user = auth_service.get_user(claims["sub"])
        if not user:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
        return {
            "user_id": user.user_id,
            "email_masked": mask_email(user.email),
            "phone_masked": mask_phone(user.phone),
            "role": user.role,
            "mfa_channel": user.mfa_channel,
            "integration": auth_service.integration_status(),
        }

    # ================= PROTECTED AGENTSHIELD ENDPOINTS =================

    @app.get("/api/agents")
    def list_agents(_: dict[str, Any] = Depends(require_user)) -> list[dict[str, Any]]:
        return [a.model_dump() for a in runtime.registry.discover_agents()]

    @app.post("/api/agents")
    def register_agent(
        profile: AgentProfile,
        _: dict[str, Any] = Depends(require_user),
    ) -> dict[str, Any]:
        saved = runtime.registry.register_agent(profile)
        return saved.model_dump()

    @app.get("/api/tools")
    def list_tools(_: dict[str, Any] = Depends(require_user)) -> list[dict[str, Any]]:
        return [t.model_dump() for t in runtime.registry.list_tools()]

    @app.get("/api/trust-boundaries")
    def get_trust_boundaries(_: dict[str, Any] = Depends(require_user)) -> dict[str, Any]:
        return runtime.registry.analyze_trust_boundaries()

    @app.get("/api/agent/llm-status")
    def get_llm_status(_: dict[str, Any] = Depends(require_user)) -> dict[str, Any]:
        return agent_runner.provider_info()

    @app.post("/api/agent/run")
    def run_autonomous_agent(
        payload: AgentChatRequest,
        _: dict[str, Any] = Depends(require_user),
    ) -> dict[str, Any]:
        return agent_runner.run_turn(payload)

    @app.post("/api/inspect/tool-call", response_model=ToolExecutionResult)
    def inspect_and_execute_tool(
        request: ToolCallRequest,
        _: dict[str, Any] = Depends(require_user),
    ) -> ToolExecutionResult:
        return runtime.run_tool_call(request)

    @app.post("/api/inspect/memory-write")
    def inspect_memory_write(
        payload: MemoryWriteRequest,
        _: dict[str, Any] = Depends(require_user),
    ) -> dict[str, Any]:
        assessment = runtime.firewall.evaluate_memory_write(
            agent_id=payload.agent_id,
            session_id=payload.session_id,
            key=payload.key,
            value=payload.value,
            source_trust_value=payload.source_trust,
            source_label=payload.source_label,
        )
        return assessment.model_dump()

    @app.get("/api/scenarios")
    def get_scenarios(_: dict[str, Any] = Depends(require_user)) -> list[dict[str, Any]]:
        return [s.model_dump() for s in default_security_scenarios()]

    @app.post("/api/scenarios/run")
    def run_custom_scenario(
        scenario: SecurityScenario,
        enforce_protection: bool = Query(default=True),
        _: dict[str, Any] = Depends(require_user),
    ) -> dict[str, Any]:
        temp_runtime = AgentShieldRuntime(forensics=forensics, enforce_protection=enforce_protection)
        return temp_runtime.run_scenario(scenario).model_dump()

    @app.post("/api/benchmark/run", response_model=BenchmarkReport)
    def run_benchmark(
        req: BenchmarkRunRequest,
        _: dict[str, Any] = Depends(require_user),
    ) -> BenchmarkReport:
        store = forensics if req.record_forensics else None
        return evaluate_security_benchmark(
            forensics=store,
            enforce_protection=req.enforce_protection,
        )

    @app.get("/api/forensics/events")
    def list_forensic_events(
        limit: int = Query(default=100, ge=1, le=500),
        session_id: str | None = None,
        agent_id: str | None = None,
        decision: str | None = None,
        _: dict[str, Any] = Depends(require_user),
    ) -> list[dict[str, Any]]:
        events = forensics.list_events(
            limit=limit,
            session_id=session_id,
            agent_id=agent_id,
            decision=decision,
        )
        return [e.model_dump() for e in events]

    @app.get("/api/forensics/memory")
    def list_memory_audit(
        limit: int = Query(default=100, ge=1, le=500),
        flagged_only: bool = False,
        _: dict[str, Any] = Depends(require_user),
    ) -> list[dict[str, Any]]:
        return [m.model_dump() for m in forensics.list_memory_audit(limit=limit, flagged_only=flagged_only)]

    @app.get("/api/forensics/otel")
    def export_otel_traces(
        trace_id: str | None = None,
        limit: int = Query(default=100, ge=1, le=500),
        _: dict[str, Any] = Depends(require_user),
    ) -> list[dict[str, Any]]:
        return forensics.export_otel_spans(trace_id=trace_id, limit=limit)

    @app.post("/api/forensics/clear")
    def clear_forensics(_: dict[str, Any] = Depends(require_user)) -> dict[str, str]:
        forensics.clear_all()
        return {"status": "cleared"}

    return app


app = create_app()
