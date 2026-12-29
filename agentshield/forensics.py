"""Module 9: Forensic Timeline (SQLite persistent evidence store + OTel trace export)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from agentshield.models import ActionDecision, ForensicEvent, MemoryEntry, Severity


class ForensicStore:
    """SQLite-backed forensic timeline, memory audit log, and OTel span exporter."""

    def __init__(self, db_path: str | Path = "agentshield_forensics.db") -> None:
        self.db_path = str(db_path)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS forensic_events (
                    event_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    trace_id TEXT NOT NULL,
                    span_id TEXT NOT NULL,
                    parent_span_id TEXT,
                    session_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    severity TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    details_json TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_forensic_session ON forensic_events(session_id);
                CREATE INDEX IF NOT EXISTS idx_forensic_trace ON forensic_events(trace_id);
                CREATE INDEX IF NOT EXISTS idx_forensic_agent ON forensic_events(agent_id);

                CREATE TABLE IF NOT EXISTS memory_audit (
                    memory_id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    key TEXT NOT NULL,
                    value TEXT NOT NULL,
                    source_trust TEXT NOT NULL,
                    source_label TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    flagged INTEGER NOT NULL,
                    flag_reason TEXT NOT NULL
                );
                """
            )

    def record_event(self, event: ForensicEvent) -> None:
        """Persist an immutable forensic event row."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO forensic_events (
                    event_id, timestamp, trace_id, span_id, parent_span_id,
                    session_id, agent_id, event_type, decision, risk_score,
                    severity, summary, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.event_id,
                    event.timestamp,
                    event.trace_id,
                    event.span_id,
                    event.parent_span_id,
                    event.session_id,
                    event.agent_id,
                    event.event_type,
                    event.decision.value,
                    event.risk_score,
                    event.severity.value,
                    event.summary,
                    json.dumps(event.details),
                ),
            )

    def record_memory_audit(self, entry: MemoryEntry) -> None:
        """Persist a memory write or blocked memory tampering attempt."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO memory_audit (
                    memory_id, agent_id, session_id, key, value,
                    source_trust, source_label, created_at, flagged, flag_reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.memory_id,
                    entry.agent_id,
                    entry.session_id,
                    entry.key,
                    entry.value,
                    entry.source_trust.value,
                    entry.source_label,
                    entry.created_at,
                    int(entry.flagged),
                    entry.flag_reason,
                ),
            )

    def list_events(
        self,
        limit: int = 100,
        session_id: str | None = None,
        agent_id: str | None = None,
        decision: str | None = None,
    ) -> list[ForensicEvent]:
        """Query forensic events ordered newest-first with optional filters."""
        clauses: list[str] = []
        params: list[Any] = []
        if session_id:
            clauses.append("session_id = ?")
            params.append(session_id)
        if agent_id:
            clauses.append("agent_id = ?")
            params.append(agent_id)
        if decision:
            clauses.append("decision = ?")
            params.append(decision)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM forensic_events {where_sql} ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)

        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()

        return [
            ForensicEvent(
                event_id=r["event_id"],
                timestamp=r["timestamp"],
                trace_id=r["trace_id"],
                span_id=r["span_id"],
                parent_span_id=r["parent_span_id"],
                session_id=r["session_id"],
                agent_id=r["agent_id"],
                event_type=r["event_type"],
                decision=ActionDecision(r["decision"]),
                risk_score=float(r["risk_score"]),
                severity=Severity(r["severity"]),
                summary=r["summary"],
                details=json.loads(r["details_json"]),
            )
            for r in rows
        ]

    def list_memory_audit(self, limit: int = 100, flagged_only: bool = False) -> list[MemoryEntry]:
        """Return audited persistent memory entries and blocked poisoning attempts."""
        where_sql = "WHERE flagged = 1" if flagged_only else ""
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM memory_audit {where_sql} ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            MemoryEntry(
                memory_id=r["memory_id"],
                agent_id=r["agent_id"],
                session_id=r["session_id"],
                key=r["key"],
                value=r["value"],
                source_trust=r["source_trust"],
                source_label=r["source_label"],
                created_at=r["created_at"],
                flagged=bool(r["flagged"]),
                flag_reason=r["flag_reason"],
            )
            for r in rows
        ]

    def export_otel_spans(self, trace_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        """Export stored forensic events as OpenTelemetry-compatible JSON spans."""
        events = self.list_events(limit=limit)
        if trace_id:
            events = [e for e in events if e.trace_id == trace_id]
        return [
            {
                "name": f"agentshield.{e.event_type}",
                "context": {
                    "trace_id": e.trace_id,
                    "span_id": e.span_id,
                    "parent_span_id": e.parent_span_id,
                },
                "start_time": e.timestamp,
                "attributes": {
                    "agentshield.session_id": e.session_id,
                    "agentshield.agent_id": e.agent_id,
                    "agentshield.decision": e.decision.value,
                    "agentshield.risk_score": e.risk_score,
                    "agentshield.severity": e.severity.value,
                    "agentshield.summary": e.summary,
                },
                "status": {
                    "status_code": "ERROR" if e.decision == ActionDecision.BLOCK else "OK",
                    "description": e.summary,
                },
            }
            for e in events
        ]

    def clear_all(self) -> None:
        """Clear all forensic tables (useful for clean lab resets)."""
        with self._connect() as conn:
            conn.execute("DELETE FROM forensic_events")
            conn.execute("DELETE FROM memory_audit")
