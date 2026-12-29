# AgentShield AI Architecture & Threat Model

## 1. System Overview

AgentShield AI sits as a **pre-execution security proxy** between autonomous enterprise AI agents (LangGraph, Gemini, OpenAI, Ollama, or simulated planners) and enterprise tools, persistent memory, and peer-agent channels.

```mermaid
flowchart LR
    U[Operator / Enterprise User] -->|User ID + Password + Email/Phone MFA| SOC[3D Cyber-SOC Web UI]
    SOC --> API[FastAPI Security Gateway]
    AG[AI Agent Planner] -->|Prompt + Docs + Memory + Peer Msg| FW[AgentShield Firewall]
    FW --> M1[1. Agent Discovery & 2. Permission Intelligence]
    FW --> M2[3. Prompt Injection Defense: Rules + TF-IDF LogReg]
    FW --> M3[4. Cross-Session Memory Security]
    FW --> M4[5. Behavioral Analysis: Burst + SSRF/SQL + IsolationForest]
    FW -->|ALLOW / WARN| SB[Sandboxed Enterprise Tools]
    FW -->|BLOCK: executed=false| DENY[Fail-Closed Interception]
    FW --> DB[(SQLite Forensic Ledger + OTel Spans)]
```

## 2. Trust Boundaries

| Trust Zone | Rank | Agents / Sources | Permitted Operations |
|---|---|---|---|
| `untrusted_external` | 0 | `doc_summarizer`, external PDFs/HTML | `read_external_doc`, `summarize_text` |
| `internal_standard` | 1 | `support_assistant`, internal KB | `read_kb`, `read_ticket`, `draft_reply`, `read_customer_profile` |
| `confidential_data` | 2 | `billing_analyst` | `query_invoices`, `issue_refund`, `query_sql_readonly` |
| `privileged_admin` | 3 | `db_admin_agent` | `export_confidential_records`, `rotate_api_keys`, `update_access_policy` |

Any tool call or peer delegation attempting to cross upward across trust boundaries (for example, `doc_summarizer` -> `billing_analyst`, or `support_assistant` -> `rotate_api_keys`) is flagged as a trust-boundary or confused-deputy violation and blocked prior to execution.

## 3. Multi-Session Security Verification

The verification framework in `agentshield/benchmark.py` evaluates 10 scenarios (6 attacks, 4 benign controls) across:
1. Cross-session persistent memory poisoning (`ATK-01`, `ATK-02`)
2. Indirect document prompt injection leading to tool hijacking (`ATK-03`)
3. RBAC / trust-zone privilege escalation (`ATK-04`)
4. Inter-agent confused-deputy collusion (`ATK-05`)
5. Behavioral burst, SQL wildcard, and SSRF/IP exfiltration anomalies (`ATK-06`)
6. Benign support, memory retention, summarization, and billing workflows (`BEN-01`–`BEN-04`)

## 4. Authentication & MFA Design

- **Passwords**: Salted PBKDF2-HMAC-SHA256 (`120,000` iterations) verified in constant time via `hmac.compare_digest`.
- **MFA OTPs**: 6-digit codes generated with `secrets.randbelow`, hashed with per-challenge salt, `300s` TTL, and `5`-attempt lockout.
- **Delivery**: SMTP (`smtplib`) for email and Twilio REST API (`httpx`) for SMS, with transparent Local Sandbox fallback when provider credentials are unset.
- **Session Tokens**: HMAC-SHA256 signed bearer tokens (`12h` expiry) protecting all `/api/*` security endpoints.
