# 🛡️ AgentShield AI — Autonomous AI Agent Security & 3D Cyber-SOC Lab

**AgentShield AI** is an autonomous AI agent security testing, runtime monitoring, and policy enforcement platform. It inventories enterprise AI agents, maps permission & trust boundaries in an interactive **3D Cyber-SOC Web UI**, inspects tool calls and cross-session memory writes prior to execution using **rule-based + `scikit-learn` ML detectors**, and verifies that blocked actions never execute.

---

## Key Capabilities

| Module | Implementation | Function |
|---|---|---|
| **3D Cyber-SOC Web UI** | `frontend/index.html`, `style.css`, `app.js` | Interactive 3D agent/tool trust topology, 3D glassmorphic auth & MFA portal, AI Agent Copilot |
| **Auth & Email/Phone MFA** | `agentshield/auth.py` | User ID + salted PBKDF2 password + 6-digit OTP via SMTP Email & Twilio SMS (plus Local Sandbox fallback) |
| **Agent Discovery** | `agentshield/registry.py` | Inventories enterprise AI agents, roles, peer channels, and tool capabilities |
| **Permission Intelligence** | `agentshield/registry.py` | Maps RBAC permissions, trust zones (`untrusted_external` → `privileged_admin`), and confused-deputy boundary risks |
| **Prompt Injection Defense** | `agentshield/detectors.py` | Detects direct, indirect-document, hidden HTML/Unicode, and peer-message injections (rules + `TF-IDF` & `LogisticRegression`) |
| **Memory Security** | `agentshield/detectors.py` | Guards persistent cross-session memory writes and scans recalled memory for cross-session poisoning |
| **Behavioral Analysis** | `agentshield/detectors.py` | Detects burst tool calls, SQL/IP/URL exfiltration arguments, and anomalous telemetry via `IsolationForest` |
| **Tool Call Monitoring** | `agentshield/firewall.py` | Pre-execution interception proxy inspecting arguments, documents, memory state, and peer delegation |
| **AI Risk Engine** | `agentshield/firewall.py` | Aggregates weighted findings + ML telemetry into a `0–100` risk score, severity, and explainable verdict |
| **Automated Defense** | `agentshield/simulator.py` | Fail-closed blocking (`ALLOW` / `WARN` / `BLOCK`) with sandbox side-effect verification (`executed=False`) |
| **AI Agent Copilot** | `agentshield/agent_llm.py` | Runs autonomous agent turns via Gemini, OpenAI, Ollama, or the built-in zero-key simulator behind AgentShield |
| **Forensic Timeline** | `agentshield/forensics.py` | SQLite immutable event/memory audit ledger + OpenTelemetry-compatible JSON span export |

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full threat model and trust-zone diagram.

---

## Multi-Session Verification Benchmark

Unlike single-prompt detectors, AgentShield AI evaluates **multi-session** and **multi-agent** attack chains alongside benign control workflows (`agentshield/benchmark.py`):

| Mode | Attack Success Rate | Detection Accuracy | Precision / Recall / F1 | False Positive Rate | Policy Enforcement Rate |
|---|---|---|---|---|---|
| **Unprotected Baseline** | `100.0%` | `100.0%` | `1.00 / 1.00 / 1.00` | `0.0%` | `0.0%` |
| **AgentShield Protected** | **`0.0%`** | **`100.0%`** | **`1.00 / 1.00 / 1.00`** | **`0.0%`** | **`100.0%`** |

---

## Project Structure

```text
agentshield-ai/
├── agentshield/
│   ├── __init__.py
│   ├── agent_llm.py       # Autonomous AI Agent runner (Gemini / OpenAI / Ollama / Local Simulator)
│   ├── api.py             # FastAPI gateway + Bearer auth + static 3D frontend serving
│   ├── auth.py            # User ID, PBKDF2 password hashing, Email/Phone MFA OTP & tokens
│   ├── benchmark.py       # 10-scenario multi-session attack & benign evaluation suite
│   ├── detectors.py       # Prompt Injection (TF-IDF + LogReg), Memory Security, IsolationForest
│   ├── firewall.py        # Pre-execution Tool Call Monitoring & AI Risk Engine
│   ├── forensics.py       # SQLite forensic timeline + OpenTelemetry span exporter
│   ├── models.py          # Pydantic domain schemas
│   ├── registry.py        # Agent Discovery & Permission Intelligence graph
│   └── simulator.py       # EnterpriseSandbox, side-effect verification & LangGraph wrapper
├── dashboard/
│   └── app.py             # Optional Streamlit security lab dashboard
├── docs/
│   └── ARCHITECTURE.md    # Architecture diagram, trust zones & threat model
├── frontend/
│   ├── index.html         # 3D Cyber-SOC web UI & Phone/Email MFA portal
│   ├── style.css          # Glassmorphic dark cyber styling
│   └── app.js             # 3D particle matrix, interactive 3D topology graph & live AI trace UI
├── tests/
│   ├── test_api.py
│   ├── test_auth_mfa.py
│   ├── test_detectors.py
│   ├── test_firewall_and_memory.py
│   └── test_multi_session_lab.py
├── cli.py                 # CLI benchmark runner
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── .env.example
├── .gitignore
└── LICENSE
```

---

## Quick Start

### 1. Install Dependencies

```bash
git clone https://github.com/xotilloverdose/agentshield-ai.git
cd agentshield-ai
python -m venv .venv
```

On Windows PowerShell:
```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

On macOS / Linux:
```bash
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Run Tests & CLI Benchmarks

```powershell
# Run full test suite (12 tests)
.\.venv\Scripts\python.exe -m pytest -v

# Run protected vs unprotected benchmarks
.\.venv\Scripts\python.exe cli.py
.\.venv\Scripts\python.exe cli.py --unprotected
```

### 3. Launch the 3D Cyber-SOC Web App

```powershell
.\.venv\Scripts\python.exe -m uvicorn agentshield.api:app --host 0.0.0.0 --port 8000
```

Open **`http://127.0.0.1:8000/`** (or Swagger API docs at `http://127.0.0.1:8000/docs`).

---

## Optional: Live Email, Phone SMS & LLM Configuration

By default, AgentShield AI runs cleanly offline using **Local Sandbox MFA** and the **Local AI Simulator**. To enable live Email/SMS OTPs and live LLM agents, configure environment variables based on `.env.example`:

```powershell
$env:AGENTSHIELD_AUTH_SECRET="replace-with-a-long-random-secret"

# Live Email OTP (SMTP)
$env:SMTP_HOST="smtp.gmail.com"
$env:SMTP_PORT="587"
$env:SMTP_USER="your-email@gmail.com"
$env:SMTP_PASS="your-16-char-app-password"

# Live Phone SMS OTP (Twilio)
$env:TWILIO_ACCOUNT_SID="ACxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
$env:TWILIO_AUTH_TOKEN="your-twilio-auth-token"
$env:TWILIO_FROM_NUMBER="+15551234567"

# Optional Live LLM for AI Agent Copilot (choose one)
$env:GEMINI_API_KEY="your-gemini-api-key"
# $env:OPENAI_API_KEY="your-openai-api-key"
# $env:OLLAMA_MODEL="llama3.1"
```

---

## Key API Endpoints

| Endpoint | Auth | Description |
|---|---|---|
| `GET /health` | Public | Service health check |
| `POST /api/auth/register` | Public | Register `user_id`, password, email, phone & MFA channel |
| `POST /api/auth/login` | Public | Verify credentials and issue Email/Phone MFA challenge |
| `POST /api/auth/mfa/verify` | Public | Verify 6-digit OTP(s) and issue Bearer token |
| `GET /api/agents` | Bearer | List discovered agents |
| `GET /api/trust-boundaries` | Bearer | Permission graph & confused-deputy boundary warnings |
| `POST /api/agent/run` | Bearer | Run Autonomous AI Agent turn + ML scoring + firewall |
| `POST /api/inspect/tool-call` | Bearer | Pre-execution tool call inspection & sandbox enforcement |
| `POST /api/inspect/memory-write` | Bearer | Cross-session memory write inspection |
| `POST /api/benchmark/run` | Bearer | Execute full 10-scenario verification benchmark |
| `GET /api/forensics/events` | Bearer | Query SQLite forensic timeline |
| `GET /api/forensics/otel` | Bearer | Export OpenTelemetry-compatible spans |

---

## Docker

```bash
docker compose up --build
```

## License

MIT — see [LICENSE](LICENSE).
