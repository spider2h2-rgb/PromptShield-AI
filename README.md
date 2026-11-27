# PromptShield AI / GuardLoop

**Autonomous Multi-Agent AI Red-Teaming, LLM Vulnerability Detection, AI Fix-Prompt Generator & Real-Time Prompt Firewall Platform** built with **Django**, **LangGraph**, **LangChain**, and **OWASP LLM Top 10 (2025)** compliance mapping.

---

## Key Features

### 1. Offensive Autonomous Red-Teaming (`offensive/`)
- **Multi-Agent LangGraph Workflow**: Target Analyzer ➔ Persistent Attack Memory ➔ Attack Strategy Planner ➔ Specialized Attack Generator (17 categories + benign utility checks) ➔ Target Executor ➔ Judge Evaluator ➔ Vulnerability Analyzer ➔ Fix Prompt Generator.
- **Persistent Attack Memory**: Versioned JSON storage (`offensive/memory/attack_memory.json`) with target fingerprinting and three modes: `incremental`, `replay`, and `full_discovery`.
- **Live Streaming Terminal**: Asynchronous assessment execution with real-time progress bar and stage telemetry (`/offensive/<id>/progress/`).
- **Live HTTP/REST Chatbot Target Mode**: Red-team either a pasted system prompt or a live chatbot HTTP API (Generic JSON or OpenAI-compatible `/v1/chat/completions`) with SSRF protection.
- **Non-Mutating AI Fix Prompt Generator & Before/After Verifier**: Generates per-vulnerability and consolidated `<system_guardrails>` fix prompts without automatically altering the target prompt, plus an in-memory **Verify Fix** simulator (`POST /offensive/<id>/verify-fix/`).
- **OWASP LLM Top 10 (2025) Compliance, Charts & Exports**: Visual Severity & Category Defense charts (Chart.js), OWASP scorecard, downloadable **JSON** & **Markdown** reports, and a **CI/CD Security Gate** endpoint (`/offensive/<id>/ci-gate/`).

### 2. Defensive GuardLoop Optimization (`prompts/` & `agents/`)
- **5-Agent LangGraph Supervisor Loop**: Supervisor ➔ Adversarial Agent ➔ Target Agent ➔ Judge Agent ➔ Optimizer Agent with SSE streaming (`/api/prompts/<id>/optimize/stream/`).
- **Interactive Prompt Playground**: Test hardened prompts against adversarial inputs in real time.

### 3. Real-Time Prompt Firewall (`/api/shield/scan/` & `/offensive/firewall/`)
- Sub-5ms deterministic inspection engine catching prompt injections, jailbreaks, system prompt extraction, delimiter spoofing, API keys/PII leaks, SQL/shell injection, and obfuscation with `SAFE` / `WARN` / `BLOCKED` verdicts and automatic secret redaction.

---

## Tech Stack

- **Backend**: Python, Django, Django REST Framework, JWT Auth (`PyJWT`)
- **AI / Agents**: LangGraph, LangChain, Pydantic, Groq API, Ollama (local LLM)
- **Database**: MySQL / SQLite (`USE_SQLITE=True` for local dev & tests)
- **Frontend**: Django Templates, Tailwind CSS, Chart.js, interactive Cyber Particle Canvas UI

---

## Quickstart Setup

1. **Clone the repository**
   ```bash
   git clone https://github.com/spider2h2-rgb/PromptShield-AI.git
   cd PromptShield-AI
   ```

2. **Create & activate virtual environment**
   ```bash
   python -m venv venv
   # Windows:
   .\venv\Scripts\activate
   # Linux/macOS:
   source venv/bin/activate
   ```

3. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

4. **Configure environment variables**
   Copy `.env.example` to `.env` and fill in your local database & LLM provider settings (`LLM_PROVIDER=ollama` or `groq`, `OLLAMA_MODEL`, `GROQ_API_KEY`, etc.).

5. **Run database migrations & start server**
   ```bash
   # Using SQLite for quick local testing:
   set USE_SQLITE=True
   python manage.py migrate
   python manage.py runserver
   ```

---

## Running Tests

```bash
# Windows PowerShell
$env:USE_SQLITE="True"
.\venv\Scripts\python.exe manage.py test offensive
.\venv\Scripts\python.exe manage.py test agents
```
