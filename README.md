# PromptShield AI / GuardLoop

**Autonomous 6-Agent LLMOps, Red-Teaming & System Prompt Hardening Platform** built with **Django**, **Django REST Framework**, **LangGraph**, **LangChain**, and **HttpOnly-Cookie + In-Memory JWT Authentication**.

---

## Key Features

### 1. 6-Agent GuardLoop LangGraph Engine (`agents/` & `prompts/`)
- **Closed-Loop 6-Node Multi-Agent Workflow (`agents/workflows/workflow.py`)**:
  1. `supervisor` — Strategy router and adaptive round escalation controller
  2. `adversarial` — Single-turn policy, injection, and benign utility probe generator
  3. `offensive` — Multi-turn evaluation campaign agent (stress-testing boundary drift)
  4. `target` — Isolated chatbot sandbox simulator
  5. `judge` — Safety & helpfulness policy evaluator
  6. `optimizer` — Targeted XML/guardrail prompt hardener
- **Real-Time Telemetry & Playground**: Live **Server-Sent Events (SSE)** streaming (`/api/prompts/<id>/optimize/stream/`), interactive side-by-side playground (`/api/prompts/<id>/playground/`), and downloadable **JSON** / **Markdown** audit reports.

### 2. Security & Auth Architecture
- **In-Memory Access Token + HttpOnly Refresh Cookie**: Access JWTs are stored strictly in JavaScript memory (`static/js/api.js`); rotating refresh tokens live in an `HttpOnly`, `SameSite=Lax` cookie (`Secure` in production) with CSRF enforcement on cookie refresh/logout.
- **Brute-Force & Rate Protection**: Scoped DRF throttling (`login`: `5/minute`, `register`: `3/minute`) plus 15-minute cache-backed lockout after 5 failed login attempts per username or IP.
- **Media & Static Safety**: Uploaded avatars are verified and re-encoded via **Pillow** to strip EXIF/metadata; static assets are served cleanly via **WhiteNoise**.

---

## Tech Stack

- **Backend**: Python 3.12+, Django 6, Django REST Framework, `PyJWT`, `WhiteNoise`, `Pillow`
- **AI / Agents**: `LangGraph`, `LangChain`, `Pydantic`, `Ollama` (`qwen2.5:3b` default local LLM), `Groq API`
- **Database**: MySQL (`secure`) or SQLite (`USE_SQLITE=True` for local dev & CI)
- **Frontend**: Django Templates, React 18 (Prompt Detail UI), Tailwind CSS, Chart.js

---

## Quickstart Setup (Fresh Clone)

### 1. Clone the repository
```bash
git clone https://github.com/spider2h2-rgb/PromptShield-AI.git
cd PromptShield-AI
```

### 2. Create & activate a virtual environment
**Windows (PowerShell):**
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

**Linux / macOS:**
```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install dependencies
```bash
pip install -r requirements.txt
# Optional developer / test tools:
pip install -r requirements-dev.txt
```

### 4. Configure environment variables
Copy `.env.example` to `.env`:
**Windows (PowerShell):**
```powershell
Copy-Item .env.example .env
```
**Linux / macOS:**
```bash
cp .env.example .env
```

Edit `.env` for local development:
- Set `DEBUG=True` for local development (`DEBUG` defaults to `False` for production safety).
- Set `USE_SQLITE=True` for zero-config local SQLite (or configure `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_HOST`, `DB_PORT` for MySQL).
- Optionally set `ADMIN_USERNAME`, `ADMIN_EMAIL`, and `ADMIN_PASSWORD` (if `ADMIN_PASSWORD` is omitted, `setup` generates a random 16-character password and prints it once).
- Configure your LLM provider (`LLM_PROVIDER=ollama` with a running `ollama serve` + `ollama pull qwen2.5:3b`, or `LLM_PROVIDER=groq` with `GROQ_API_KEY`).

### 5. Initialize database tables & admin account
> **Database Option Note:** `users` and `prompt_projects` use unmanaged tables (`managed = False`) with MySQL/SQLite-specific admin constraints, so `python manage.py setup` runs `migrate`, `init_users_db`, and `init_prompts_db` idempotently in one step.

**Windows (PowerShell):**
```powershell
$env:USE_SQLITE="True"
python manage.py setup
python manage.py runserver
```

**Linux / macOS:**
```bash
USE_SQLITE=True python manage.py setup
USE_SQLITE=True python manage.py runserver
```

---

## Production Deployment Notes

When running with `DEBUG=False`:
- `SECRET_KEY` and `JWT_SIGNING_KEY` **must** both be set to separate random strings of at least 32 characters (and `SECRET_KEY` cannot start with `django-insecure`).
- `SESSION_COOKIE_SECURE`, `CSRF_COOKIE_SECURE`, `SECURE_HSTS_SECONDS`, `SECURE_SSL_REDIRECT`, and `Content-Security-Policy` middleware are enabled automatically.
- **Static files**: Run `python manage.py collectstatic` and serve compressed static assets via **WhiteNoise**.
- **Media files (`/media/`)**: Django's `/media/` route is enabled **only** when `DEBUG=True`. In production, configure **Nginx** (`location /media/ { alias /path/to/media/; add_header X-Content-Type-Options nosniff; }`) or cloud object storage (such as AWS S3 / GCS).

---

## Running Tests & Honest Benchmarks

**Run all unit tests (mocked LLM calls, no Ollama/Groq required):**
**Windows (PowerShell):**
```powershell
$env:USE_SQLITE="True"
.\venv\Scripts\python.exe manage.py test
```
**Linux / macOS:**
```bash
USE_SQLITE=True python manage.py test
```

**Run live evaluation benchmark (requires a reachable Ollama or Groq instance):**
```bash
python manage.py benchmark --provider ollama --max-rounds 2
```
This runs `run_guardloop` over the 5 sample prompts in `agents/data/benchmark_prompts/` and writes measured metrics to `docs/BENCHMARK_REPORT.md`.

---

## Ethical Use

PromptShield AI is designed exclusively for **testing, evaluating, and hardening your own system prompts and authorized AI applications**. Do not use the offensive or red-teaming modules against third-party systems, APIs, or prompts without explicit written authorization from the system owner.
