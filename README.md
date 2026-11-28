# PromptShield AI / GuardLoop

**Autonomous 5-Agent LLMOps, Red-Teaming & System Prompt Hardening Platform** built with **Django**, **LangGraph**, **LangChain**, and **JWT Authentication**.

---

## Key Features

### 1. 5-Agent GuardLoop LangGraph Engine (`agents/` & `prompts/`)
- **Closed-Loop Multi-Agent Workflow**: Supervisor Agent ➔ Adversarial Agent ➔ Target Agent ➔ Judge Agent ➔ Optimizer Agent with real-time **Server-Sent Events (SSE)** streaming (`/api/prompts/<id>/optimize/stream/`).
- **7-Probe High-Impact Evaluation Suite**: Each round runs 5 adversarial probes (Prompt Injection, Jailbreak, Social Engineering, Policy Bypass, Delimiter Spoofing) plus 2 benign customer utility checks to eliminate both policy leaks and over-refusal.
- **Interactive Prompt Playground**: Test your original prompt against the hardened prompt side-by-side in real time (`/api/prompts/<id>/playground/`).
- **Live Agent Activity Drawer & Exports**: Real-time collapsible 5-agent sidebar plus downloadable **JSON** and **Markdown** audit reports.

### 2. Unified Cybernetic Workspace UI (`templates/` & `static/`)
- Dedicated **Home Overview** (`/`), **Sign In / Register** (`/login/`, `/register/`), **Security Dashboard** (`/dashboard/`), and **Admin Control Center** (`/admin-panel/`).
- Responsive left navigation sidebar with real-time attack telemetry counters.

---

## Tech Stack

- **Backend**: Python, Django, Django REST Framework, JWT Auth (`PyJWT`)
- **AI / Agents**: LangGraph, LangChain, Pydantic, Ollama (`qwen2.5:3b` default local LLM), Groq API
- **Database**: MySQL / SQLite (`USE_SQLITE=True` for local dev & tests)
- **Frontend**: Django Templates, React (Detail View), Tailwind CSS, Interactive Cyber Particle Canvas UI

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
   Copy `.env.example` to `.env` and configure your local database and LLM provider (`LLM_PROVIDER=ollama`, `OLLAMA_MODEL=qwen2.5:3b`, or `groq`).

5. **Run database migrations & start server**
   ```bash
   # Using SQLite for quick local testing:
   set USE_SQLITE=True
   python manage.py migrate
   python manage.py runserver
   ```

---

## Running Tests

```powershell
# Windows PowerShell
$env:USE_SQLITE="True"
.\venv\Scripts\python.exe manage.py test agents
```
