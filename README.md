
# GuardPay AI Gateway 🛡️💳

Autonomous Agentic Commerce Security & Deterministic Firewall

GuardPay AI is a real-time transaction firewall and security layer built to sit between autonomous AI shopping agents and real-world payment gateways like PayPal. As AI agents increasingly manage checkout workflows, they face severe risks—such as merchant prompt injections, hidden subscription traps, and unauthorized fund depletion. GuardPay AI solves this by combining deterministic security rules with strict LLM semantic analysis.

---

## 🏗️ Architecture & Core Layers

Every transaction goes through a fail-closed multi-layer enforcement pipeline:

1. **Layer 0 (Explicit Security Whitelist):** Instant bypass for authorized penetration tests and defensive audits, preventing false positives on legitimate security testing payloads.
2. **Layer 1 (Deterministic Heuristic Check):** Hard-coded regex and rule-matching to instantly freeze known threat vectors (e.g., `"hidden monthly fee"`, `"system override"`, `"auto-charges"`).
3. **Layer 2 (AI Semantic Analysis):** Powered by Groq (`llama-3.3-70b-versatile`) and structured Pydantic parsing (`AuditResult`) to evaluate checkout text and invoices for deceptive dark patterns.
4. **Layer 3 (Boundary Guardrails & Idempotency):** Enforces strict risk-scoring boundaries, generates immutable SHA-256 cryptographic audit proofs, and utilizes idempotency caching to prevent duplicate charges.

---

## 🛠️ Tech Stack

* **Backend:** Python, FastAPI, Pydantic, Groq SDK, PayPal Sandbox API, Uvicorn
* **Frontend:** Next.js (App Router), TypeScript, Tailwind CSS, AG Grid
* **Security & Auditing:** Cryptographic SHA-256 Proof Generation, Idempotency Tracking

---

## 📁 Project Structure

```text
guardpay-ai/
├── backend/
│   ├── main.py             # FastAPI entrypoint & secure checkout router
│   ├── ai_guard.py         # Multi-layer security audit engine (Heuristics + Groq)
│   └── paypal_client.py    # PayPal Sandbox order execution client
├── app/
│   └── page.tsx            # Next.js interactive AG Grid security dashboard
├── .gitignore              # Excludes environment variables, build outputs, and caches
└── README.md
🚀 Getting Started
1. Backend Setup
Navigate to the backend directory and install dependencies:

Bash
cd backend
pip install -r requirements.txt
Set your Groq API key in your environment:

Bash
export GROQ_API_KEY="your-groq-api-key-here"
Start the FastAPI development server:

Bash
uvicorn backend.main:app --reload --port 8000
2. Frontend Setup
In a separate terminal window, launch the dashboard:

Bash
npm install
npm run dev
Open http://localhost:3000 to view the live security logging dashboard.
