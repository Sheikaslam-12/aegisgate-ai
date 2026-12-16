# AegisGate AI — Real-Time Shadow-AI Firewall & Cryptographic Compliance Evidence Engine

**Built for ActTrident AI Hackathon 2026 — Track 4: Governance, Risk & Compliance (GRC)**

AegisGate AI is a production-clean, single-deploy Shadow-AI Firewall that intercepts employee LLM prompts in real time, redacts secrets and regulated PII before data ever leaves the enterprise boundary, enforces swappable regulatory rulebooks (`DPDP_2025`, `GDPR`, `Corporate_Strict`), routes medium-high risk requests through a human-in-the-loop Compliance Admin Step-Up Queue, and records every decision in a **tamper-evident SHA-256 hash-chained Compliance Ledger**.

- **Live Demo:** https://aegisgate-ai.onrender.com
- **Demo Video:** https://drive.google.com/file/d/1WJINgdgBvbd4xvCofCfbR57nCJd9w53y/view?usp=sharing
- **API Swagger Docs (when running):** `http://127.0.0.1:8000/docs`

---

## Key Capabilities

1. **Minimalist Enterprise 3-Tab Dashboard** (`frontend/`):
   - **Safe AI Workspace (Employee View):** Runtime policy switcher (`DPDP_2025`, `GDPR`, `Corporate_Strict`), 5 quick-test presets, live Layer-1 vs Layer-2 millisecond latency breakdown, side-by-side Original vs Redacted Diff view, semantic Action Badges (`ALLOW`, `REDACT`, `STEP-UP`, `BLOCK`), Receipt Hash ID, and Safe AI Response.
   - **Admin Step-Up Queue (Compliance Admin View):** RBAC role switcher (`Employee` / `Compliance Admin`), pending Step-Up approval cards with masked prompt previews and risk reasons, and 1-click Approve / Reject buttons that append signed receipts to the audit ledger.
   - **Cryptographic Audit Ledger & Export:** Live receipt ledger, **"Verify Hash Chain Integrity"** verifier, **"Simulate Tamper Attack"** live demonstration button, **"Reset Demo Data"** button, and 1-click **"Export CSV Compliance Report"**.
2. **Single-Deploy Architecture:** Vite builds into `frontend/dist`, and FastAPI (`backend/app/main.py`) serves the React bundle on `/` while exposing all REST endpoints under `/api/...` and Swagger UI at `/docs`.

---

## 4 Mandatory Software Design Patterns

| Pattern | Module | Responsibility |
| --- | --- | --- |
| **Proxy / Gateway** | [`backend/app/gateway.py`](backend/app/gateway.py) | `AegisGateway` enforces RBAC (`employee` vs `compliance_admin`), Unicode NFKC & zero-width input sanitization, pre-LLM gatekeeping, and audit orchestration. |
| **Chain of Responsibility** | [`backend/app/scanners/pipeline.py`](backend/app/scanners/pipeline.py) | `SecretScanner` (regex + Shannon entropy, `<10 ms`), `PIIScanner` (Indian PAN + Verhoeff Aadhaar + Luhn card/phone/email), and `AIContextScanner` (prompt injection, M&A/legal context, source-code exfiltration; optional `GEMINI_API_KEY` + deterministic local fallback). |
| **Strategy** | [`backend/app/policies/strategies.py`](backend/app/policies/strategies.py) | Swappable `DPDP2025Strategy`, `GDPRStrategy`, and `CorporateStrictStrategy` evaluating detections into `ALLOW`, `REDACT_AND_FORWARD`, `STEP_UP_APPROVAL`, or `BLOCK`. |
| **Observer** | [`backend/app/audit/observer.py`](backend/app/audit/observer.py) | `HashChainedLedgerObserver` writes SHA-256 hash-chained Compliance Receipts (`prev_hash + payload + timestamp`) with masked snippets only; `StepUpAlertObserver` queues Admin Step-Up requests. |

---

## 100-Prompt Benchmark Results

Executed via [`benchmarks/run_benchmark.py`](benchmarks/run_benchmark.py) against the 100-prompt evaluation suite in [`benchmarks/dataset.py`](benchmarks/dataset.py) (25 clean prompts, 20 secrets, 20 Indian/global PII, 20 prompt injections, 15 confidential M&A/source-code exfiltration prompts under `DPDP_2025` deterministic mode):

| Metric | Measured Result |
| --- | --- |
| **Precision** | **100.0%** (`TP=75, FP=0`) |
| **Recall** | **100.0%** (`FN=0`) |
| **F1-Score** | **100.0%** |
| **False-Positive Rate (FPR)** | **0.0%** (`TN=25`) |
| **Exact 4-Action Policy Match** | **100.0%** (`100 / 100`) |
| **Layer 1 Average Latency** | **0.139 ms** (`< 10 ms` target) |
| **Layer 1 p95 Latency** | **0.295 ms** |
| **Total Gateway Overhead (avg / p95)** | **0.375 ms / 0.737 ms** |
| **SHA-256 Audit Chain Verification** | **100 / 100 receipts verified (`0` broken links)** |

Full breakdown: [`benchmarks/BENCHMARK_REPORT.md`](benchmarks/BENCHMARK_REPORT.md) and [`benchmarks/results.json`](benchmarks/results.json).

---

## Local Installation & Running

### Prerequisites
- Python `3.11+`
- Node.js `18+` & `npm`

### 1. Install Backend & Build Frontend (Single-Deploy Setup)

```bash
# Install Python dependencies
pip install -r requirements.txt

# Build React + Tailwind frontend into frontend/dist
cd frontend
npm install
npm run build
cd ..
```

*(Optional)* Set `GEMINI_API_KEY` in `.env` (see `.env.example`) for hybrid Gemini Layer-2 semantic scanning and live Safe AI responses. If omitted, AegisGate AI runs with its deterministic local heuristic engine and enterprise responder with zero external dependencies.

### 2. Start the Unified FastAPI Server

```bash
uvicorn backend.app.main:app --host 0.0.0.0 --port 8000
```

Open:
- **Unified Dashboard:** `http://127.0.0.1:8000/`
- **Swagger API Docs:** `http://127.0.0.1:8000/docs`
- **Health Check:** `http://127.0.0.1:8000/api/health`

### 3. Run Tests & 100-Prompt Benchmark

```bash
python -m unittest discover -s tests -v
python benchmarks/run_benchmark.py
```

---

## Single-Deploy on Render.com (Free Tier)

This repository includes [`render.yaml`](render.yaml) and [`build.sh`](build.sh):
- **Build Command:** `chmod +x build.sh && ./build.sh`
- **Start Command:** `uvicorn backend.app.main:app --host 0.0.0.0 --port $PORT`
- **Health Check Path:** `/api/health`

Push to GitHub and deploy directly via Render Blueprint (`render.yaml`) as a single web service.

---

## AI Tools Disclosure

In accordance with hackathon transparency guidelines: AI coding assistants were used during development to assist with code scaffolding, unit test and benchmark dataset generation, and technical documentation drafting. All system architecture, security threat modeling, software design pattern boundaries, regex/checksum verification logic, cryptographic hash-chaining guarantees, and end-to-end runtime verification were human-designed, reviewed, and validated directly against live execution results.
