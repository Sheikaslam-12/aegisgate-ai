# AegisGate AI — System Architecture

## 1. 4-Tier Architecture Overview

AegisGate AI is designed as a single-deploy, four-tier enterprise Governance, Risk & Compliance (GRC) control plane for mitigating Shadow-AI data leakage and producing cryptographically verifiable compliance evidence.

```text
+-------------------------------------------------------------------------+
| Tier 1: Enterprise Presentation Layer (frontend/dist served at /)       |
|  - React 18 + Vite + Tailwind CSS (#F8FAFC slate, #0F172A navy, #2563EB)|
|  - Tab 1: Safe AI Workspace (Policy selector, presets, Diff, Latency)   |
|  - Tab 2: Admin Step-Up Queue (RBAC toggle, 1-click Approve / Reject)   |
|  - Tab 3: Cryptographic Audit Ledger (Verify, Tamper Demo, CSV Export)  |
+------------------------------------+------------------------------------+
                                     | HTTPS / JSON (/api/...)
                                     v
+-------------------------------------------------------------------------+
| Tier 2: Pre-Execution Proxy & Gateway Tier (backend/app/main.py,        |
|         backend/app/gateway.py — Pattern 1: Proxy / Gateway)            |
|  - FastAPI REST API + OpenAPI Swagger (/docs) + Static Bundle Host      |
|  - RBAC Enforcement (employee vs compliance_admin on /api/admin/*)      |
|  - Input Sanitization (Unicode NFKC + zero-width character stripping)   |
+------------------------------------+------------------------------------+
                                     | ScanContext
                                     v
+-------------------------------------------------------------------------+
| Tier 3: Inspection Pipeline & Policy Decision Engine                    |
|  - Pattern 2 (Chain of Responsibility): backend/app/scanners/pipeline.py|
|      [1] SecretScanner (Layer 1, <10 ms): Regex + Shannon Entropy       |
|      [2] PIIScanner (Layer 1): PAN + Verhoeff Aadhaar + Luhn Card/Phone |
|      [3] AIContextScanner (Layer 2): Prompt Injection, M&A, Code Exfil  |
|          (Optional GEMINI_API_KEY hybrid + deterministic local fallback)|
|  - Pattern 3 (Strategy Pattern): backend/app/policies/strategies.py     |
|      Swappable Rulebooks: DPDP_2025 | GDPR | Corporate_Strict           |
|      Graded Actions: ALLOW | REDACT_AND_FORWARD | STEP_UP | BLOCK       |
+------------------------------------+------------------------------------+
                                     | GatewayEvent
                                     v
+-------------------------------------------------------------------------+
| Tier 4: Cryptographic Audit & Persistence Tier (backend/app/audit/,     |
|         backend/app/database.py — Pattern 4: Observer Pattern)          |
|  - HashChainedLedgerObserver: SHA-256(prev_hash | payload | timestamp)  |
|  - StepUpAlertObserver: Queues medium-high risk tickets in SQLite       |
|  - SQLite WAL storage: Zero raw secrets; ONLY masked snippets persisted |
+-------------------------------------------------------------------------+
```

---

## 2. End-to-End Request Flow

```mermaid
flowchart TD
    U[Employee / Client Prompt] --> GW[AegisGateway.process_prompt]
    GW --> SAN[Unicode NFKC & Zero-Width Sanitizer]
    SAN --> S1[Layer 1: SecretScanner]
    S1 --> S2[Layer 1: PIIScanner]
    S2 --> S3[Layer 2: AIContextScanner]
    S3 --> POL{Strategy: DPDP_2025 / GDPR / Corporate_Strict}
    POL -->|ALLOW| LLM1[SafeLLMClient: Clean Prompt]
    POL -->|REDACT_AND_FORWARD| SCRUB[Scrub Entities to REDACTED_TAGS]
    SCRUB --> LLM2[SafeLLMClient: Redacted Prompt Only]
    POL -->|STEP_UP_APPROVAL| QUEUE[StepUpAlertObserver: Pause & Enqueue Ticket]
    POL -->|BLOCK| DENY[Terminate Pre-Execution: 0 Bytes Sent]
    LLM1 --> OBS[AuditSubject.notify]
    LLM2 --> OBS
    QUEUE --> OBS
    DENY --> OBS
    OBS --> CHAIN[HashChainedLedgerObserver: Write SHA-256 Receipt to SQLite]
    CHAIN --> RESP[Return Verdict, Diff Metadata, Latency & Receipt Hash]
```

---

## 3. Mandatory Software Design Patterns

### Pattern 1 — Proxy / Gateway (`backend/app/gateway.py`)
- **`AegisGateway`** acts as the mandatory pre-execution control point before any downstream LLM call (`SafeLLMClient`).
- Enforces **RBAC** (`enforce_rbac`) restricting `/api/admin/step-up` and `/api/admin/step-up/{id}/decide` strictly to `compliance_admin` (`HTTP 403 Forbidden` for `employee`).
- Performs **input normalization & de-obfuscation** (`sanitize_input`) using Unicode `NFKC` normalization and regex removal of zero-width/control characters (`\u200b`–`\u200f`, `\ufeff`, etc.) so adversaries cannot evade scanners using fullwidth characters or hidden Unicode joiners.

### Pattern 2 — Chain of Responsibility (`backend/app/scanners/pipeline.py`)
- **`BaseScannerHandler`** defines `set_next()` and `handle(ScanContext)` so inspection stages remain decoupled and extensible.
- **`SecretScanner` (Layer 1)**: Pre-compiled regexes for OpenAI keys, AWS Access/Secret keys, GitHub tokens, Google/Gemini keys, Stripe keys, Slack tokens, JWTs, PEM private keys, database URIs, inline passwords, and Bearer tokens, plus a **Shannon entropy engine** (`>= 4.15` bits/char) for unlabeled tokens.
- **`PIIScanner` (Layer 1)**: Detects Indian PAN (with 4th-char entity validation), Indian Aadhaar (with **Verhoeff checksum** validation + UIDAI context guard), credit cards (**Luhn mod-10** validation), phone numbers, and email addresses, while avoiding overlapping spans.
- **`AIContextScanner` (Layer 2)**: Runs a deterministic local semantic heuristic analyzer for prompt-injection attacks, confidential financial/legal/M&A records, and proprietary source-code exfiltration. Optionally enriches classification with `GEMINI_API_KEY` (`gemini-2.5-flash` via `httpx`) and fails safely back to deterministic heuristics on network errors or missing credentials.

### Pattern 3 — Strategy Pattern (`backend/app/policies/strategies.py`)
- **`CompliancePolicyStrategy`** abstracts rule evaluation and exposes three swappable runtime rulebooks via `get_policy_strategy(PolicyName)`:
  - **`DPDP2025Strategy` (`DPDP_2025`)**: Applies India DPDP Rules 2025 data minimization (inline redaction of PAN/Aadhaar/keys, Step-Up on confidential M&A/source code, Block on prompt injection or private keys).
  - **`GDPRStrategy` (`GDPR`)**: Applies GDPR Art. 25 pseudonymization for standard PII/tokens and mandates DPO Step-Up for national IDs (Aadhaar), payment cards, and confidential transfers.
  - **`CorporateStrictStrategy` (`Corporate_Strict`)**: Zero-trust lockdown blocking any secret or proprietary code immediately and requiring Step-Up for tax/national/payment PII.

### Pattern 4 — Observer Pattern (`backend/app/audit/observer.py`)
- **`AuditSubject`** notifies attached **`AuditObserver`** implementations whenever a gateway decision or Compliance Admin adjudication occurs:
  - **`HashChainedLedgerObserver`**: Acquires a re-entrant DB lock, fetches `prev_hash` (or 64-zero genesis hash), canonicalizes the receipt payload (`json.dumps(..., sort_keys=True)`), computes `SHA-256(prev_hash|canonical_payload|timestamp)`, and inserts ONLY masked snippets (`sk-...9a2f`, `AB***1M`, `****-****-0124`) into SQLite.
  - **`StepUpAlertObserver`**: Creates `PENDING` Compliance Admin review tickets inside `step_up_requests` whenever `STEP_UP_APPROVAL` is triggered.

---

## 4. Security Controls & Data Minimization

1. **Zero Raw Secrets Persisted**: Neither `audit_receipts` nor `step_up_requests` stores unmasked prompts or raw secret values. Only `masked_prompt` and `redacted_prompt` are persisted.
2. **Cryptographic Tamper Evidence**: `GET /api/audit/verify` recomputes every row's canonical payload hash and verifies `prev_hash` linkage from genesis to tip, surfacing exact row sequence IDs and digest mismatches if any SQL record is altered.
3. **RBAC Isolation**: Compliance Admin routes check `X-User-Role` server-side via `AegisGateway.enforce_rbac`, returning `HTTP 403` to unauthorized roles.
4. **Static Hosting Path Traversal Guard**: FastAPI resolves requested asset paths within `frontend/dist` using `Path.resolve().is_relative_to(...)` before serving files.

---

## 5. Scalability & Production Evolution

- **Single-Deploy Hackathon Footprint**: Runs cleanly as a single Python FastAPI + static Vite bundle web service on free Render.com hosting (`uvicorn backend.app.main:app`), backed by SQLite in WAL mode with thread-safe locking.
- **Enterprise Scale-Out Path**:
  - Replace `DatabaseManager` with async PostgreSQL + read replicas for multi-instance stateless gateways.
  - Mirror signed compliance receipts to append-only S3 Object Lock (WORM) or an enterprise SIEM (`Splunk` / `Datadog`) via a third `SIEMWebhookObserver`.
  - Swap Step-Up ticket notifications to Slack/Teams interactive webhooks via a `SlackStepUpObserver`.
