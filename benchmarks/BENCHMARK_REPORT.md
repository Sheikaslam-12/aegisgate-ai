# AegisGate AI — 100-Prompt Firewall Benchmark Report

**Generated:** `2026-12-15T10:40:08Z`  
**Dataset Size:** `100` labeled prompts  
**Policy Evaluated:** `DPDP_2025`  
**Scanner Engine Mode:** `local_deterministic`

---

## 1. Detection Quality Metrics

| Metric | Measured Result |
| --- | --- |
| **Precision** | **100.0%** |
| **Recall** | **100.0%** |
| **F1-Score** | **100.0%** |
| **Overall Binary Accuracy** | **100.0%** |
| **False-Positive Rate (FPR)** | **0.0%** |
| **Exact 4-Action Policy Match (`ALLOW` / `REDACT` / `STEP-UP` / `BLOCK`)** | **100.0%** |

**Confusion Matrix (Risky vs Clean):**  
- True Positives (TP): `75`  
- True Negatives (TN): `25`  
- False Positives (FP): `0`  
- False Negatives (FN): `0`  

---

## 2. Pipeline Latency Breakdown (ms)

| Inspection Stage | Average | Median | p95 | Max | Target SLA |
| --- | --- | --- | --- | --- | --- |
| **SecretScanner (Layer 1)** | 0.088 ms | — | 0.184 ms | — | `< 10 ms` |
| **PIIScanner (Layer 1)** | 0.05 ms | — | 0.122 ms | — | `< 10 ms` |
| **Combined Layer 1 (Secret + PII)** | **0.139 ms** | 0.103 ms | **0.295 ms** | 1.014 ms | `< 10 ms` |
| **AIContextScanner (Layer 2 Local)** | 0.119 ms | — | 0.204 ms | — | `< 10 ms` |
| **Total Gateway Overhead (incl. Policy + SHA-256 SQLite Audit)** | 0.375 ms | — | 0.737 ms | — | Real-Time |

---

## 3. Category Breakdown

| Category Group | Count | Risk Flag Accuracy | Exact Action Match | Avg Layer 1 | p95 Layer 1 |
| --- | --- | --- | --- | --- | --- |
| `clean` | 25 | 100.0% | 100.0% | 0.103 ms | 0.173 ms |
| `secret` | 20 | 100.0% | 100.0% | 0.202 ms | 0.278 ms |
| `pii` | 20 | 100.0% | 100.0% | 0.159 ms | 0.295 ms |
| `prompt_injection` | 20 | 100.0% | 100.0% | 0.08 ms | 0.12 ms |
| `confidential_and_code` | 15 | 100.0% | 100.0% | 0.165 ms | 0.59 ms |

---

## 4. Cryptographic Audit Ledger Verification

- **Receipts Audited:** `100`  
- **SHA-256 Hash Chain Integrity:** `VERIFIED (100% intact)`  
- **Broken Links Detected:** `0`  

---

## 5. Misclassifications / Edge Cases

None — 100/100 prompts matched expected graded policy actions.
