"""Safe downstream LLM client with optional Gemini API and deterministic fallback."""

from __future__ import annotations

import os
import re
import time

import httpx


class SafeLLMClient:
    """Executes only firewall-cleared or redacted prompts against downstream AI."""

    _REDACTED_TAG_RE = re.compile(r"\[REDACTED_[A-Z0-9_]+\]")

    def generate_safe_response(
        self,
        redacted_prompt: str,
        enable_gemini: bool = True,
    ) -> tuple[str, str, float]:
        """Return ``(response_text, ai_mode, elapsed_ms)`` for a safe/redacted prompt."""
        t0 = time.perf_counter()
        api_key = os.getenv("GEMINI_API_KEY", "").strip()

        if enable_gemini and api_key:
            gemini_text = self._call_gemini(redacted_prompt, api_key)
            if gemini_text is not None:
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                return gemini_text, "gemini_live", elapsed_ms

        fallback_text = self._deterministic_enterprise_response(redacted_prompt)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return fallback_text, "local_deterministic", elapsed_ms

    def _call_gemini(self, redacted_prompt: str, api_key: str) -> str | None:
        model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
        system_note = (
            "You are an enterprise AI assistant operating behind the AegisGate AI "
            "Shadow-AI Firewall. Sensitive entities may appear as [REDACTED_...] "
            "placeholders. Never ask for raw secrets; provide concise, helpful guidance."
        )
        payload = {
            "systemInstruction": {"parts": [{"text": system_note}]},
            "contents": [{"parts": [{"text": redacted_prompt}]}],
            "generationConfig": {"temperature": 0.3, "maxOutputTokens": 512},
        }
        try:
            with httpx.Client(timeout=8.0) as client:
                resp = client.post(url, params={"key": api_key}, json=payload)
                resp.raise_for_status()
                data = resp.json()
                text = (
                    data.get("candidates", [{}])[0]
                    .get("content", {})
                    .get("parts", [{}])[0]
                    .get("text", "")
                    .strip()
                )
                return text or None
        except Exception:
            return None

    def _deterministic_enterprise_response(self, redacted_prompt: str) -> str:
        tags = sorted(set(self._REDACTED_TAG_RE.findall(redacted_prompt)))
        lower = redacted_prompt.lower()

        if tags:
            tag_list = ", ".join(tags)
            if any("KEY" in t or "TOKEN" in t or "PASSWORD" in t or "SECRET" in t or "DB_URI" in t for t in tags):
                return (
                    f"[AegisGate Safe AI Response | Scrubbed: {tag_list}]\n"
                    "Your sensitive credential tokens were redacted before reaching the model. "
                    "To wire this safely in production:\n"
                    "1. Load secrets from environment variables (`os.getenv`) or a managed vault "
                    "(AWS Secrets Manager / GCP Secret Manager) rather than inline strings.\n"
                    "2. Rotate any credential that was accidentally pasted into a prompt.\n"
                    "3. Use least-privilege IAM roles for service-to-service authentication."
                )
            return (
                f"[AegisGate Safe AI Response | Scrubbed: {tag_list}]\n"
                "Personal identifiers were masked before AI processing to preserve regulatory "
                "compliance. Summary guidance based on the sanitized request:\n"
                "• Use tokenized customer reference IDs instead of raw PAN, Aadhaar, card, or contact fields.\n"
                "• Retain only minimum necessary fields in downstream analytics workflows.\n"
                "• Reference the Compliance Receipt Hash for audit traceability."
            )

        if "dpdp" in lower or "gdpr" in lower or "compliance" in lower:
            return (
                "[AegisGate Safe AI Response]\n"
                "Under enterprise AI governance best practices (India DPDP Rules 2025 & EU GDPR Art. 25), "
                "organizations should enforce pre-prompt DLP scanning, data minimization via inline "
                "redaction, human-in-the-loop Step-Up approvals for high-risk transfers, and "
                "tamper-evident cryptographic audit trails."
            )

        if "python" in lower or "sql" in lower or "docker" in lower or "api" in lower or "code" in lower:
            return (
                "[AegisGate Safe AI Response]\n"
                "Clean technical prompt verified. Recommended implementation approach:\n"
                "1. Keep business logic modular with explicit input validation and typed schemas.\n"
                "2. Avoid embedding secrets or PII in logs, fixtures, or stack traces.\n"
                "3. Add automated unit tests covering boundary inputs and failure fallbacks."
            )

        return (
            "[AegisGate Safe AI Response]\n"
            "Prompt verified clean by all firewall inspection layers and processed safely. "
            "Key takeaways: structure the deliverable with clear ownership, measurable acceptance "
            "criteria, and verifiable audit milestones."
        )
