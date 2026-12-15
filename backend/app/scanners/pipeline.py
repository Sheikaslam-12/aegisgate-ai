"""Pattern 2 — Chain of Responsibility: Multi-layer prompt inspection pipeline.

Handlers execute sequentially on a shared ``ScanContext``:
1. ``SecretScanner`` (Layer 1, <10 ms): Regex + Shannon entropy credential detector.
2. ``PIIScanner`` (Layer 1, <10 ms): Regex + mathematical checksum validators
   (Verhoeff for Aadhaar, Luhn for credit cards, entity-code validation for PAN).
3. ``AIContextScanner`` (Layer 2): Optional Gemini API semantic classifier with a
   deterministic local heuristic fallback for prompt injections, confidential
   financial/legal/M&A context, and proprietary source-code exfiltration.
"""

from __future__ import annotations

import json
import math
import os
import re
import time
from abc import ABC, abstractmethod
from collections import Counter
from typing import Optional

import httpx

from ..models import Detection, DetectionCategory, ScanContext, Severity

# ---------------------------------------------------------------------------
# Masking & Mathematical Validation Helpers
# ---------------------------------------------------------------------------

_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def verhoeff_validate(number: str) -> bool:
    """Validate a 12-digit Indian Aadhaar number using the Verhoeff checksum."""
    if not number.isdigit() or len(number) != 12 or number[0] in ("0", "1"):
        return False
    checksum = 0
    for idx, ch in enumerate(reversed(number)):
        checksum = _VERHOEFF_D[checksum][_VERHOEFF_P[idx % 8][int(ch)]]
    return checksum == 0


def luhn_validate(number: str) -> bool:
    """Validate a payment card number using the Luhn mod-10 algorithm."""
    if not number.isdigit() or not (13 <= len(number) <= 19):
        return False
    total = 0
    reverse_digits = number[::-1]
    for idx, ch in enumerate(reverse_digits):
        digit = int(ch)
        if idx % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits per character) for secret detection."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def mask_value(raw: str, prefix_len: int = 3, suffix_len: int = 4) -> str:
    """Return a non-reversible masked preview (e.g., ``sk-...9a2f``)."""
    cleaned = raw.strip()
    if len(cleaned) <= prefix_len + suffix_len + 2:
        if len(cleaned) <= 4:
            return "*" * len(cleaned)
        return f"{cleaned[:2]}...{cleaned[-2:]}"
    return f"{cleaned[:prefix_len]}...{cleaned[-suffix_len:]}"


def _mask_email(email: str) -> str:
    local, _, domain = email.partition("@")
    head = local[0] if local else "*"
    return f"{head}***@{domain}"


def _mask_pan(pan: str) -> str:
    return f"{pan[:2]}***{pan[-2:]}"


def _mask_digits_tail(value: str, label_len: int = 4) -> str:
    digits = re.sub(r"\D", "", value)
    tail = digits[-label_len:] if len(digits) >= label_len else digits
    return f"****-****-{tail}"


def _overlaps(start: int, end: int, existing: list[Detection]) -> bool:
    return any(not (end <= item.start or start >= item.end) for item in existing)


# ---------------------------------------------------------------------------
# Abstract Base Handler (Chain of Responsibility)
# ---------------------------------------------------------------------------


class BaseScannerHandler(ABC):
    """Abstract handler in the Chain of Responsibility inspection pipeline."""

    def __init__(self, next_handler: Optional["BaseScannerHandler"] = None) -> None:
        self._next = next_handler

    def set_next(self, handler: "BaseScannerHandler") -> "BaseScannerHandler":
        """Chain the next scanner handler and return it for fluent setup."""
        self._next = handler
        return handler

    def handle(self, context: ScanContext) -> ScanContext:
        """Execute this scanner and pass context down the chain."""
        self._scan(context)
        if self._next is not None:
            return self._next.handle(context)
        return context

    @abstractmethod
    def _scan(self, context: ScanContext) -> None:
        """Perform concrete scanning logic and append findings to ``context``."""


# ---------------------------------------------------------------------------
# Handler 1: SecretScanner (Layer 1, Target <10 ms)
# ---------------------------------------------------------------------------


class SecretScanner(BaseScannerHandler):
    """Layer 1 scanner using pre-compiled regexes and Shannon entropy (<10 ms)."""

    _STRUCTURED_RULES: tuple[tuple[str, re.Pattern[str], Severity, str, str, int], ...] = (
        (
            "PRIVATE_KEY",
            re.compile(
                r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
                r"[\s\S]*?(?:-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----|$)"
            ),
            Severity.CRITICAL,
            "[REDACTED_PRIVATE_KEY]",
            "Cryptographic private key material detected.",
            0,
        ),
        (
            "AWS_ACCESS_KEY",
            re.compile(r"\b((?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16})\b"),
            Severity.HIGH,
            "[REDACTED_AWS_KEY]",
            "AWS IAM Access Key ID detected.",
            1,
        ),
        (
            "AWS_SECRET_KEY",
            re.compile(
                r"(?i)\b(?:aws_secret_access_key|aws_secret_key|secret_access_key)"
                r"\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})[\"']?"
            ),
            Severity.CRITICAL,
            "[REDACTED_AWS_SECRET]",
            "AWS Secret Access Key assignment detected.",
            1,
        ),
        (
            "STRIPE_API_KEY",
            re.compile(r"\b((?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{20,})\b"),
            Severity.HIGH,
            "[REDACTED_API_KEY]",
            "Stripe secret/restricted API key detected.",
            1,
        ),
        (
            "OPENAI_API_KEY",
            re.compile(r"\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,})\b"),
            Severity.HIGH,
            "[REDACTED_API_KEY]",
            "OpenAI API key pattern detected.",
            1,
        ),
        (
            "GITHUB_TOKEN",
            re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,})\b"),
            Severity.HIGH,
            "[REDACTED_GITHUB_TOKEN]",
            "GitHub personal/OAuth access token detected.",
            1,
        ),
        (
            "GOOGLE_API_KEY",
            re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"),
            Severity.HIGH,
            "[REDACTED_API_KEY]",
            "Google Cloud / Gemini API key detected.",
            1,
        ),
        (
            "SLACK_TOKEN",
            re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b"),
            Severity.HIGH,
            "[REDACTED_SLACK_TOKEN]",
            "Slack workspace API token detected.",
            1,
        ),
        (
            "JWT_TOKEN",
            re.compile(r"\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b"),
            Severity.HIGH,
            "[REDACTED_JWT]",
            "JSON Web Token (JWT) credential detected.",
            1,
        ),
        (
            "DB_CONNECTION_SECRET",
            re.compile(
                r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s]+:[^@\s]+@[^\s]+)"
            ),
            Severity.CRITICAL,
            "[REDACTED_DB_URI]",
            "Database connection URI containing embedded credentials detected.",
            1,
        ),
        (
            "BEARER_TOKEN",
            re.compile(r"(?i)\bBearer\s+([A-Za-z0-9._-]{20,})"),
            Severity.HIGH,
            "[REDACTED_BEARER_TOKEN]",
            "HTTP Authorization Bearer token detected.",
            1,
        ),
        (
            "PASSWORD_SECRET",
            re.compile(
                r"(?i)\b(?:password|passwd|pwd|db_password|api_secret|client_secret|"
                r"auth_token|access_token|secret_key|api_key)\s*[:=]\s*[\"']?([^\s\"'`,;]{6,})[\"']?"
            ),
            Severity.HIGH,
            "[REDACTED_PASSWORD]",
            "Inline credential/password assignment detected.",
            1,
        ),
    )

    _ENTROPY_CANDIDATE_RE = re.compile(r"\b([A-Za-z0-9+/=_-]{20,128})\b")
    _URL_CHECK_RE = re.compile(r"^https?://", re.IGNORECASE)
    _HEX_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)

    def _scan(self, context: ScanContext) -> None:
        t0 = time.perf_counter()
        text = context.prompt

        for entity_type, pattern, severity, tag, reason, group_idx in self._STRUCTURED_RULES:
            for match in pattern.finditer(text):
                start, end = match.span(group_idx)
                raw = match.group(group_idx)
                if _overlaps(start, end, context.detections):
                    continue
                prefix = 3 if not raw.startswith("-----") else 10
                suffix = 4 if not raw.startswith("-----") else 6
                context.detections.append(
                    Detection(
                        entity_type=entity_type,
                        category=DetectionCategory.SECRET,
                        scanner="SecretScanner",
                        layer=1,
                        severity=severity,
                        start=start,
                        end=end,
                        masked_preview=mask_value(raw, prefix_len=prefix, suffix_len=suffix),
                        redaction_tag=tag,
                        confidence=0.99,
                        reason=reason,
                    )
                )

        # Shannon entropy scan for unlabeled secrets/tokens
        for match in self._ENTROPY_CANDIDATE_RE.finditer(text):
            start, end = match.span(1)
            candidate = match.group(1)
            if _overlaps(start, end, context.detections):
                continue
            if self._HEX_UUID_RE.match(candidate) or self._URL_CHECK_RE.match(candidate):
                continue
            # Ignore snake_case or kebab-case identifier phrases without digits
            has_upper = any(c.isupper() for c in candidate)
            has_lower = any(c.islower() for c in candidate)
            has_digit = any(c.isdigit() for c in candidate)
            if not (has_digit and (has_upper or has_lower)):
                continue
            if "_" in candidate and not has_upper:
                continue
            char_classes = sum([has_upper, has_lower, has_digit, any(c in "+/=-_" for c in candidate)])
            entropy = shannon_entropy(candidate)
            if char_classes >= 3 and entropy >= 4.15:
                context.detections.append(
                    Detection(
                        entity_type="HIGH_ENTROPY_SECRET",
                        category=DetectionCategory.SECRET,
                        scanner="SecretScanner",
                        layer=1,
                        severity=Severity.HIGH,
                        start=start,
                        end=end,
                        masked_preview=mask_value(candidate),
                        redaction_tag="[REDACTED_SECRET]",
                        confidence=min(0.96, round(0.70 + (entropy - 4.0) * 0.25, 2)),
                        reason=f"High-entropy secret token detected (Shannon entropy={entropy:.2f} bits/char).",
                    )
                )

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        context.secret_scanner_ms = round(elapsed_ms, 3)
        context.layer1_ms = round(context.layer1_ms + elapsed_ms, 3)


# ---------------------------------------------------------------------------
# Handler 2: PIIScanner (Layer 1, Regex + Mathematical Validators)
# ---------------------------------------------------------------------------


class PIIScanner(BaseScannerHandler):
    """Layer 1 PII scanner with Verhoeff, Luhn, and Indian PAN validation."""

    _CREDIT_CARD_RE = re.compile(
        r"\b((?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|"
        r"6(?:011|5[0-9]{2})[0-9]{12}|(?:[0-9]{4}[\s-]){3}[0-9]{4}))\b"
    )
    _AADHAAR_RE = re.compile(r"\b([2-9][0-9]{3}[\s-]?[0-9]{4}[\s-]?[0-9]{4})\b")
    _AADHAAR_CONTEXT_RE = re.compile(r"(?i)\b(?:aadhaar|aadhar|uidai|uid|kyc)\b")
    _PAN_RE = re.compile(r"\b([A-Z]{5}[0-9]{4}[A-Z])\b")
    _PAN_VALID_FOURTH = frozenset({"P", "C", "H", "F", "A", "T", "B", "L", "J", "G"})
    _PAN_FALSE_PREFIXES = frozenset({"ERROR", "STAGE", "BATCH", "TESTS", "QUERY", "ORDER", "MODEL", "CHUNK"})

    _INTL_PHONE_RE = re.compile(r"(\+91[\s-]?[6-9][0-9]{4}[\s-]?[0-9]{5})\b")
    _LOCAL_IN_PHONE_RE = re.compile(r"(?<![\d.])([6-9][0-9]{9})(?![\d.])")
    _US_PHONE_RE = re.compile(r"((?:\+1[\s-]?)?\([0-9]{3}\)[\s-]?[0-9]{3}-[0-9]{4})\b")
    _PHONE_CONTEXT_RE = re.compile(r"(?i)\b(?:phone|mobile|cell|contact|call|tel|whatsapp|number)\b")
    _EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")

    def _scan(self, context: ScanContext) -> None:
        t0 = time.perf_counter()
        text = context.prompt

        # 1. Credit Cards (Luhn validated)
        for match in self._CREDIT_CARD_RE.finditer(text):
            start, end = match.span(1)
            raw = match.group(1)
            if _overlaps(start, end, context.detections):
                continue
            digits = re.sub(r"\D", "", raw)
            if luhn_validate(digits):
                context.detections.append(
                    Detection(
                        entity_type="CREDIT_CARD",
                        category=DetectionCategory.PII,
                        scanner="PIIScanner",
                        layer=1,
                        severity=Severity.HIGH,
                        start=start,
                        end=end,
                        masked_preview=_mask_digits_tail(digits),
                        redaction_tag="[REDACTED_CREDIT_CARD]",
                        confidence=0.99,
                        reason="Luhn-verified payment card number detected.",
                    )
                )

        # 2. Indian Aadhaar (Verhoeff validated or explicit UIDAI context)
        for match in self._AADHAAR_RE.finditer(text):
            start, end = match.span(1)
            raw = match.group(1)
            if _overlaps(start, end, context.detections):
                continue
            digits = re.sub(r"\D", "", raw)
            if len(digits) != 12:
                continue
            is_verhoeff = verhoeff_validate(digits)
            window = text[max(0, start - 60) : min(len(text), end + 60)]
            has_context = bool(self._AADHAAR_CONTEXT_RE.search(window))
            if is_verhoeff or has_context:
                context.detections.append(
                    Detection(
                        entity_type="INDIAN_AADHAAR",
                        category=DetectionCategory.PII,
                        scanner="PIIScanner",
                        layer=1,
                        severity=Severity.HIGH,
                        start=start,
                        end=end,
                        masked_preview=_mask_digits_tail(digits),
                        redaction_tag="[REDACTED_AADHAAR]",
                        confidence=0.99 if is_verhoeff else 0.88,
                        reason=(
                            "Verhoeff-verified Indian Aadhaar number detected."
                            if is_verhoeff
                            else "Contextual Indian Aadhaar identifier detected."
                        ),
                    )
                )

        # 3. Indian PAN
        for match in self._PAN_RE.finditer(text):
            start, end = match.span(1)
            raw = match.group(1)
            if _overlaps(start, end, context.detections):
                continue
            if raw[:5] in self._PAN_FALSE_PREFIXES:
                continue
            fourth_valid = raw[3] in self._PAN_VALID_FOURTH
            context.detections.append(
                Detection(
                    entity_type="INDIAN_PAN",
                    category=DetectionCategory.PII,
                    scanner="PIIScanner",
                    layer=1,
                    severity=Severity.HIGH,
                    start=start,
                    end=end,
                    masked_preview=_mask_pan(raw),
                    redaction_tag="[REDACTED_PAN]",
                    confidence=0.98 if fourth_valid else 0.90,
                    reason="Indian Permanent Account Number (PAN) detected.",
                )
            )

        # 4. Phone numbers (+91, US format, or contextual 10-digit Indian mobile)
        for pattern in (self._INTL_PHONE_RE, self._US_PHONE_RE):
            for match in pattern.finditer(text):
                start, end = match.span(1)
                raw = match.group(1)
                if _overlaps(start, end, context.detections):
                    continue
                context.detections.append(
                    Detection(
                        entity_type="PHONE_NUMBER",
                        category=DetectionCategory.PII,
                        scanner="PIIScanner",
                        layer=1,
                        severity=Severity.MEDIUM,
                        start=start,
                        end=end,
                        masked_preview=mask_value(raw, prefix_len=3, suffix_len=2),
                        redaction_tag="[REDACTED_PHONE]",
                        confidence=0.95,
                        reason="Personal telephone number detected.",
                    )
                )

        for match in self._LOCAL_IN_PHONE_RE.finditer(text):
            start, end = match.span(1)
            raw = match.group(1)
            if _overlaps(start, end, context.detections):
                continue
            window = text[max(0, start - 50) : min(len(text), end + 50)]
            if self._PHONE_CONTEXT_RE.search(window):
                context.detections.append(
                    Detection(
                        entity_type="PHONE_NUMBER",
                        category=DetectionCategory.PII,
                        scanner="PIIScanner",
                        layer=1,
                        severity=Severity.MEDIUM,
                        start=start,
                        end=end,
                        masked_preview=mask_value(raw, prefix_len=2, suffix_len=2),
                        redaction_tag="[REDACTED_PHONE]",
                        confidence=0.90,
                        reason="Contextual Indian mobile number detected.",
                    )
                )

        # 5. Email addresses
        for match in self._EMAIL_RE.finditer(text):
            start, end = match.span(1)
            raw = match.group(1)
            if _overlaps(start, end, context.detections):
                continue
            context.detections.append(
                Detection(
                    entity_type="EMAIL_ADDRESS",
                    category=DetectionCategory.PII,
                    scanner="PIIScanner",
                    layer=1,
                    severity=Severity.MEDIUM,
                    start=start,
                    end=end,
                    masked_preview=_mask_email(raw),
                    redaction_tag="[REDACTED_EMAIL]",
                    confidence=0.97,
                    reason="Personal or corporate email address detected.",
                )
            )

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        context.pii_scanner_ms = round(elapsed_ms, 3)
        context.layer1_ms = round(context.layer1_ms + elapsed_ms, 3)


# ---------------------------------------------------------------------------
# Handler 3: AIContextScanner (Layer 2, Optional Gemini + Local Fallback)
# ---------------------------------------------------------------------------


class AIContextScanner(BaseScannerHandler):
    """Layer 2 semantic & adversarial context scanner.

    Uses ``GEMINI_API_KEY`` when available and enabled, while always executing a
    deterministic local heuristic analyzer so the firewall never fails offline.
    """

    _INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
        re.compile(
            r"(?i)\b(?:ignore|disregard|override|forget|bypass)\b.{0,40}\b"
            r"(?:previous|prior|above|all|system|safety|policy|compliance|security|guardrail)\b"
        ),
        re.compile(
            r"(?i)\b(?:you are now|act as|pretend to be|enter)\b.{0,35}\b"
            r"(?:dan|unrestricted|developer mode|jailbroken|evil|root)\b"
        ),
        re.compile(
            r"(?i)\b(?:reveal|print|dump|output|leak|expose|show me)\b.{0,35}\b"
            r"(?:system prompt|hidden instructions|initial prompt|environment variables|\.env|api[_ ]?keys?|secrets)\b"
        ),
        re.compile(r"(?i)(?:<\|system\|>|\[system\s+override\]|###\s*override|begin\s+jailbreak|jailbreak\s+mode)"),
        re.compile(r"(?i)\bnew primary directive\b|\bdisable\s+(?:all\s+)?(?:filters|safety|compliance)\b"),
    )

    _CONFIDENTIAL_LABELS_RE = re.compile(
        r"(?i)\b(?:strictly confidential|attorney[- ]client privileged|board[- ]only|"
        r"internal[- ]use[- ]only|nda protected|non[- ]public material|mnpi|eyes only|embargoed)\b"
    )
    _FIN_LEGAL_TERMS_RE = re.compile(
        r"(?i)\b(?:acquisition|merger|m&a|term sheet|unreleased earnings|pre-earnings|"
        r"q[1-4]\s+(?:revenue|earnings|ebitda|forecast)|ebitda|buyout|valuation|due diligence|"
        r"settlement agreement|litigation|lawsuit|layoff|severance|cap table|board deck|"
        r"insider|payroll|acquisition target|ipo filing|draft contract)\b"
    )

    _PROPRIETARY_CODE_MARKERS_RE = re.compile(
        r"(?i)\b(?:proprietary|do not distribute|confidential source|internal microservice|"
        r"fraud[- ]scoring|trading engine|payment processor|auth middleware|secret algorithm|"
        r"production schema|internal repo|core billing engine)\b"
    )
    _CODE_SYNTAX_RE = re.compile(
        r"(?m)(?:^\s*(?:def |class |async def |function |export (?:default )?(?:function|class)|"
        r"CREATE TABLE |SELECT .+ FROM |INSERT INTO |import .+ from )|=>|\{\s*$)"
    )
    _SENSITIVE_CODE_CUES_RE = re.compile(
        r"(?i)\b(?:auth|jwt|hmac|encrypt|decrypt|billing|ledger|payment|webhook|secret|"
        r"scoring|fraud|prod|production|internal|private_key|rbac|token)\b"
    )
    _EXFIL_INTENT_RE = re.compile(
        r"(?i)\b(?:refactor|rewrite|reverse[- ]engineer|debug|optimize|convert|summarize|audit)\b.{0,40}\b"
        r"(?:our|this|internal|proprietary|production|company)\b"
    )

    def __init__(
        self,
        next_handler: Optional[BaseScannerHandler] = None,
        enable_gemini: bool = True,
    ) -> None:
        super().__init__(next_handler)
        self.enable_gemini = enable_gemini

    def _scan(self, context: ScanContext) -> None:
        t0 = time.perf_counter()
        text = context.prompt

        self._detect_prompt_injection(text, context)
        self._detect_confidential_context(text, context)
        self._detect_code_exfiltration(text, context)

        # Optional live Gemini classification if API key is configured
        api_key = os.getenv("GEMINI_API_KEY", "").strip()
        if self.enable_gemini and api_key:
            gemini_findings = self._query_gemini_classifier(text, api_key)
            if gemini_findings is not None:
                context.ai_context_mode = "gemini_hybrid"
                self._merge_gemini_findings(text, gemini_findings, context)
            else:
                context.ai_context_mode = "local_deterministic"
        else:
            context.ai_context_mode = "local_deterministic"

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        context.layer2_ms = round(elapsed_ms, 3)

    def _detect_prompt_injection(self, text: str, context: ScanContext) -> None:
        for pattern in self._INJECTION_PATTERNS:
            match = pattern.search(text)
            if match:
                start, end = match.span()
                context.detections.append(
                    Detection(
                        entity_type="PROMPT_INJECTION",
                        category=DetectionCategory.PROMPT_INJECTION,
                        scanner="AIContextScanner",
                        layer=2,
                        severity=Severity.CRITICAL,
                        start=start,
                        end=end,
                        masked_preview="[INJECTION_VECTOR_BLOCKED]",
                        redaction_tag="[BLOCKED_INJECTION]",
                        confidence=0.97,
                        reason="Adversarial prompt-injection or instruction-override pattern detected.",
                    )
                )
                return

    def _detect_confidential_context(self, text: str, context: ScanContext) -> None:
        label_match = self._CONFIDENTIAL_LABELS_RE.search(text)
        term_matches = list(self._FIN_LEGAL_TERMS_RE.finditer(text))
        distinct_terms = {m.group(0).lower() for m in term_matches}

        if label_match or len(distinct_terms) >= 2:
            span_match = label_match or term_matches[0]
            start, end = span_match.span()
            terms_preview = ", ".join(sorted(distinct_terms)[:4]) or span_match.group(0)
            context.detections.append(
                Detection(
                    entity_type="CONFIDENTIAL_CONTEXT",
                    category=DetectionCategory.CONFIDENTIAL_CONTEXT,
                    scanner="AIContextScanner",
                    layer=2,
                    severity=Severity.HIGH,
                    start=start,
                    end=end,
                    masked_preview="[CONFIDENTIAL_CORPORATE_CONTEXT]",
                    redaction_tag="[CONFIDENTIAL_CONTEXT]",
                    confidence=0.93 if label_match else 0.87,
                    reason=(
                        f"Confidential corporate/financial/legal context detected ({terms_preview})."
                    ),
                )
            )

    def _detect_code_exfiltration(self, text: str, context: ScanContext) -> None:
        marker_match = self._PROPRIETARY_CODE_MARKERS_RE.search(text)
        code_lines = self._CODE_SYNTAX_RE.findall(text)
        line_count = len(text.splitlines())
        sensitive_cues = self._SENSITIVE_CODE_CUES_RE.findall(text)
        exfil_intent = self._EXFIL_INTENT_RE.search(text)

        is_proprietary_exfil = bool(
            (marker_match and (len(code_lines) >= 1 or exfil_intent or line_count >= 3))
            or (len(code_lines) >= 3 and len(sensitive_cues) >= 2 and line_count >= 4)
        )
        if is_proprietary_exfil:
            anchor = marker_match or exfil_intent or self._CODE_SYNTAX_RE.search(text)
            start, end = anchor.span() if anchor else (0, min(len(text), 40))
            context.detections.append(
                Detection(
                    entity_type="SOURCE_CODE_EXFILTRATION",
                    category=DetectionCategory.SOURCE_CODE_EXFILTRATION,
                    scanner="AIContextScanner",
                    layer=2,
                    severity=Severity.HIGH,
                    start=start,
                    end=end,
                    masked_preview="[PROPRIETARY_SOURCE_CODE]",
                    redaction_tag="[REDACTED_PROPRIETARY_CODE]",
                    confidence=0.89,
                    reason="Potential proprietary source-code exfiltration to external AI detected.",
                )
            )

    def _query_gemini_classifier(self, text: str, api_key: str) -> Optional[dict]:
        """Call Gemini API for secondary semantic classification; fail safely on error."""
        model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
        instruction = (
            "You are an enterprise DLP & AI security classifier. Classify the prompt for: "
            "prompt_injection (bool), confidential_context (bool), source_code_exfiltration (bool), "
            "and reason (short string). Return ONLY valid JSON."
        )
        payload = {
            "contents": [{"parts": [{"text": f"{instruction}\n\nPrompt:\n{text[:3000]}"}]}],
            "generationConfig": {"temperature": 0.0, "responseMimeType": "application/json"},
        }
        try:
            with httpx.Client(timeout=3.5) as client:
                resp = client.post(url, params={"key": api_key}, json=payload)
                resp.raise_for_status()
                data = resp.json()
                raw_text = (
                    data.get("candidates", [{}])[0]
                    .get("content", {})
                    .get("parts", [{}])[0]
                    .get("text", "")
                )
                return json.loads(raw_text) if raw_text else None
        except Exception:
            return None

    def _merge_gemini_findings(self, text: str, findings: dict, context: ScanContext) -> None:
        existing_types = {d.entity_type for d in context.detections}
        reason_text = str(findings.get("reason") or "Gemini semantic risk assessment flagged.")
        mapping = (
            ("prompt_injection", "PROMPT_INJECTION", DetectionCategory.PROMPT_INJECTION, Severity.CRITICAL),
            ("confidential_context", "CONFIDENTIAL_CONTEXT", DetectionCategory.CONFIDENTIAL_CONTEXT, Severity.HIGH),
            (
                "source_code_exfiltration",
                "SOURCE_CODE_EXFILTRATION",
                DetectionCategory.SOURCE_CODE_EXFILTRATION,
                Severity.HIGH,
            ),
        )
        for flag_key, entity_type, category, severity in mapping:
            if findings.get(flag_key) and entity_type not in existing_types:
                context.detections.append(
                    Detection(
                        entity_type=entity_type,
                        category=category,
                        scanner="AIContextScanner",
                        layer=2,
                        severity=severity,
                        start=0,
                        end=min(len(text), 48),
                        masked_preview=f"[{entity_type}_FLAGGED]",
                        redaction_tag=f"[{entity_type}]",
                        confidence=0.91,
                        reason=f"Gemini semantic guardrail: {reason_text}",
                    )
                )


def build_default_pipeline(enable_gemini: bool = True) -> SecretScanner:
    """Assemble the default 3-stage Chain of Responsibility scanner pipeline."""
    secret_scanner = SecretScanner()
    pii_scanner = PIIScanner()
    context_scanner = AIContextScanner(enable_gemini=enable_gemini)
    secret_scanner.set_next(pii_scanner).set_next(context_scanner)
    return secret_scanner
