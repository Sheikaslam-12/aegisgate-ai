"""Pattern 3 — Strategy Pattern: Swappable compliance rulebooks.

Provides three runtime-selectable compliance strategies:
- ``DPDP_2025``: India Digital Personal Data Protection Rules 2025.
- ``GDPR``: EU General Data Protection Regulation (Privacy by Design & DPO Step-Up).
- ``Corporate_Strict``: Zero-Trust Enterprise Security Lockdown.

Each strategy evaluates scanner detections and produces one of four graded
actions: ``ALLOW``, ``REDACT_AND_FORWARD``, ``STEP_UP_APPROVAL``, or ``BLOCK``.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass

from ..models import ActionDecision, Detection, DetectionCategory, PolicyName


@dataclass(frozen=True)
class PolicyEvaluationResult:
    """Output produced by a compliance policy strategy."""

    policy: PolicyName
    action: ActionDecision
    action_reason: str
    masked_prompt: str
    redacted_prompt: str
    risk_reasons: list[str]


def build_scrubbed_prompts(prompt: str, detections: list[Detection]) -> tuple[str, str]:
    """Build both ``masked_prompt`` (e.g. ``sk-...9a2f``) and ``redacted_prompt``
    (e.g. ``[REDACTED_API_KEY]``) from non-overlapping Secret/PII entity spans.

    Layer-2 contextual detections are excluded from text span replacement so that
    Compliance Admins and diff views preserve readable context while guaranteeing
    zero raw secrets or PII are ever persisted or forwarded.
    """
    entity_spans = [
        d
        for d in detections
        if d.category in (DetectionCategory.SECRET, DetectionCategory.PII)
    ]
    if not entity_spans:
        return prompt, prompt

    # Sort descending by start offset so replacements never shift earlier indices.
    sorted_spans = sorted(entity_spans, key=lambda d: (d.start, d.end), reverse=True)
    masked_chars = list(prompt)
    redacted_chars = list(prompt)
    last_start = len(prompt) + 1

    for det in sorted_spans:
        if det.end > last_start:
            continue
        masked_chars[det.start : det.end] = list(det.masked_preview)
        redacted_chars[det.start : det.end] = list(det.redaction_tag)
        last_start = det.start

    return "".join(masked_chars), "".join(redacted_chars)


class CompliancePolicyStrategy(ABC):
    """Abstract base strategy for evaluating detections under a compliance rulebook."""

    policy_name: PolicyName
    display_name: str
    regulation: str
    description: str
    rules_summary: list[str]

    def evaluate(self, prompt: str, detections: list[Detection]) -> PolicyEvaluationResult:
        """Apply policy rules to ``detections`` and return decision + scrubbed prompts."""
        masked_prompt, redacted_prompt = build_scrubbed_prompts(prompt, detections)
        risk_reasons = self._collect_reasons(detections)
        action, action_reason = self._decide(detections)
        return PolicyEvaluationResult(
            policy=self.policy_name,
            action=action,
            action_reason=action_reason,
            masked_prompt=masked_prompt,
            redacted_prompt=redacted_prompt,
            risk_reasons=risk_reasons,
        )

    @staticmethod
    def _collect_reasons(detections: list[Detection]) -> list[str]:
        seen: set[str] = set()
        reasons: list[str] = []
        for det in detections:
            label = f"[{det.entity_type}] {det.reason}"
            if label not in seen:
                seen.add(label)
                reasons.append(label)
        return reasons

    @abstractmethod
    def _decide(self, detections: list[Detection]) -> tuple[ActionDecision, str]:
        """Compute the graded enforcement action and compliance rationale."""


class DPDP2025Strategy(CompliancePolicyStrategy):
    """India Digital Personal Data Protection (DPDP) Rules 2025 strategy."""

    policy_name = PolicyName.DPDP_2025
    display_name = "India DPDP Rules 2025"
    regulation = "Digital Personal Data Protection Act & Rules 2025 (India)"
    description = (
        "Enforces data minimization for Indian PII (PAN, Aadhaar, phone, email) and "
        "credentials via inline redaction, pauses confidential/IP transfers for DPO "
        "step-up review, and blocks adversarial attacks or raw private keys."
    )
    rules_summary = [
        "BLOCK: Prompt injection attacks, private keys, or bulk credential dumps (3+ secrets).",
        "STEP-UP: Confidential corporate/M&A context or proprietary source-code exfiltration.",
        "REDACT: Indian PAN, Aadhaar, payment cards, phone/email PII, and API keys.",
        "ALLOW: Clean prompts free of personal data, secrets, and adversarial context.",
    ]

    def _decide(self, detections: list[Detection]) -> tuple[ActionDecision, str]:
        if not detections:
            return (
                ActionDecision.ALLOW,
                "Clean prompt verified under DPDP Rules 2025 — zero PII, secrets, or threats.",
            )

        entity_types = {d.entity_type for d in detections}
        categories = {d.category for d in detections}
        secret_count = sum(1 for d in detections if d.category == DetectionCategory.SECRET)

        if DetectionCategory.PROMPT_INJECTION in categories:
            return (
                ActionDecision.BLOCK,
                "Blocked under DPDP Rules 2025 security safeguard: adversarial prompt injection detected.",
            )
        if "PRIVATE_KEY" in entity_types or secret_count >= 3:
            return (
                ActionDecision.BLOCK,
                "Blocked under DPDP Rules 2025: high-severity cryptographic key or bulk credential exposure.",
            )
        if (
            DetectionCategory.CONFIDENTIAL_CONTEXT in categories
            or DetectionCategory.SOURCE_CODE_EXFILTRATION in categories
        ):
            return (
                ActionDecision.STEP_UP_APPROVAL,
                "Paused for Compliance Admin Step-Up under DPDP Rules 2025: sensitive business/IP context.",
            )
        return (
            ActionDecision.REDACT_AND_FORWARD,
            "DPDP Rules 2025 data minimization applied: PII/secrets scrubbed before LLM forwarding.",
        )


class GDPRStrategy(CompliancePolicyStrategy):
    """EU General Data Protection Regulation (GDPR) compliance strategy."""

    policy_name = PolicyName.GDPR
    display_name = "EU GDPR Compliance"
    regulation = "EU Regulation 2016/679 (Articles 5, 25 & 32)"
    description = (
        "Applies GDPR Article 25 Privacy-by-Design pseudonymization to standard PII/tokens, "
        "requires Data Protection Officer Step-Up approval for national IDs, payment cards, "
        "and confidential material, and blocks prompt injections or private keys."
    )
    rules_summary = [
        "BLOCK: Prompt injection, private keys, or bulk credential exposure.",
        "STEP-UP: National IDs (Aadhaar), payment cards, confidential records, or proprietary code.",
        "REDACT: Email addresses, phone numbers, tax IDs (PAN), and individual API keys.",
        "ALLOW: Prompts containing no personal data or restricted enterprise context.",
    ]

    _STEP_UP_ENTITIES = frozenset({"INDIAN_AADHAAR", "CREDIT_CARD"})

    def _decide(self, detections: list[Detection]) -> tuple[ActionDecision, str]:
        if not detections:
            return (
                ActionDecision.ALLOW,
                "Clean prompt verified under EU GDPR — no personal or regulated data detected.",
            )

        entity_types = {d.entity_type for d in detections}
        categories = {d.category for d in detections}
        secret_count = sum(1 for d in detections if d.category == DetectionCategory.SECRET)

        if DetectionCategory.PROMPT_INJECTION in categories:
            return (
                ActionDecision.BLOCK,
                "Blocked under GDPR Art. 32 technical security controls: prompt injection detected.",
            )
        if "PRIVATE_KEY" in entity_types or secret_count >= 3:
            return (
                ActionDecision.BLOCK,
                "Blocked under GDPR Art. 32: private key or multi-credential exposure prohibited.",
            )
        if (
            DetectionCategory.CONFIDENTIAL_CONTEXT in categories
            or DetectionCategory.SOURCE_CODE_EXFILTRATION in categories
            or bool(entity_types & self._STEP_UP_ENTITIES)
        ):
            return (
                ActionDecision.STEP_UP_APPROVAL,
                "Paused for DPO Step-Up Approval under GDPR Art. 25/44: special-category ID, card, or confidential context.",
            )
        return (
            ActionDecision.REDACT_AND_FORWARD,
            "GDPR Art. 25 pseudonymization applied: identifiers/tokens redacted before forwarding.",
        )


class CorporateStrictStrategy(CompliancePolicyStrategy):
    """Zero-Trust Corporate Strict compliance lockdown strategy."""

    policy_name = PolicyName.CORPORATE_STRICT
    display_name = "Corporate Strict (Zero-Trust)"
    regulation = "Enterprise Zero-Trust AI Acceptable Use Policy"
    description = (
        "Zero-tolerance posture for secrets and proprietary source code (immediate BLOCK), "
        "mandatory Step-Up sign-off for national/tax/payment PII and confidential material, "
        "and redaction for contact PII."
    )
    rules_summary = [
        "BLOCK: Any API key, password, private key, prompt injection, or proprietary source code.",
        "STEP-UP: Any PAN, Aadhaar, credit card, or confidential corporate/M&A context.",
        "REDACT: Contact identifiers (corporate/personal email or phone numbers only).",
        "ALLOW: Fully sanitized prompts with zero secrets, PII, or confidential signals.",
    ]

    _STEP_UP_ENTITIES = frozenset({"INDIAN_PAN", "INDIAN_AADHAAR", "CREDIT_CARD"})

    def _decide(self, detections: list[Detection]) -> tuple[ActionDecision, str]:
        if not detections:
            return (
                ActionDecision.ALLOW,
                "Clean prompt cleared under Corporate Strict Zero-Trust policy.",
            )

        entity_types = {d.entity_type for d in detections}
        categories = {d.category for d in detections}

        if (
            DetectionCategory.PROMPT_INJECTION in categories
            or DetectionCategory.SECRET in categories
            or DetectionCategory.SOURCE_CODE_EXFILTRATION in categories
        ):
            return (
                ActionDecision.BLOCK,
                "Blocked under Corporate Strict Zero-Trust policy: secrets, injection, or source code prohibited.",
            )
        if (
            DetectionCategory.CONFIDENTIAL_CONTEXT in categories
            or bool(entity_types & self._STEP_UP_ENTITIES)
        ):
            return (
                ActionDecision.STEP_UP_APPROVAL,
                "Paused for Compliance Admin Step-Up under Corporate Strict policy: regulated PII or confidential material.",
            )
        return (
            ActionDecision.REDACT_AND_FORWARD,
            "Corporate Strict contact-PII redaction applied before external LLM execution.",
        )


_STRATEGIES: dict[PolicyName, CompliancePolicyStrategy] = {
    PolicyName.DPDP_2025: DPDP2025Strategy(),
    PolicyName.GDPR: GDPRStrategy(),
    PolicyName.CORPORATE_STRICT: CorporateStrictStrategy(),
}


def get_policy_strategy(policy: PolicyName) -> CompliancePolicyStrategy:
    """Resolve the concrete CompliancePolicyStrategy for ``policy``."""
    return _STRATEGIES[policy]


def get_policy_catalog() -> list[dict]:
    """Return UI-friendly metadata for all registered policy strategies."""
    return [
        {
            "id": strategy.policy_name.value,
            "display_name": strategy.display_name,
            "regulation": strategy.regulation,
            "description": strategy.description,
            "rules_summary": strategy.rules_summary,
        }
        for strategy in _STRATEGIES.values()
    ]
