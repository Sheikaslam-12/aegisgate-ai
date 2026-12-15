"""Domain models and API schemas for AegisGate AI."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class UserRole(str, Enum):
    """Supported RBAC roles enforced by AegisGateway."""

    EMPLOYEE = "employee"
    COMPLIANCE_ADMIN = "compliance_admin"


class PolicyName(str, Enum):
    """Swappable compliance rulebooks selectable at runtime."""

    DPDP_2025 = "DPDP_2025"
    GDPR = "GDPR"
    CORPORATE_STRICT = "Corporate_Strict"


class ActionDecision(str, Enum):
    """Four graded enforcement decisions returned by policy strategies."""

    ALLOW = "ALLOW"
    REDACT_AND_FORWARD = "REDACT_AND_FORWARD"
    STEP_UP_APPROVAL = "STEP_UP_APPROVAL"
    BLOCK = "BLOCK"


class Severity(str, Enum):
    """Risk severity assigned to scanner detections."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class DetectionCategory(str, Enum):
    """High-level risk taxonomy for policy evaluation and reporting."""

    SECRET = "SECRET"
    PII = "PII"
    PROMPT_INJECTION = "PROMPT_INJECTION"
    CONFIDENTIAL_CONTEXT = "CONFIDENTIAL_CONTEXT"
    SOURCE_CODE_EXFILTRATION = "SOURCE_CODE_EXFILTRATION"


class StepUpStatus(str, Enum):
    """Lifecycle states for Compliance Admin step-up approvals."""

    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"


class StepUpDecisionChoice(str, Enum):
    """Allowed admin adjudication choices."""

    APPROVE = "APPROVE"
    REJECT = "REJECT"


class Detection(BaseModel):
    """Single sensitive entity or risk finding produced by the scanner pipeline."""

    entity_type: str
    category: DetectionCategory
    scanner: str
    layer: int = Field(ge=1, le=2)
    severity: Severity
    start: int = Field(ge=0)
    end: int = Field(ge=0)
    masked_preview: str
    redaction_tag: str
    confidence: float = Field(ge=0.0, le=1.0)
    reason: str


class LatencyBreakdown(BaseModel):
    """High-resolution timing breakdown across inspection layers and LLM execution."""

    secret_scanner_ms: float = 0.0
    pii_scanner_ms: float = 0.0
    layer1_ms: float = 0.0
    layer2_ms: float = 0.0
    policy_ms: float = 0.0
    total_gateway_ms: float = 0.0
    llm_ms: float = 0.0


class AnalyzeRequest(BaseModel):
    """Payload submitted by the user or client application to the Shadow-AI Firewall."""

    prompt: str = Field(..., min_length=1, max_length=25000)
    policy: PolicyName = PolicyName.DPDP_2025
    role: UserRole = UserRole.EMPLOYEE
    user_id: str = Field(default="emp-1042", min_length=1, max_length=64)
    department: str = Field(default="Engineering", min_length=1, max_length=64)


class AnalyzeResponse(BaseModel):
    """Response returned by the Shadow-AI Firewall after inspection, policy, and audit."""

    receipt_id: str
    receipt_hash: str
    prev_hash: str
    timestamp: str
    policy: PolicyName
    role: UserRole
    action: ActionDecision
    action_reason: str
    masked_prompt: str
    redacted_prompt: str
    detections: list[Detection]
    latency: LatencyBreakdown
    ai_response: Optional[str] = None
    ai_mode: str
    step_up_request_id: Optional[str] = None


class StepUpDecisionRequest(BaseModel):
    """Admin action payload to approve or reject a pending Step-Up request."""

    decision: StepUpDecisionChoice
    comment: str = Field(default="", max_length=500)
    reviewer_id: str = Field(default="admin-001", min_length=1, max_length=64)


class StepUpQueueItem(BaseModel):
    """Masked Step-Up request card displayed in the Compliance Admin queue."""

    request_id: str
    receipt_id: str
    timestamp: str
    user_id: str
    department: str
    policy: PolicyName
    masked_prompt: str
    redacted_prompt: str
    risk_reasons: list[str]
    detections: list[dict[str, Any]]
    status: StepUpStatus
    reviewed_by: Optional[str] = None
    reviewed_at: Optional[str] = None
    admin_comment: Optional[str] = None
    approved_ai_response: Optional[str] = None


class AuditReceiptView(BaseModel):
    """Tamper-evident compliance receipt exposed to the audit ledger UI."""

    seq_no: int
    receipt_id: str
    timestamp: str
    event_type: str
    user_id: str
    role: str
    department: str
    policy: str
    action: ActionDecision
    action_reason: str
    masked_prompt: str
    detections: list[dict[str, Any]]
    latency: dict[str, Any]
    prev_hash: str
    receipt_hash: str


class BrokenChainLink(BaseModel):
    """Diagnostic record describing a detected cryptographic integrity mismatch."""

    seq_no: int
    receipt_id: str
    reason: str
    stored_hash: str
    recomputed_hash: str
    expected_prev_hash: str
    stored_prev_hash: str


class AuditVerifyResponse(BaseModel):
    """Result of verifying the full SHA-256 hash chain in SQLite."""

    valid: bool
    total_checked: int
    genesis_hash: str
    latest_hash: Optional[str] = None
    broken_links: list[BrokenChainLink]
    summary: str
    verified_at: str


@dataclass
class ScanContext:
    """Mutable inspection context passed along the Chain of Responsibility scanners."""

    prompt: str
    detections: list[Detection] = field(default_factory=list)
    secret_scanner_ms: float = 0.0
    pii_scanner_ms: float = 0.0
    layer1_ms: float = 0.0
    layer2_ms: float = 0.0
    ai_context_mode: str = "local_deterministic"
