"""Pattern 4 — Observer Pattern: Tamper-evident audit ledger and Step-Up alerts.

Observers subscribe to ``AuditSubject`` events emitted by ``AegisGateway``:
- ``HashChainedLedgerObserver`` writes SHA-256 hash-chained Compliance Receipts
  (``prev_hash + payload + timestamp``) to SQLite storing ONLY masked snippets.
- ``StepUpAlertObserver`` enqueues medium-high risk requests into the Compliance
  Admin Step-Up approval queue when ``STEP_UP_APPROVAL`` is triggered.
"""

from __future__ import annotations

import hashlib
import json
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from ..database import GENESIS_HASH, DatabaseManager, iter_rows
from ..models import ActionDecision, AuditVerifyResponse, BrokenChainLink, PolicyName, StepUpStatus, UserRole


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp with microsecond precision."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def canonicalize_receipt_payload(
    receipt_id: str,
    event_type: str,
    user_id: str,
    role: str,
    department: str,
    policy: str,
    action: str,
    action_reason: str,
    masked_prompt: str,
    detections_json: str,
    latency_json: str,
) -> str:
    """Build deterministic canonical JSON string for SHA-256 receipt hashing."""
    payload = {
        "receipt_id": receipt_id,
        "event_type": event_type,
        "user_id": user_id,
        "role": role,
        "department": department,
        "policy": policy,
        "action": action,
        "action_reason": action_reason,
        "masked_prompt": masked_prompt,
        "detections_json": detections_json,
        "latency_json": latency_json,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def compute_receipt_hash(prev_hash: str, canonical_payload: str, timestamp: str) -> str:
    """Compute SHA-256 hash over ``prev_hash + payload + timestamp``."""
    material = f"{prev_hash}|{canonical_payload}|{timestamp}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


@dataclass
class GatewayEvent:
    """Observable event published by the gateway after every policy or admin decision."""

    event_type: str
    receipt_id: str
    timestamp: str
    user_id: str
    role: UserRole
    department: str
    policy: PolicyName
    action: ActionDecision
    action_reason: str
    masked_prompt: str
    redacted_prompt: str
    detections: list[dict[str, Any]]
    latency: dict[str, Any]
    risk_reasons: list[str]
    step_up_request_id: Optional[str] = None
    prev_hash: str = GENESIS_HASH
    receipt_hash: str = ""
    alerts_triggered: list[str] = field(default_factory=list)


class AuditObserver(ABC):
    """Abstract observer notified whenever the gateway finalizes a decision."""

    @abstractmethod
    def update(self, event: GatewayEvent) -> None:
        """React to a ``GatewayEvent`` emitted by ``AuditSubject``."""


class AuditSubject:
    """Observable publisher managing registered compliance observers."""

    def __init__(self) -> None:
        self._observers: list[AuditObserver] = []

    def attach(self, observer: AuditObserver) -> None:
        """Register an ``AuditObserver`` instance."""
        if observer not in self._observers:
            self._observers.append(observer)

    def detach(self, observer: AuditObserver) -> None:
        """Unregister an ``AuditObserver`` instance."""
        if observer in self._observers:
            self._observers.remove(observer)

    def notify(self, event: GatewayEvent) -> GatewayEvent:
        """Broadcast ``event`` sequentially to all attached observers."""
        for observer in self._observers:
            observer.update(event)
        return event


class HashChainedLedgerObserver(AuditObserver):
    """Writes tamper-evident SHA-256 hash-chained Compliance Receipts to SQLite."""

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def update(self, event: GatewayEvent) -> None:
        # Persist ONLY masked snippets and safe detection metadata — zero raw secrets.
        safe_detections = [
            {
                "entity_type": d.get("entity_type"),
                "category": d.get("category"),
                "scanner": d.get("scanner"),
                "layer": d.get("layer"),
                "severity": d.get("severity"),
                "masked_preview": d.get("masked_preview"),
                "redaction_tag": d.get("redaction_tag"),
                "confidence": d.get("confidence"),
                "reason": d.get("reason"),
            }
            for d in event.detections
        ]
        detections_json = json.dumps(safe_detections, sort_keys=True, separators=(",", ":"))
        latency_json = json.dumps(event.latency, sort_keys=True, separators=(",", ":"))
        masked_snippet = event.masked_prompt[:1200]

        with self.db.lock:
            conn = self.db.connect()
            try:
                latest = conn.execute(
                    "SELECT receipt_hash FROM audit_receipts ORDER BY id DESC LIMIT 1;"
                ).fetchone()
                prev_hash = str(latest["receipt_hash"]) if latest else GENESIS_HASH

                canonical_payload = canonicalize_receipt_payload(
                    receipt_id=event.receipt_id,
                    event_type=event.event_type,
                    user_id=event.user_id,
                    role=event.role.value,
                    department=event.department,
                    policy=event.policy.value,
                    action=event.action.value,
                    action_reason=event.action_reason,
                    masked_prompt=masked_snippet,
                    detections_json=detections_json,
                    latency_json=latency_json,
                )
                receipt_hash = compute_receipt_hash(prev_hash, canonical_payload, event.timestamp)

                conn.execute(
                    """
                    INSERT INTO audit_receipts (
                        receipt_id, timestamp, event_type, user_id, role, department,
                        policy, action, action_reason, masked_prompt, detections_json,
                        latency_json, prev_hash, receipt_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        event.receipt_id,
                        event.timestamp,
                        event.event_type,
                        event.user_id,
                        event.role.value,
                        event.department,
                        event.policy.value,
                        event.action.value,
                        event.action_reason,
                        masked_snippet,
                        detections_json,
                        latency_json,
                        prev_hash,
                        receipt_hash,
                    ),
                )
                conn.commit()
                event.prev_hash = prev_hash
                event.receipt_hash = receipt_hash
            finally:
                conn.close()


class StepUpAlertObserver(AuditObserver):
    """Creates Compliance Admin queue entries & alerts on STEP_UP_APPROVAL events."""

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def update(self, event: GatewayEvent) -> None:
        if (
            event.event_type != "GATEWAY_DECISION"
            or event.action != ActionDecision.STEP_UP_APPROVAL
            or not event.step_up_request_id
        ):
            return

        safe_detections = [
            {
                "entity_type": d.get("entity_type"),
                "category": d.get("category"),
                "scanner": d.get("scanner"),
                "severity": d.get("severity"),
                "masked_preview": d.get("masked_preview"),
                "redaction_tag": d.get("redaction_tag"),
                "reason": d.get("reason"),
            }
            for d in event.detections
        ]
        risk_json = json.dumps(event.risk_reasons, separators=(",", ":"))
        detections_json = json.dumps(safe_detections, sort_keys=True, separators=(",", ":"))

        with self.db.lock:
            conn = self.db.connect()
            try:
                conn.execute(
                    """
                    INSERT INTO step_up_requests (
                        request_id, receipt_id, timestamp, user_id, department,
                        policy, masked_prompt, redacted_prompt, risk_reasons_json,
                        detections_json, status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        event.step_up_request_id,
                        event.receipt_id,
                        event.timestamp,
                        event.user_id,
                        event.department,
                        event.policy.value,
                        event.masked_prompt[:1200],
                        event.redacted_prompt[:4000],
                        risk_json,
                        detections_json,
                        StepUpStatus.PENDING.value,
                    ),
                )
                conn.commit()
                event.alerts_triggered.append(
                    f"Compliance Admin Step-Up alert queued: {event.step_up_request_id}"
                )
            finally:
                conn.close()


def verify_hash_chain(db: DatabaseManager) -> AuditVerifyResponse:
    """Recompute every SHA-256 link in SQLite and report any tampered records."""
    broken_links: list[BrokenChainLink] = []
    expected_prev_hash = GENESIS_HASH
    latest_hash: Optional[str] = None
    total_checked = 0

    with db.lock:
        conn = db.connect()
        try:
            for row in iter_rows(conn, "SELECT * FROM audit_receipts ORDER BY id ASC;"):
                total_checked += 1
                seq_no = int(row["id"])
                stored_prev = str(row["prev_hash"])
                stored_hash = str(row["receipt_hash"])
                canonical_payload = canonicalize_receipt_payload(
                    receipt_id=str(row["receipt_id"]),
                    event_type=str(row["event_type"]),
                    user_id=str(row["user_id"]),
                    role=str(row["role"]),
                    department=str(row["department"]),
                    policy=str(row["policy"]),
                    action=str(row["action"]),
                    action_reason=str(row["action_reason"]),
                    masked_prompt=str(row["masked_prompt"]),
                    detections_json=str(row["detections_json"]),
                    latency_json=str(row["latency_json"]),
                )
                recomputed_hash = compute_receipt_hash(
                    stored_prev, canonical_payload, str(row["timestamp"])
                )

                reasons: list[str] = []
                if stored_prev != expected_prev_hash:
                    reasons.append("Previous hash link mismatch (chain discontinuity)")
                if recomputed_hash != stored_hash:
                    reasons.append("SHA-256 payload digest mismatch (row contents tampered)")

                if reasons:
                    broken_links.append(
                        BrokenChainLink(
                            seq_no=seq_no,
                            receipt_id=str(row["receipt_id"]),
                            reason="; ".join(reasons),
                            stored_hash=stored_hash,
                            recomputed_hash=recomputed_hash,
                            expected_prev_hash=expected_prev_hash,
                            stored_prev_hash=stored_prev,
                        )
                    )

                expected_prev_hash = stored_hash
                latest_hash = stored_hash
        finally:
            conn.close()

    valid = len(broken_links) == 0
    if total_checked == 0:
        summary = "Audit ledger is empty (0 receipts). Chain ready at genesis hash."
    elif valid:
        summary = (
            f"Cryptographic integrity verified: all {total_checked} SHA-256 hash-chained "
            "compliance receipts match with zero tampering."
        )
    else:
        first_broken = broken_links[0]
        summary = (
            f"TAMPER ALERT: {len(broken_links)} broken link(s) detected out of {total_checked} "
            f"receipts! First violation at Receipt #{first_broken.seq_no} ({first_broken.receipt_id})."
        )

    return AuditVerifyResponse(
        valid=valid,
        total_checked=total_checked,
        genesis_hash=GENESIS_HASH,
        latest_hash=latest_hash,
        broken_links=broken_links,
        summary=summary,
        verified_at=utc_now_iso(),
    )


def simulate_tamper_attack(db: DatabaseManager) -> dict[str, Any]:
    """Deliberately alter an audit row without updating its hash for demo testing."""
    with db.lock:
        conn = db.connect()
        try:
            target = conn.execute(
                """
                SELECT id, receipt_id, action, masked_prompt
                FROM audit_receipts
                WHERE action IN ('BLOCK', 'REDACT_AND_FORWARD', 'STEP_UP_APPROVAL')
                ORDER BY id DESC
                LIMIT 1;
                """
            ).fetchone()
            if target is None:
                target = conn.execute(
                    "SELECT id, receipt_id, action, masked_prompt FROM audit_receipts ORDER BY id DESC LIMIT 1;"
                ).fetchone()
            if target is None:
                return {"tampered": False, "message": "No audit receipts found to tamper."}

            seq_no = int(target["id"])
            receipt_id = str(target["receipt_id"])
            old_action = str(target["action"])
            new_action = ActionDecision.ALLOW.value if old_action != ActionDecision.ALLOW.value else ActionDecision.BLOCK.value
            tampered_prompt = f"[TAMPERED LOG ENTRY] {str(target['masked_prompt'])[:120]}"

            conn.execute(
                """
                UPDATE audit_receipts
                SET action = ?, masked_prompt = ?
                WHERE id = ?;
                """,
                (new_action, tampered_prompt, seq_no),
            )
            conn.commit()
            return {
                "tampered": True,
                "seq_no": seq_no,
                "receipt_id": receipt_id,
                "original_action": old_action,
                "tampered_action": new_action,
                "message": (
                    f"Simulated attacker SQL modification on Receipt #{seq_no} ({receipt_id}): "
                    f"action changed {old_action} -> {new_action} without recalculating SHA-256."
                ),
            }
        finally:
            conn.close()
