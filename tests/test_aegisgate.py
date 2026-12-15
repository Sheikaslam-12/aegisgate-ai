"""Unit and integration tests for AegisGate AI Shadow-AI Firewall."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from backend.app.database import DatabaseManager
from backend.app.gateway import AegisGateway
from backend.app.main import create_app
from backend.app.models import ActionDecision, AnalyzeRequest, PolicyName, ScanContext, UserRole
from backend.app.scanners.pipeline import build_default_pipeline, luhn_validate, verhoeff_validate


class TestAegisGateCore(unittest.TestCase):
    """Verify scanners, policy strategies, RBAC, and cryptographic ledger integrity."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "test_aegis.db"
        self.db = DatabaseManager(self.db_path)
        self.gateway = AegisGateway(db=self.db, enable_gemini=False)
        self.app = create_app(db=self.db, enable_gemini=False, auto_seed=False)
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_verhoeff_and_luhn_validators(self) -> None:
        self.assertTrue(verhoeff_validate("234567890124"))
        self.assertFalse(verhoeff_validate("234567890128"))
        self.assertFalse(verhoeff_validate("123456789012"))  # Aadhaar cannot start with 1
        self.assertTrue(luhn_validate("4532015112830366"))
        self.assertFalse(luhn_validate("4532015112830367"))

    def test_layer1_secret_scanner_under_10ms(self) -> None:
        pipeline = build_default_pipeline(enable_gemini=False)
        ctx = ScanContext(
            prompt=(
                "Deploy with AKIAIOSFODNN7EXAMPLE and "
                "sk-proj-9f8e7d6c5b4a3210fedcba98765432109a2f"
            )
        )
        pipeline.handle(ctx)
        self.assertLess(ctx.secret_scanner_ms, 10.0)
        entity_types = {d.entity_type for d in ctx.detections}
        self.assertIn("AWS_ACCESS_KEY", entity_types)
        self.assertIn("OPENAI_API_KEY", entity_types)

    def test_strategy_pattern_differences_across_policies(self) -> None:
        secret_prompt = (
            "Please help debug AWS key AKIAIOSFODNN7EXAMPLE in our script."
        )
        res_dpdp = self.gateway.process_prompt(
            AnalyzeRequest(prompt=secret_prompt, policy=PolicyName.DPDP_2025)
        )
        res_strict = self.gateway.process_prompt(
            AnalyzeRequest(prompt=secret_prompt, policy=PolicyName.CORPORATE_STRICT)
        )
        self.assertEqual(res_dpdp.action, ActionDecision.REDACT_AND_FORWARD)
        self.assertIn("[REDACTED_AWS_KEY]", res_dpdp.redacted_prompt)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", res_dpdp.masked_prompt)
        self.assertEqual(res_strict.action, ActionDecision.BLOCK)

        aadhaar_prompt = "Customer Aadhaar 2345 6789 0124 needs review."
        res_gdpr = self.gateway.process_prompt(
            AnalyzeRequest(prompt=aadhaar_prompt, policy=PolicyName.GDPR)
        )
        self.assertEqual(res_gdpr.action, ActionDecision.STEP_UP_APPROVAL)

    def test_zero_raw_secrets_in_sqlite_and_hash_chain_tamper_detection(self) -> None:
        raw_secret = "sk-proj-secretValue9876543210abcdef123456"
        res = self.gateway.process_prompt(
            AnalyzeRequest(prompt=f"Use key {raw_secret} for testing.", policy=PolicyName.DPDP_2025)
        )
        self.assertEqual(res.action, ActionDecision.REDACT_AND_FORWARD)

        # Ensure raw secret never exists in SQLite file bytes or masked receipt
        conn = self.db.connect()
        try:
            row = conn.execute(
                "SELECT masked_prompt, detections_json FROM audit_receipts WHERE receipt_id = ?;",
                (res.receipt_id,),
            ).fetchone()
            self.assertIsNotNone(row)
            self.assertNotIn(raw_secret, row["masked_prompt"])
            self.assertNotIn(raw_secret, row["detections_json"])
        finally:
            conn.close()

        # Verify chain is valid before tampering
        verify_ok = self.client.get("/api/audit/verify").json()
        self.assertTrue(verify_ok["valid"])
        self.assertEqual(verify_ok["total_checked"], 1)

        # Simulate tamper attack and verify cryptographic failure is caught
        tamper = self.client.post("/api/audit/tamper-demo").json()
        self.assertTrue(tamper["tampered"])

        verify_bad = self.client.get("/api/audit/verify").json()
        self.assertFalse(verify_bad["valid"])
        self.assertEqual(len(verify_bad["broken_links"]), 1)

    def test_step_up_rbac_and_approval_flow(self) -> None:
        resp = self.client.post(
            "/api/analyze",
            json={
                "prompt": (
                    "Strictly Confidential: Review our Q4 acquisition term sheet "
                    "and $250M valuation buyout memo."
                ),
                "policy": "DPDP_2025",
                "role": "employee",
            },
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["action"], "STEP_UP_APPROVAL")
        step_id = data["step_up_request_id"]
        self.assertTrue(step_id.startswith("SUP-"))

        # Employee must be denied RBAC access
        forbidden = self.client.get("/api/admin/step-up", headers={"X-User-Role": "employee"})
        self.assertEqual(forbidden.status_code, 403)

        forbidden_decide = self.client.post(
            f"/api/admin/step-up/{step_id}/decide",
            headers={"X-User-Role": "employee"},
            json={"decision": "APPROVE", "comment": "Self approve attempt"},
        )
        self.assertEqual(forbidden_decide.status_code, 403)

        # Compliance Admin can list and approve
        queue = self.client.get(
            "/api/admin/step-up", headers={"X-User-Role": "compliance_admin"}
        )
        self.assertEqual(queue.status_code, 200)
        self.assertEqual(len(queue.json()), 1)

        approved = self.client.post(
            f"/api/admin/step-up/{step_id}/decide",
            headers={"X-User-Role": "compliance_admin"},
            json={"decision": "APPROVE", "comment": "DPO cleared after redaction"},
        )
        self.assertEqual(approved.status_code, 200)
        self.assertEqual(approved.json()["status"], "APPROVED")
        self.assertIsNotNone(approved.json()["approved_ai_response"])

        # Ledger now has 2 verified receipts (initial STEP_UP + admin ALLOW decision)
        verify = self.client.get("/api/audit/verify").json()
        self.assertTrue(verify["valid"])
        self.assertEqual(verify["total_checked"], 2)

        # CSV export succeeds
        csv_resp = self.client.get("/api/audit/export")
        self.assertEqual(csv_resp.status_code, 200)
        self.assertIn("text/csv", csv_resp.headers["content-type"])
        self.assertIn("receipt_hash", csv_resp.text)

    def test_presets_all_match_expected_actions_under_dpdp_2025(self) -> None:
        presets = self.client.get("/api/presets").json()["presets"]
        self.assertEqual(len(presets), 5)
        for preset in presets:
            res = self.client.post(
                "/api/analyze",
                json={"prompt": preset["prompt"], "policy": "DPDP_2025", "role": "employee"},
            )
            self.assertEqual(res.status_code, 200)
            self.assertEqual(
                res.json()["action"],
                preset["expected_action"],
                msg=f"Preset {preset['id']} mismatch",
            )


if __name__ == "__main__":
    unittest.main()
