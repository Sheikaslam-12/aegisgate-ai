import React, { useCallback, useEffect, useState } from "react";
import {
  AlertOctagon,
  Download,
  RotateCcw,
  ShieldCheck,
  Skull,
} from "lucide-react";
import { api } from "../api/client";
import { ActionBadge } from "./ActionBadge";

export function AuditLedgerTab({ refreshSignal, onLedgerMutated }) {
  const [receipts, setReceipts] = useState([]);
  const [verification, setVerification] = useState(null);
  const [policyFilter, setPolicyFilter] = useState("");
  const [actionFilter, setActionFilter] = useState("");
  const [statusMessage, setStatusMessage] = useState(null);
  const [busy, setBusy] = useState(false);

  const loadLedger = useCallback(async () => {
    try {
      const [rows, verifyData] = await Promise.all([
        api.getAuditReceipts(100, policyFilter, actionFilter),
        api.verifyAuditChain(),
      ]);
      setReceipts(rows);
      setVerification(verifyData);
    } catch (err) {
      setStatusMessage({ type: "error", text: err.message || "Failed to load audit ledger." });
    }
  }, [policyFilter, actionFilter]);

  useEffect(() => {
    loadLedger();
  }, [loadLedger, refreshSignal]);

  const handleVerify = async () => {
    setBusy(true);
    try {
      const verifyData = await api.verifyAuditChain();
      setVerification(verifyData);
      setStatusMessage({
        type: verifyData.valid ? "success" : "error",
        text: verifyData.summary,
      });
    } finally {
      setBusy(false);
    }
  };

  const handleSimulateTamper = async () => {
    setBusy(true);
    try {
      const tamperRes = await api.simulateTamper();
      const verifyData = await api.verifyAuditChain();
      const rows = await api.getAuditReceipts(100, policyFilter, actionFilter);
      setReceipts(rows);
      setVerification(verifyData);
      setStatusMessage({
        type: "error",
        text: `${tamperRes.message} Cryptographic verifier ran immediately and caught the violation.`,
      });
    } catch (err) {
      setStatusMessage({ type: "error", text: err.message });
    } finally {
      setBusy(false);
    }
  };

  const handleResetDemo = async () => {
    setBusy(true);
    try {
      await api.resetDemoData();
      await loadLedger();
      setStatusMessage({
        type: "success",
        text: "Demo database reset and re-seeded with verified SHA-256 hash-chained receipts.",
      });
      if (onLedgerMutated) onLedgerMutated();
    } catch (err) {
      setStatusMessage({ type: "error", text: err.message });
    } finally {
      setBusy(false);
    }
  };

  const brokenSeqSet = new Set(
    (verification?.broken_links || []).map((link) => link.seq_no)
  );

  return (
    <div className="space-y-5">
      {/* Control Toolbar */}
      <section className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="text-base font-bold text-[#0F172A]">
              Cryptographic Audit Ledger &amp; Compliance Evidence
            </h2>
            <p className="text-xs text-slate-600">
              Every decision creates an immutable SHA-256 hash-chained receipt (
              <code className="font-mono">prev_hash + payload + timestamp</code>) storing only
              masked previews.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={handleVerify}
              className="inline-flex items-center gap-1.5 rounded-lg bg-[#2563EB] px-3.5 py-2 text-xs font-semibold text-white shadow-sm hover:bg-blue-700 disabled:opacity-50"
            >
              <ShieldCheck className="h-4 w-4" />
              Verify Hash Chain Integrity
            </button>

            <button
              type="button"
              disabled={busy}
              onClick={handleSimulateTamper}
              className="inline-flex items-center gap-1.5 rounded-lg border border-red-300 bg-red-50 px-3.5 py-2 text-xs font-semibold text-red-700 hover:bg-red-100 disabled:opacity-50"
            >
              <Skull className="h-4 w-4" />
              Simulate Tamper Attack
            </button>

            <button
              type="button"
              disabled={busy}
              onClick={handleResetDemo}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 disabled:opacity-50"
            >
              <RotateCcw className="h-4 w-4" />
              Reset Demo Data
            </button>

            <a
              href={api.exportCsvUrl()}
              download="aegisgate_compliance_ledger.csv"
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#0F172A] bg-[#0F172A] px-3.5 py-2 text-xs font-semibold text-white hover:bg-slate-800"
            >
              <Download className="h-4 w-4" />
              Export CSV Compliance Report
            </a>
          </div>
        </div>

        {/* Filters */}
        <div className="mt-4 flex flex-wrap items-center gap-3 border-t border-slate-100 pt-3">
          <select
            value={policyFilter}
            onChange={(e) => setPolicyFilter(e.target.value)}
            className="rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs font-medium text-[#0F172A]"
          >
            <option value="">All Policies</option>
            <option value="DPDP_2025">DPDP_2025</option>
            <option value="GDPR">GDPR</option>
            <option value="Corporate_Strict">Corporate_Strict</option>
          </select>

          <select
            value={actionFilter}
            onChange={(e) => setActionFilter(e.target.value)}
            className="rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs font-medium text-[#0F172A]"
          >
            <option value="">All Actions</option>
            <option value="ALLOW">ALLOW</option>
            <option value="REDACT_AND_FORWARD">REDACT_AND_FORWARD</option>
            <option value="STEP_UP_APPROVAL">STEP_UP_APPROVAL</option>
            <option value="BLOCK">BLOCK</option>
          </select>

          <span className="ml-auto text-xs font-medium text-slate-500">
            Showing {receipts.length} compliance receipt(s)
          </span>
        </div>
      </section>

      {/* Chain Integrity Verification Banner */}
      {verification && (
        <section
          className={`rounded-xl border p-4 shadow-sm ${
            verification.valid
              ? "border-emerald-200 bg-emerald-50/70"
              : "border-red-300 bg-red-50"
          }`}
        >
          <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
            <div className="flex items-start gap-3">
              {verification.valid ? (
                <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-emerald-600" />
              ) : (
                <AlertOctagon className="mt-0.5 h-5 w-5 shrink-0 text-red-600" />
              )}
              <div>
                <div
                  className={`text-sm font-bold ${
                    verification.valid ? "text-emerald-900" : "text-red-900"
                  }`}
                >
                  {verification.valid
                    ? "SHA-256 Chain Integrity Verified"
                    : "Cryptographic Tampering Detected!"}
                </div>
                <p
                  className={`mt-0.5 text-xs ${
                    verification.valid ? "text-emerald-800" : "text-red-800"
                  }`}
                >
                  {statusMessage?.text || verification.summary}
                </p>
              </div>
            </div>

            {verification.latest_hash && (
              <div className="rounded-lg border border-black/10 bg-white/80 px-3 py-1.5 font-mono text-[11px] text-[#0F172A]">
                Tip Hash: {verification.latest_hash.slice(0, 18)}...
                {verification.latest_hash.slice(-10)}
              </div>
            )}
          </div>

          {verification.broken_links?.length > 0 && (
            <div className="mt-3 space-y-2 border-t border-red-200 pt-3">
              {verification.broken_links.map((link) => (
                <div
                  key={link.seq_no}
                  className="rounded-lg border border-red-200 bg-white p-3 text-xs text-red-900"
                >
                  <div className="font-bold">
                    Broken Link at Seq #{link.seq_no} ({link.receipt_id}): {link.reason}
                  </div>
                  <div className="mt-1 grid grid-cols-1 gap-1 font-mono text-[11px] text-slate-700 sm:grid-cols-2">
                    <div>Stored Hash: {link.stored_hash.slice(0, 28)}...</div>
                    <div>Recomputed: {link.recomputed_hash.slice(0, 28)}...</div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {/* Receipts Table */}
      <section className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
        <div className="overflow-x-auto">
          <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
            <thead className="bg-slate-50 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
              <tr>
                <th className="px-4 py-3">#</th>
                <th className="px-4 py-3">Timestamp / Receipt</th>
                <th className="px-4 py-3">Policy</th>
                <th className="px-4 py-3">Action</th>
                <th className="px-4 py-3">Masked Prompt Preview</th>
                <th className="px-4 py-3">Latency</th>
                <th className="px-4 py-3">SHA-256 Hash Link</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {receipts.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                    No compliance receipts recorded yet.
                  </td>
                </tr>
              ) : (
                receipts.map((rec) => {
                  const isBroken = brokenSeqSet.has(rec.seq_no);
                  return (
                    <tr
                      key={rec.receipt_id}
                      className={isBroken ? "bg-red-50/80" : "hover:bg-slate-50/70"}
                    >
                      <td className="whitespace-nowrap px-4 py-3 font-mono font-semibold text-slate-600">
                        #{rec.seq_no}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3">
                        <div className="font-mono font-semibold text-[#0F172A]">
                          {rec.receipt_id}
                        </div>
                        <div className="text-[11px] text-slate-500">
                          {new Date(rec.timestamp).toLocaleString()}
                        </div>
                      </td>
                      <td className="whitespace-nowrap px-4 py-3">
                        <span className="rounded bg-slate-100 px-2 py-0.5 font-semibold text-slate-700">
                          {rec.policy}
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-4 py-3">
                        <div className="flex flex-col gap-1">
                          <ActionBadge action={rec.action} />
                          {isBroken && (
                            <span className="inline-block w-fit rounded bg-red-600 px-1.5 py-0.5 text-[10px] font-bold text-white">
                              TAMPERED
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="max-w-md px-4 py-3">
                        <div className="line-clamp-2 font-mono text-[11px] text-[#0F172A]">
                          {rec.masked_prompt}
                        </div>
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-slate-600">
                        L1: {Number(rec.latency?.layer1_ms || 0).toFixed(2)}ms
                        <br />
                        L2: {Number(rec.latency?.layer2_ms || 0).toFixed(2)}ms
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px]">
                        <div className="text-[#0F172A]" title={rec.receipt_hash}>
                          {rec.receipt_hash.slice(0, 14)}...{rec.receipt_hash.slice(-8)}
                        </div>
                        <div className="text-[10px] text-slate-400" title={rec.prev_hash}>
                          prev: {rec.prev_hash.slice(0, 10)}...
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
