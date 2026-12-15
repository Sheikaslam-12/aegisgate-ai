import React, { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Lock,
  RefreshCw,
  ShieldCheck,
  UserCheck,
  XCircle,
} from "lucide-react";
import { api } from "../api/client";

const STATUS_BADGE = {
  PENDING: "bg-amber-50 text-amber-800 border-amber-200",
  APPROVED: "bg-emerald-50 text-emerald-700 border-emerald-200",
  REJECTED: "bg-red-50 text-red-700 border-red-200",
};

export function AdminQueueTab({ role, onSwitchToAdmin, onQueueUpdated }) {
  const [items, setItems] = useState([]);
  const [statusFilter, setStatusFilter] = useState("");
  const [comments, setComments] = useState({});
  const [loading, setLoading] = useState(false);
  const [busyId, setBusyId] = useState("");
  const [banner, setBanner] = useState(null);
  const [rbacDeniedMsg, setRbacDeniedMsg] = useState("");

  const fetchQueue = useCallback(async () => {
    setLoading(true);
    setRbacDeniedMsg("");
    try {
      const data = await api.getStepUpQueue(role, statusFilter);
      setItems(data);
    } catch (err) {
      if (err.status === 403) {
        setItems([]);
        setRbacDeniedMsg(err.message);
      } else {
        setBanner({ type: "error", text: err.message || "Failed to load queue." });
      }
    } finally {
      setLoading(false);
    }
  }, [role, statusFilter]);

  useEffect(() => {
    fetchQueue();
  }, [fetchQueue]);

  const handleDecision = async (requestId, decision) => {
    setBusyId(requestId);
    setBanner(null);
    try {
      const comment = comments[requestId] || "";
      const updated = await api.decideStepUp(requestId, decision, comment, role);
      setBanner({
        type: decision === "APPROVE" ? "success" : "warning",
        text: `Request ${updated.request_id} marked ${updated.status}. A new SHA-256 Compliance Receipt was appended to the Audit Ledger.`,
      });
      await fetchQueue();
      if (onQueueUpdated) onQueueUpdated();
    } catch (err) {
      setBanner({ type: "error", text: err.message || "Action failed." });
    } finally {
      setBusyId("");
    }
  };

  if (role !== "compliance_admin") {
    return (
      <section className="rounded-xl border border-amber-200 bg-white p-8 text-center shadow-sm">
        <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-amber-50 text-amber-600">
          <Lock className="h-6 w-6" />
        </div>
        <h2 className="mt-4 text-lg font-bold text-[#0F172A]">
          RBAC Protection Active — Compliance Admin Required
        </h2>
        <p className="mx-auto mt-2 max-w-xl text-sm text-slate-600">
          AegisGateway rejected queue access for the <code className="font-mono font-semibold">employee</code> role
          ({rbacDeniedMsg || "HTTP 403 Forbidden"}). Switch to the{" "}
          <strong className="text-[#0F172A]">Compliance Admin</strong> role to review masked
          Step-Up prompts and execute 1-click approvals.
        </p>
        <div className="mt-5 flex justify-center gap-3">
          <button
            type="button"
            onClick={onSwitchToAdmin}
            className="inline-flex items-center gap-2 rounded-lg bg-[#2563EB] px-4 py-2.5 text-sm font-semibold text-white shadow-sm hover:bg-blue-700"
          >
            <UserCheck className="h-4 w-4" />
            Switch to Compliance Admin
          </button>
        </div>
      </section>
    );
  }

  return (
    <div className="space-y-5">
      {/* Toolbar */}
      <div className="flex flex-col gap-3 rounded-xl border border-slate-200 bg-white p-4 shadow-sm sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-base font-bold text-[#0F172A]">
            Compliance Admin Step-Up Approval Queue
          </h2>
          <p className="text-xs text-slate-600">
            Medium-high risk prompts paused by AegisGateway. Raw secrets remain masked; every
            approval or rejection writes a hash-chained audit receipt.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {[
            { label: "All", val: "" },
            { label: "Pending", val: "PENDING" },
            { label: "Approved", val: "APPROVED" },
            { label: "Rejected", val: "REJECTED" },
          ].map((opt) => (
            <button
              key={opt.label}
              type="button"
              onClick={() => setStatusFilter(opt.val)}
              className={`rounded-lg border px-3 py-1.5 text-xs font-semibold transition ${
                statusFilter === opt.val
                  ? "border-[#2563EB] bg-blue-50 text-[#2563EB]"
                  : "border-slate-200 bg-white text-slate-600 hover:bg-slate-50"
              }`}
            >
              {opt.label}
            </button>
          ))}
          <button
            type="button"
            onClick={fetchQueue}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </div>
      </div>

      {banner && (
        <div
          className={`rounded-xl border px-4 py-3 text-xs font-medium ${
            banner.type === "success"
              ? "border-emerald-200 bg-emerald-50 text-emerald-800"
              : banner.type === "warning"
              ? "border-amber-200 bg-amber-50 text-amber-800"
              : "border-red-200 bg-red-50 text-red-800"
          }`}
        >
          {banner.text}
        </div>
      )}

      {/* Queue Cards */}
      {items.length === 0 ? (
        <div className="rounded-xl border border-slate-200 bg-white p-10 text-center shadow-sm">
          <ShieldCheck className="mx-auto h-9 w-9 text-emerald-500" />
          <p className="mt-2 text-sm font-semibold text-[#0F172A]">
            No Step-Up requests match the current filter.
          </p>
          <p className="mt-1 text-xs text-slate-500">
            Submit the &ldquo;Confidential M&amp;A Step-Up&rdquo; preset in Safe AI Workspace to queue a live review.
          </p>
        </div>
      ) : (
        <div className="space-y-4">
          {items.map((item) => {
            const isPending = item.status === "PENDING";
            const isBusy = busyId === item.request_id;
            return (
              <article
                key={item.request_id}
                className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm"
              >
                <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-100 pb-3">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-sm font-bold text-[#0F172A]">
                        {item.request_id}
                      </span>
                      <span
                        className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
                          STATUS_BADGE[item.status] || STATUS_BADGE.PENDING
                        }`}
                      >
                        {item.status}
                      </span>
                      <span className="rounded-md bg-slate-100 px-2 py-0.5 text-[11px] font-semibold text-slate-700">
                        {item.policy}
                      </span>
                    </div>
                    <div className="text-xs text-slate-500">
                      Requester: <strong className="text-slate-700">{item.user_id}</strong> (
                      {item.department}) · Receipt{" "}
                      <span className="font-mono">{item.receipt_id}</span> ·{" "}
                      {new Date(item.timestamp).toLocaleString()}
                    </div>
                  </div>
                </div>

                <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-2">
                  <div>
                    <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                      Masked Prompt Preview (Zero Raw Secrets)
                    </div>
                    <pre className="whitespace-pre-wrap break-words rounded-lg border border-slate-200 bg-slate-50 p-3 font-mono text-xs text-[#0F172A]">
                      {item.masked_prompt}
                    </pre>
                  </div>

                  <div>
                    <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                      Risk &amp; Policy Reasons
                    </div>
                    <ul className="space-y-1.5 rounded-lg border border-amber-200/70 bg-amber-50/40 p-3 text-xs text-slate-700">
                      {item.risk_reasons.map((reason, idx) => (
                        <li key={idx} className="flex items-start gap-2">
                          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-600" />
                          <span>{reason}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                </div>

                {isPending ? (
                  <div className="mt-4 flex flex-col gap-3 border-t border-slate-100 pt-4 sm:flex-row sm:items-center">
                    <input
                      type="text"
                      value={comments[item.request_id] || ""}
                      onChange={(e) =>
                        setComments((prev) => ({
                          ...prev,
                          [item.request_id]: e.target.value,
                        }))
                      }
                      placeholder="Optional Compliance Admin audit note..."
                      className="flex-1 rounded-lg border border-slate-300 px-3 py-2 text-xs text-[#0F172A] placeholder:text-slate-400 focus:border-[#2563EB] focus:outline-none"
                    />
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => handleDecision(item.request_id, "APPROVE")}
                        className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white shadow-sm hover:bg-emerald-700 disabled:opacity-50"
                      >
                        <CheckCircle2 className="h-4 w-4" />
                        Approve &amp; Execute
                      </button>
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => handleDecision(item.request_id, "REJECT")}
                        className="inline-flex items-center gap-1.5 rounded-lg bg-red-600 px-3.5 py-2 text-xs font-semibold text-white shadow-sm hover:bg-red-700 disabled:opacity-50"
                      >
                        <XCircle className="h-4 w-4" />
                        Reject
                      </button>
                    </div>
                  </div>
                ) : (
                  <div className="mt-4 space-y-2 border-t border-slate-100 pt-3 text-xs text-slate-600">
                    <div>
                      Adjudicated by <strong className="text-[#0F172A]">{item.reviewed_by}</strong>{" "}
                      at {item.reviewed_at ? new Date(item.reviewed_at).toLocaleString() : "—"} ·
                      Note: <em>{item.admin_comment || "None"}</em>
                    </div>
                    {item.approved_ai_response && (
                      <div className="rounded-lg border border-emerald-200 bg-emerald-50/50 p-3 text-xs text-[#0F172A]">
                        <span className="font-semibold text-emerald-800">
                          Approved Safe AI Output:
                        </span>{" "}
                        {item.approved_ai_response}
                      </div>
                    )}
                  </div>
                )}
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}
