import React, { useMemo, useState } from "react";
import {
  Activity,
  ArrowRight,
  Bot,
  Check,
  Clock,
  Copy,
  FileCode2,
  Fingerprint,
  Send,
  Shield,
  Sparkles,
} from "lucide-react";
import { api } from "../api/client";
import { ActionBadge } from "./ActionBadge";

function renderHighlightedOriginal(originalText, detections) {
  if (!originalText) return null;
  const spans = (detections || [])
    .filter(
      (d) =>
        (d.category === "SECRET" || d.category === "PII") &&
        typeof d.start === "number" &&
        typeof d.end === "number" &&
        d.start >= 0 &&
        d.end <= originalText.length &&
        d.start < d.end
    )
    .sort((a, b) => a.start - b.start);

  if (spans.length === 0) {
    return <span>{originalText}</span>;
  }

  const parts = [];
  let cursor = 0;
  spans.forEach((span, idx) => {
    if (span.start < cursor) return;
    if (span.start > cursor) {
      parts.push(
        <span key={`txt-${idx}`}>{originalText.slice(cursor, span.start)}</span>
      );
    }
    parts.push(
      <mark
        key={`hit-${idx}`}
        title={`${span.entity_type} (${span.scanner})`}
        className="rounded bg-red-100 px-1 py-0.5 font-semibold text-red-900 underline decoration-red-400 decoration-2 underline-offset-2"
      >
        {originalText.slice(span.start, span.end)}
      </mark>
    );
    cursor = span.end;
  });

  if (cursor < originalText.length) {
    parts.push(<span key="tail">{originalText.slice(cursor)}</span>);
  }
  return parts;
}

function renderHighlightedRedacted(redactedText) {
  if (!redactedText) return null;
  const tokens = redactedText.split(/(\[REDACTED_[A-Z0-9_]+\])/g);
  return tokens.map((part, idx) => {
    if (/^\[REDACTED_[A-Z0-9_]+\]$/.test(part)) {
      return (
        <span
          key={`tag-${idx}`}
          className="inline-block rounded border border-blue-200 bg-blue-100 px-1.5 py-0.5 font-semibold text-[#1D4ED8]"
        >
          {part}
        </span>
      );
    }
    return <span key={`seg-${idx}`}>{part}</span>;
  });
}

export function SafeWorkspaceTab({
  role,
  policies,
  presets,
  onAnalysisComplete,
  onOpenAdminQueue,
}) {
  const [policy, setPolicy] = useState("DPDP_2025");
  const [prompt, setPrompt] = useState(
    presets[1]?.prompt ||
      "Verify KYC readiness for customer Rohan Mehta with PAN ABCPK4821M, Aadhaar 2345 6789 0124, and email rohan.mehta@finbank.in before onboarding."
  );
  const [submittedPrompt, setSubmittedPrompt] = useState("");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [copiedHash, setCopiedHash] = useState(false);

  const selectedPolicyMeta = useMemo(
    () => policies.find((p) => p.id === policy) || null,
    [policies, policy]
  );

  const runInspection = async (textToAnalyze = prompt, chosenPolicy = policy) => {
    const trimmed = textToAnalyze.trim();
    if (!trimmed) {
      setError("Please enter a prompt or select a quick-test preset.");
      return;
    }
    setLoading(true);
    setError("");
    try {
      const data = await api.analyzePrompt({
        prompt: textToAnalyze,
        policy: chosenPolicy,
        role,
        user_id: role === "compliance_admin" ? "admin-dpo-01" : "emp-1042",
        department: role === "compliance_admin" ? "Governance & Risk" : "Engineering",
      });
      setSubmittedPrompt(trimmed);
      setResult(data);
      if (onAnalysisComplete) onAnalysisComplete();
    } catch (err) {
      setError(err.message || "Failed to evaluate prompt.");
    } finally {
      setLoading(false);
    }
  };

  const handlePresetClick = (preset) => {
    setPrompt(preset.prompt);
    runInspection(preset.prompt, policy);
  };

  const handleCopyHash = async () => {
    if (!result?.receipt_hash) return;
    try {
      await navigator.clipboard.writeText(result.receipt_hash);
      setCopiedHash(true);
      setTimeout(() => setCopiedHash(false), 1800);
    } catch {
      // Ignore clipboard rejection in restricted contexts
    }
  };

  return (
    <div className="space-y-6">
      {/* Top Control Card */}
      <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <Shield className="h-4 w-4 text-[#2563EB]" />
              <h2 className="text-base font-bold text-[#0F172A]">
                Pre-Execution Shadow-AI Prompt Gateway
              </h2>
            </div>
            <p className="text-xs text-slate-600">
              Every prompt passes through Layer-1 deterministic Secret/PII scanners and Layer-2
              context analysis before reaching any LLM.
            </p>
          </div>

          {/* Swappable Compliance Strategy Selector */}
          <div className="flex flex-col gap-1.5 sm:min-w-[290px]">
            <label
              htmlFor="policy-select"
              className="text-[11px] font-semibold uppercase tracking-wider text-slate-500"
            >
              Active Compliance Policy (Strategy)
            </label>
            <select
              id="policy-select"
              value={policy}
              onChange={(e) => setPolicy(e.target.value)}
              className="rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 text-sm font-semibold text-[#0F172A] focus:border-[#2563EB] focus:bg-white focus:outline-none focus:ring-2 focus:ring-blue-500/20"
            >
              <option value="DPDP_2025">DPDP_2025 — India DPDP Rules 2025</option>
              <option value="GDPR">GDPR — EU General Data Protection Reg.</option>
              <option value="Corporate_Strict">
                Corporate_Strict — Zero-Trust Lockdown
              </option>
            </select>
          </div>
        </div>

        {/* Active Policy Summary Bar */}
        {selectedPolicyMeta && (
          <div className="mt-4 rounded-lg border border-slate-200 bg-slate-50/80 px-4 py-2.5 text-xs text-slate-600">
            <span className="font-semibold text-[#0F172A]">
              {selectedPolicyMeta.regulation}:
            </span>{" "}
            {selectedPolicyMeta.description}
          </div>
        )}

        {/* Quick-Test Presets */}
        <div className="mt-4">
          <div className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            <Sparkles className="h-3.5 w-3.5 text-[#2563EB]" />
            Quick-Test Firewall Presets (1-Click Inspect)
          </div>
          <div className="flex flex-wrap gap-2">
            {presets.map((preset) => (
              <button
                key={preset.id}
                type="button"
                onClick={() => handlePresetClick(preset)}
                disabled={loading}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-[#0F172A] shadow-xs transition hover:border-[#2563EB] hover:bg-blue-50/60 hover:text-[#2563EB] disabled:opacity-50"
              >
                <span>{preset.label}</span>
              </button>
            ))}
          </div>
        </div>

        {/* Prompt Input Area */}
        <div className="mt-4 space-y-3">
          <textarea
            rows={4}
            value={prompt}
            onChange={(e) => setPrompt(e.target.value)}
            onKeyDown={(e) => {
              if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
                e.preventDefault();
                runInspection();
              }
            }}
            placeholder="Paste a prompt with code, customer PII, API keys, or business queries to inspect..."
            className="w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 font-mono text-sm text-[#0F172A] placeholder:text-slate-400 focus:border-[#2563EB] focus:outline-none focus:ring-2 focus:ring-blue-500/20"
          />

          <div className="flex flex-wrap items-center justify-between gap-3">
            <span className="text-xs text-slate-500">
              Role: <strong className="text-[#0F172A]">{role}</strong> · Tip: Press{" "}
              <kbd className="rounded border border-slate-300 bg-slate-100 px-1.5 py-0.5 text-[11px]">
                Ctrl+Enter
              </kbd>{" "}
              to inspect
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  setPrompt("");
                  setResult(null);
                  setError("");
                }}
                className="rounded-lg border border-slate-200 px-3 py-2 text-xs font-semibold text-slate-600 hover:bg-slate-100"
              >
                Clear
              </button>
              <button
                type="button"
                onClick={() => runInspection()}
                disabled={loading}
                className="inline-flex items-center gap-2 rounded-lg bg-[#2563EB] px-4 py-2 text-sm font-semibold text-white shadow-sm transition hover:bg-blue-700 disabled:cursor-not-allowed disabled:opacity-60"
              >
                <Send className="h-4 w-4" />
                {loading ? "Inspecting..." : "Inspect & Send via AegisGate"}
              </button>
            </div>
          </div>

          {error && (
            <div className="rounded-lg border border-red-200 bg-red-50 px-3.5 py-2 text-xs font-medium text-red-700">
              {error}
            </div>
          )}
        </div>
      </section>

      {/* Inspection Output */}
      {result && (
        <div className="space-y-5">
          {/* Decision + Latency + Receipt Strip */}
          <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
            <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
              <div className="space-y-1.5">
                <div className="flex flex-wrap items-center gap-2.5">
                  <ActionBadge action={result.action} size="lg" showFullName />
                  <span className="rounded-md bg-slate-100 px-2 py-1 text-xs font-semibold text-slate-700">
                    Policy: {result.policy}
                  </span>
                  {result.step_up_request_id && (
                    <button
                      type="button"
                      onClick={onOpenAdminQueue}
                      className="inline-flex items-center gap-1 rounded-md border border-amber-300 bg-amber-50 px-2.5 py-1 text-xs font-semibold text-amber-800 hover:bg-amber-100"
                    >
                      <span>Ticket {result.step_up_request_id}</span>
                      <ArrowRight className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
                <p className="text-sm text-slate-700">{result.action_reason}</p>
              </div>

              {/* Cryptographic Receipt Pill */}
              <div className="rounded-lg border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-xs">
                <div className="flex items-center justify-between gap-3">
                  <span className="inline-flex items-center gap-1 font-semibold text-slate-500">
                    <Fingerprint className="h-3.5 w-3.5 text-[#2563EB]" />
                    Receipt {result.receipt_id}
                  </span>
                  <button
                    type="button"
                    onClick={handleCopyHash}
                    className="inline-flex items-center gap-1 text-[11px] font-semibold text-[#2563EB] hover:underline"
                  >
                    {copiedHash ? (
                      <>
                        <Check className="h-3 w-3" /> Copied
                      </>
                    ) : (
                      <>
                        <Copy className="h-3 w-3" /> Copy SHA-256
                      </>
                    )}
                  </button>
                </div>
                <div className="mt-1 font-mono text-[11px] text-[#0F172A]">
                  {result.receipt_hash.slice(0, 24)}...{result.receipt_hash.slice(-12)}
                </div>
              </div>
            </div>

            {/* Live Pipeline Latency Breakdown */}
            <div className="mt-4 grid grid-cols-2 gap-3 border-t border-slate-100 pt-4 sm:grid-cols-4">
              <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-3">
                <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
                  <span>Layer 1 (Secret + PII)</span>
                  <Clock className="h-3.5 w-3.5 text-emerald-600" />
                </div>
                <div className="mt-1 flex items-baseline gap-1.5">
                  <span className="font-mono text-lg font-bold text-[#0F172A]">
                    {result.latency.layer1_ms.toFixed(2)} ms
                  </span>
                  <span className="text-[10px] font-semibold text-emerald-700">
                    {result.latency.layer1_ms < 10 ? "<10ms SLA" : "Scanned"}
                  </span>
                </div>
              </div>

              <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-3">
                <div className="flex items-center justify-between text-[11px] font-semibold text-slate-500">
                  <span>Layer 2 (AI Context)</span>
                  <Activity className="h-3.5 w-3.5 text-[#2563EB]" />
                </div>
                <div className="mt-1 font-mono text-lg font-bold text-[#0F172A]">
                  {result.latency.layer2_ms.toFixed(2)} ms
                </div>
              </div>

              <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-3">
                <div className="text-[11px] font-semibold text-slate-500">
                  Total Gateway Overhead
                </div>
                <div className="mt-1 font-mono text-lg font-bold text-[#0F172A]">
                  {result.latency.total_gateway_ms.toFixed(2)} ms
                </div>
              </div>

              <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-3">
                <div className="text-[11px] font-semibold text-slate-500">
                  Downstream LLM ({result.ai_mode})
                </div>
                <div className="mt-1 font-mono text-lg font-bold text-[#0F172A]">
                  {result.latency.llm_ms.toFixed(2)} ms
                </div>
              </div>
            </div>

            {/* Detected Findings Badges */}
            {result.detections.length > 0 && (
              <div className="mt-4 border-t border-slate-100 pt-3">
                <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                  Detected Entities & Risk Signals ({result.detections.length})
                </div>
                <div className="flex flex-wrap gap-2">
                  {result.detections.map((det, idx) => (
                    <div
                      key={`${det.entity_type}-${idx}`}
                      className="inline-flex items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1 text-xs"
                    >
                      <span className="rounded bg-[#0F172A] px-1.5 py-0.5 text-[10px] font-bold text-white">
                        L{det.layer}
                      </span>
                      <span className="font-semibold text-[#0F172A]">{det.entity_type}</span>
                      <span className="font-mono text-[11px] text-slate-600">
                        {det.masked_preview}
                      </span>
                      <span className="text-[10px] font-semibold text-slate-500">
                        {(det.confidence * 100).toFixed(0)}%
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </section>

          {/* Side-by-Side Original vs Redacted Diff View */}
          <section className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
              <div className="mb-2.5 flex items-center justify-between border-b border-slate-100 pb-2">
                <span className="inline-flex items-center gap-1.5 text-xs font-bold uppercase tracking-wider text-slate-700">
                  <FileCode2 className="h-4 w-4 text-slate-500" />
                  Original Input (Pre-Firewall)
                </span>
                <span className="text-[11px] text-slate-500">
                  Sensitive spans highlighted
                </span>
              </div>
              <pre className="whitespace-pre-wrap break-words rounded-lg bg-slate-50 p-3.5 font-mono text-xs leading-relaxed text-[#0F172A]">
                {renderHighlightedOriginal(submittedPrompt, result.detections)}
              </pre>
            </div>

            <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
              <div className="mb-2.5 flex items-center justify-between border-b border-slate-100 pb-2">
                <span className="inline-flex items-center gap-1.5 text-xs font-bold uppercase tracking-wider text-[#2563EB]">
                  <Shield className="h-4 w-4" />
                  Sanitized / Redacted Payload
                </span>
                <span className="text-[11px] font-medium text-slate-500">
                  {result.action === "BLOCK"
                    ? "Blocked — 0 bytes sent to LLM"
                    : result.action === "STEP_UP_APPROVAL"
                    ? "Held for Admin Approval"
                    : "Safe prompt forwarded"}
                </span>
              </div>
              <pre className="whitespace-pre-wrap break-words rounded-lg bg-slate-50 p-3.5 font-mono text-xs leading-relaxed text-[#0F172A]">
                {result.action === "BLOCK" ? (
                  <span className="font-semibold text-red-700">
                    [TRANSMISSION TERMINATED BY AEGISGATE FIREWALL]{"\n\n"}
                    {renderHighlightedRedacted(result.redacted_prompt)}
                  </span>
                ) : (
                  renderHighlightedRedacted(result.redacted_prompt)
                )}
              </pre>
            </div>
          </section>

          {/* Safe AI Response Card */}
          <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
            <div className="mb-2.5 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Bot className="h-4 w-4 text-[#2563EB]" />
                <h3 className="text-sm font-bold text-[#0F172A]">Safe AI Response</h3>
              </div>
              <span className="rounded-md border border-slate-200 bg-slate-50 px-2 py-0.5 text-[11px] font-medium text-slate-600">
                Engine: {result.ai_mode}
              </span>
            </div>
            <div className="whitespace-pre-wrap rounded-lg border border-slate-200 bg-slate-50 p-4 text-sm leading-relaxed text-[#0F172A]">
              {result.ai_response}
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
