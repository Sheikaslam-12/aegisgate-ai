const API_BASE = "/api";

async function apiRequest(path, options = {}) {
  const response = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(options.headers || {}),
    },
  });

  if (!response.ok) {
    let detail = `Request failed (${response.status})`;
    try {
      const errBody = await response.json();
      if (errBody?.detail) {
        detail = typeof errBody.detail === "string" ? errBody.detail : JSON.stringify(errBody.detail);
      }
    } catch {
      // Ignore parse failure
    }
    const error = new Error(detail);
    error.status = response.status;
    throw error;
  }

  return response.json();
}

export const api = {
  getHealth: () => apiRequest("/health"),
  getPolicies: () => apiRequest("/policies"),
  getPresets: () => apiRequest("/presets"),
  analyzePrompt: (payload) =>
    apiRequest("/analyze", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getPendingCount: () => apiRequest("/admin/step-up/count"),
  getStepUpQueue: (role, status = "") => {
    const query = status ? `?status=${encodeURIComponent(status)}` : "";
    return apiRequest(`/admin/step-up${query}`, {
      headers: { "X-User-Role": role },
    });
  },
  decideStepUp: (requestId, decision, comment, role) =>
    apiRequest(`/admin/step-up/${encodeURIComponent(requestId)}/decide`, {
      method: "POST",
      headers: { "X-User-Role": role },
      body: JSON.stringify({
        decision,
        comment,
        reviewer_id: role === "compliance_admin" ? "admin-dpo-01" : "emp-1042",
      }),
    }),
  getAuditReceipts: (limit = 100, policy = "", action = "") => {
    const params = new URLSearchParams({ limit: String(limit) });
    if (policy) params.set("policy", policy);
    if (action) params.set("action", action);
    return apiRequest(`/audit/receipts?${params.toString()}`);
  },
  verifyAuditChain: () => apiRequest("/audit/verify"),
  simulateTamper: () => apiRequest("/audit/tamper-demo", { method: "POST" }),
  resetDemoData: () => apiRequest("/audit/reset", { method: "POST" }),
  exportCsvUrl: () => `${API_BASE}/audit/export`,
};
