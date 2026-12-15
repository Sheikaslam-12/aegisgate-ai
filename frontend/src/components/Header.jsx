import React from "react";
import { Lock, Shield, Terminal, UserCheck, Users } from "lucide-react";

const TABS = [
  { id: "workspace", label: "Safe AI Workspace", icon: Terminal },
  { id: "admin", label: "Admin Step-Up Queue", icon: UserCheck },
  { id: "ledger", label: "Cryptographic Audit Ledger", icon: Lock },
];

export function Header({
  activeTab,
  setActiveTab,
  role,
  setRole,
  pendingCount,
  health,
}) {
  return (
    <header className="sticky top-0 z-30 border-b border-slate-200 bg-white/95 backdrop-blur">
      <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="flex flex-col gap-3 py-3.5 md:flex-row md:items-center md:justify-between">
          {/* Brand Title */}
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-[#0F172A] text-white shadow-sm">
              <Shield className="h-5 w-5 text-[#60A5FA]" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-lg font-bold tracking-tight text-[#0F172A]">
                  AegisGate AI
                </h1>
                <span className="rounded-md border border-blue-200 bg-blue-50 px-2 py-0.5 text-[11px] font-semibold text-[#2563EB]">
                  Track 4 · GRC
                </span>
              </div>
              <p className="text-xs text-slate-500">
                Real-Time Shadow-AI Firewall & Cryptographic Compliance Evidence Engine
              </p>
            </div>
          </div>

          {/* Right Controls: Engine Mode + Role Switcher */}
          <div className="flex flex-wrap items-center gap-3">
            <div className="hidden items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs text-slate-600 sm:flex">
              <span className="h-2 w-2 rounded-full bg-emerald-500" />
              <span className="font-medium text-slate-700">
                {health?.gemini_configured ? "Gemini Hybrid" : "Local Deterministic"}
              </span>
              <span className="text-slate-300">|</span>
              <a
                href="/docs"
                target="_blank"
                rel="noreferrer"
                className="font-medium text-[#2563EB] hover:underline"
              >
                API Docs
              </a>
            </div>

            {/* RBAC Role Toggle */}
            <div
              className="inline-flex items-center rounded-lg border border-slate-200 bg-slate-100 p-0.5"
              role="group"
              aria-label="RBAC Role Switcher"
            >
              <button
                type="button"
                onClick={() => setRole("employee")}
                className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold transition ${
                  role === "employee"
                    ? "bg-white text-[#0F172A] shadow-sm"
                    : "text-slate-600 hover:text-slate-900"
                }`}
              >
                <Users className="h-3.5 w-3.5" />
                Employee
              </button>
              <button
                type="button"
                onClick={() => setRole("compliance_admin")}
                className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold transition ${
                  role === "compliance_admin"
                    ? "bg-[#2563EB] text-white shadow-sm"
                    : "text-slate-600 hover:text-slate-900"
                }`}
              >
                <UserCheck className="h-3.5 w-3.5" />
                Compliance Admin
              </button>
            </div>
          </div>
        </div>

        {/* 3-Tab Navigation */}
        <nav className="-mb-px flex space-x-2 overflow-x-auto" aria-label="Dashboard Tabs">
          {TABS.map((tab) => {
            const Icon = tab.icon;
            const isActive = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`inline-flex items-center gap-2 whitespace-nowrap border-b-2 px-4 py-2.5 text-sm font-semibold transition ${
                  isActive
                    ? "border-[#2563EB] text-[#2563EB]"
                    : "border-transparent text-slate-600 hover:border-slate-300 hover:text-[#0F172A]"
                }`}
              >
                <Icon className="h-4 w-4" />
                <span>{tab.label}</span>
                {tab.id === "admin" && pendingCount > 0 && (
                  <span className="rounded-full bg-amber-100 px-2 py-0.5 text-[11px] font-bold text-amber-800">
                    {pendingCount}
                  </span>
                )}
              </button>
            );
          })}
        </nav>
      </div>
    </header>
  );
}
