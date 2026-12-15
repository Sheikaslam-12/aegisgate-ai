import React, { useCallback, useEffect, useState } from "react";
import { api } from "./api/client";
import { AdminQueueTab } from "./components/AdminQueueTab";
import { AuditLedgerTab } from "./components/AuditLedgerTab";
import { Header } from "./components/Header";
import { SafeWorkspaceTab } from "./components/SafeWorkspaceTab";

export function App() {
  const [activeTab, setActiveTab] = useState("workspace");
  const [role, setRole] = useState("employee");
  const [health, setHealth] = useState(null);
  const [policies, setPolicies] = useState([]);
  const [presets, setPresets] = useState([]);
  const [pendingCount, setPendingCount] = useState(0);
  const [ledgerRefreshSignal, setLedgerRefreshSignal] = useState(0);

  const refreshMetadata = useCallback(async () => {
    try {
      const [healthData, countData] = await Promise.all([
        api.getHealth(),
        api.getPendingCount(),
      ]);
      setHealth(healthData);
      setPendingCount(countData.pending_count || 0);
    } catch {
      // Transient health check errors are ignored while backend boots
    }
  }, []);

  useEffect(() => {
    async function bootstrap() {
      try {
        const [healthData, policiesData, presetsData, countData] =
          await Promise.all([
            api.getHealth(),
            api.getPolicies(),
            api.getPresets(),
            api.getPendingCount(),
          ]);
        setHealth(healthData);
        setPolicies(policiesData.policies || []);
        setPresets(presetsData.presets || []);
        setPendingCount(countData.pending_count || 0);
      } catch {
        // Handled cleanly in components if backend unavailable
      }
    }
    bootstrap();
  }, []);

  const handleDataChanged = useCallback(() => {
    refreshMetadata();
    setLedgerRefreshSignal((n) => n + 1);
  }, [refreshMetadata]);

  return (
    <div className="min-h-screen bg-[#F8FAFC] text-[#0F172A]">
      <Header
        activeTab={activeTab}
        setActiveTab={setActiveTab}
        role={role}
        setRole={setRole}
        pendingCount={pendingCount}
        health={health}
      />

      <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6 lg:px-8">
        {activeTab === "workspace" && (
          <SafeWorkspaceTab
            role={role}
            policies={policies}
            presets={presets}
            onAnalysisComplete={handleDataChanged}
            onOpenAdminQueue={() => setActiveTab("admin")}
          />
        )}

        {activeTab === "admin" && (
          <AdminQueueTab
            role={role}
            onSwitchToAdmin={() => setRole("compliance_admin")}
            onQueueUpdated={handleDataChanged}
          />
        )}

        {activeTab === "ledger" && (
          <AuditLedgerTab
            refreshSignal={ledgerRefreshSignal}
            onLedgerMutated={refreshMetadata}
          />
        )}
      </main>
    </div>
  );
}

export default App;
