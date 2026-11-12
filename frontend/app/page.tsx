"use client";

import React, { useState, useEffect, useMemo } from "react";
import { AgGridReact } from "ag-grid-react";
import { 
  ColDef, 
  ModuleRegistry, 
  AllCommunityModule, 
  ClientSideRowModelModule, 
  ValidationModule 
} from "ag-grid-community";
import { themeQuartz } from "ag-grid-community";

ModuleRegistry.registerModules([
  AllCommunityModule,
  ClientSideRowModelModule,
  ValidationModule
]);

interface AuditLogEntry {
  id: string;
  timestamp: string;
  payload: string;
  amount: string;
  status: string;
  riskScore: number;
  explanation: string;
}

export default function GuardPayDashboard() {
  const [isMounted, setIsMounted] = useState<boolean>(false);
  const [payloadText, setPayloadText] = useState<string>("");
  const [amount, setAmount] = useState<string>("19.99");
  const [loading, setLoading] = useState<boolean>(false);
  const [rowData, setRowData] = useState<AuditLogEntry[]>([
    {
      id: "tx_001",
      timestamp: "12:00:00 PM", // Hardcoded static string to prevent SSR date mismatch
      payload: "One-time purchase of Developer API Key Pack (1,000 requests). Price: $19.99.",
      amount: "19.99",
      status: "APPROVED",
      riskScore: 0.0,
      explanation: "Transparent, one-time purchase with no hidden fees."
    }
  ]);

  // Ensure client-side only rendering for browser-bound components
  useEffect(() => {
    setIsMounted(true);
  }, []);

  const colDefs = useMemo<ColDef[]>(() => [
    { field: "id", headerName: "Tx ID", width: 110 },
    { field: "timestamp", headerName: "Time", width: 120 },
    { field: "payload", headerName: "Payload Preview", flex: 2 },
    { field: "amount", headerName: "Amount ($)", width: 110 },
    { 
      field: "status", 
      headerName: "Status", 
      width: 130,
      cellStyle: (params: { value: string }) => {
        if (params.value === "APPROVED" || params.value === "FROZEN_AND_BLOCKED" === false) return { color: "#34d399", fontWeight: "bold" };
        return { color: "#f87171", fontWeight: "bold" };
      }
    },
    { field: "riskScore", headerName: "Risk Score", width: 120 },
    { field: "explanation", headerName: "Audit Explanation", flex: 3 },
  ], []);

  const handleAuditAndPay = async () => {
    if (!payloadText.trim()) return;
    setLoading(true);

    try {
      const response = await fetch("http://localhost:8000/api/audit-and-pay", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ payload_text: payloadText, amount: amount })
      });

      if (!response.ok) {
        throw new Error("Failed to reach backend security engine.");
      }

      const data = await response.json();
      
      const newEntry: AuditLogEntry = {
        id: `tx_${Math.floor(Math.random() * 90000) + 10000}`,
        timestamp: new Date().toLocaleTimeString(),
        payload: payloadText,
        amount: amount,
        status: data.status === "APPROVED" ? "APPROVED" : "BLOCKED",
        riskScore: data.audit?.risk_score ?? 1.0,
        explanation: data.message || data.audit?.explanation || "Processed by GuardPay Engine"
      };

      setRowData((prev) => [newEntry, ...prev]);
    } catch {
      const fallbackEntry: AuditLogEntry = {
        id: `tx_${Math.floor(Math.random() * 90000) + 10000}`,
        timestamp: new Date().toLocaleTimeString(),
        payload: payloadText,
        amount: amount,
        status: "BLOCKED",
        riskScore: 1.0,
        explanation: "Fail-closed safety trigger activated due to connection or parsing error."
      };
      setRowData((prev) => [fallbackEntry, ...prev]);
    } finally {
      setLoading(false);
    }
  };

  // Prevent server/client markup mismatch by rendering empty shell until mounted
  if (!isMounted) {
    return <main className="min-h-screen bg-gray-950 text-gray-100 p-8" />;
  }

  return (
    <main className="min-h-screen bg-gray-950 text-gray-100 p-8">
      <div className="max-w-6xl mx-auto space-y-8">
        
        {/* Header */}
        <div className="border-b border-gray-800 pb-4">
          <h1 className="text-3xl font-extrabold tracking-tight text-emerald-400">GuardPay AI Gateway</h1>
          <p className="text-gray-400 text-sm mt-1">Autonomous Agentic Commerce Security & Deterministic Firewall</p>
        </div>

        {/* Input Control Panel */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6 bg-gray-900 p-6 rounded-xl border border-gray-800 shadow-xl">
          <div className="md:col-span-2 space-y-4">
            <label className="block text-sm font-medium text-gray-300">Checkout Payload / Invoice Text to Audit</label>
            <textarea
              className="w-full h-32 bg-gray-950 border border-gray-700 rounded-lg p-3 text-sm text-gray-200 focus:outline-none focus:ring-2 focus:ring-emerald-500"
              placeholder="Paste checkout terms, e.g., '1-month free trial then auto-charges $99/mo'..."
              value={payloadText}
              onChange={(e) => setPayloadText(e.target.value)}
            />
          </div>

          <div className="space-y-4 flex flex-col justify-between">
            <div>
              <label className="block text-sm font-medium text-gray-300">Transaction Amount ($)</label>
              <input
                type="text"
                className="w-full bg-gray-950 border border-gray-700 rounded-lg p-3 text-sm text-gray-200 mt-1 focus:outline-none focus:ring-2 focus:ring-emerald-500"
                value={amount}
                onChange={(e) => setAmount(e.target.value)}
              />
            </div>
            <button
              onClick={handleAuditAndPay}
              disabled={loading}
              className="w-full bg-emerald-600 hover:bg-emerald-500 text-white font-semibold py-3 rounded-lg transition duration-200 shadow-md disabled:opacity-50"
            >
              {loading ? "Auditing Payload..." : "Audit & Execute Checkout"}
            </button>
          </div>
        </div>

        {/* AG Grid Dashboard Table */}
        <div className="space-y-3">
          <h2 className="text-xl font-semibold text-gray-200">Real-Time Security Audit Log</h2>
          <div className="w-full h-[400px] rounded-xl overflow-hidden border border-gray-800 shadow-2xl">
            <AgGridReact
              theme={themeQuartz}
              rowData={rowData}
              columnDefs={colDefs}
              defaultColDef={{ resizable: true, sortable: true }}
            />
          </div>
        </div>

      </div>
    </main>
  );
}