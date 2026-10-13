"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { apiFetch } from "@/lib/api";

type Alert = {
  id: string;
  title?: string;
  name?: string;
  severity?: string;
  status?: string;
  description?: string;
  created_at?: string;
};

type AlertsResponse = {
  count: number;
  alerts: Alert[];
};

export default function AlertsPage() {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;

    apiFetch<AlertsResponse>("/alerts?limit=100")
      .then((data) => {
        if (active) setAlerts(data.alerts ?? []);
      })
      .catch((err: unknown) => {
        if (active) {
          setError(err instanceof Error ? err.message : "Unable to load alerts.");
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, []);

  return (
    <main style={{ padding: 28, color: "#d8eeee", background: "#061115", minHeight: "100vh" }}>
      <Link href="/" style={{ color: "#5eead4" }}>← Command Center</Link>
      <h1 style={{ marginTop: 24 }}>Security Alerts</h1>
      <p style={{ color: "#8ba6aa" }}>Investigate security alerts recorded in CyberShield SOC.</p>

      {loading && <p>Loading alerts…</p>}
      {error && <p role="alert" style={{ color: "#fb7185" }}>{error}</p>}
      {!loading && !error && alerts.length === 0 && <p>No alerts found.</p>}

      <section style={{ display: "grid", gap: 12, marginTop: 24 }}>
        {alerts.map((alert) => (
          <article key={alert.id} style={{ padding: 16, border: "1px solid #20464e", borderRadius: 8, background: "#08181d" }}>
            <div style={{ display: "flex", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
              <strong>{alert.title || alert.name || "Security alert"}</strong>
              <span>{alert.severity || "Unspecified severity"}</span>
            </div>
            <p style={{ color: "#8ba6aa" }}>{alert.description || "No description available."}</p>
            <small style={{ color: "#66858a" }}>
              Status: {alert.status || "Unknown"} · {alert.created_at ? new Date(alert.created_at).toLocaleString() : "Time unavailable"}
            </small>
            <p style={{ overflowWrap: "anywhere", fontSize: 12, color: "#66858a" }}>ID: {alert.id}</p>
            <button
              type="button"
              onClick={() => window.location.assign(`/copilot?type=alert&id=${encodeURIComponent(alert.id)}`)}
              style={{ padding: "9px 12px", background: "#0d3339", color: "#b7eeeb", border: "1px solid #267177", borderRadius: 6, cursor: "pointer" }}
            >
              Investigate with AI Copilot
            </button>
          </article>
        ))}
      </section>
    </main>
  );
}
