"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { apiFetch } from "@/lib/api";

type Incident = {
  id: string;
  title?: string;
  name?: string;
  severity?: string;
  status?: string;
  description?: string;
  created_at?: string;
};

type IncidentsResponse = {
  count: number;
  incidents: Incident[];
};

export default function IncidentsPage() {
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;

    apiFetch<IncidentsResponse>("/incidents?limit=100")
      .then((data) => {
        if (active) setIncidents(data.incidents ?? []);
      })
      .catch((err: unknown) => {
        if (active) {
          setError(err instanceof Error ? err.message : "Unable to load incidents.");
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
      <h1 style={{ marginTop: 24 }}>Security Incidents</h1>
      <p style={{ color: "#8ba6aa" }}>Review and investigate recorded security incidents.</p>

      {loading && <p>Loading incidents…</p>}
      {error && <p role="alert" style={{ color: "#fb7185" }}>{error}</p>}
      {!loading && !error && incidents.length === 0 && <p>No incidents found.</p>}

      <section style={{ display: "grid", gap: 12, marginTop: 24 }}>
        {incidents.map((incident) => (
          <article key={incident.id} style={{ padding: 16, border: "1px solid #20464e", borderRadius: 8, background: "#08181d" }}>
            <div style={{ display: "flex", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
              <strong>{incident.title || incident.name || "Security incident"}</strong>
              <span>{incident.severity || "Unspecified severity"}</span>
            </div>
            <p style={{ color: "#8ba6aa" }}>{incident.description || "No description available."}</p>
            <small style={{ color: "#66858a" }}>
              Status: {incident.status || "Unknown"} · {incident.created_at ? new Date(incident.created_at).toLocaleString() : "Time unavailable"}
            </small>
            <p style={{ overflowWrap: "anywhere", fontSize: 12, color: "#66858a" }}>ID: {incident.id}</p>
            <button
              type="button"
              onClick={() => window.location.assign(`/copilot?type=incident&id=${encodeURIComponent(incident.id)}`)}
              style={{ padding: "9px 12px", background: "#0d3339", color: "#b7eeeb", border: "1px solid #267177", borderRadius: 6, cursor: "pointer" }}
            >
              Analyze with AI Copilot
            </button>
          </article>
        ))}
      </section>
    </main>
  );
}
