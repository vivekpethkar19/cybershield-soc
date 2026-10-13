
"use client";
import { apiFetch } from "@/lib/api";
import { useEffect, useState } from "react";
import Link from "next/link";

const API_BASE =
  process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8000";

type AnalyticsData = {
  alerts: {
    total_alerts: number;
    severity: Record<string, number>;
    status: Record<string, number>;
    high_risk_alerts: number;
    mitre_mapped_alerts: number;
    average_risk_score: number;
  };
  detection: {
    total_events: number;
    event_types: Record<string, number>;
    event_severity: Record<string, number>;
    detected_threats: number;
    detection_rate_percent: number;
    high_risk_detections: number;
    critical_detections: number;
    detection_sources: Record<string, number>;
  };
};

const panel: React.CSSProperties = {
  background: "#111f27",
  border: "1px solid #263b46",
  borderRadius: 14,
  padding: 20,
};

function Stat({
  label,
  value,
  note,
}: {
  label: string;
  value: string | number;
  note?: string;
}) {
  return (
    <div style={panel}>
      <div style={{ color: "#9eb2bd", fontSize: 13 }}>{label}</div>
      <div style={{ fontSize: 30, fontWeight: 700, margin: "12px 0" }}>
        {value}
      </div>
      {note && (
        <div style={{ color: "#8ba3af", fontSize: 12 }}>{note}</div>
      )}
    </div>
  );
}

function Bars({
  title,
  data,
}: {
  title: string;
  data: Record<string, number>;
}) {
  const entries = Object.entries(data);
  const max = Math.max(1, ...entries.map(([, value]) => value));

  return (
    <section style={panel}>
      <h2 style={{ fontSize: 17, marginTop: 0, marginBottom: 22 }}>
        {title}
      </h2>
      {entries.length === 0 ? (
        <p style={{ color: "#9eb2bd" }}>No data available.</p>
      ) : (
        entries.map(([label, value]) => (
          <div key={label} style={{ marginBottom: 17 }}>
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                gap: 12,
                fontSize: 13,
                marginBottom: 7,
              }}
            >
              <span style={{ color: "#c4d4dc" }}>
                {label.replaceAll("_", " ")}
              </span>
              <strong>{value}</strong>
            </div>
            <div
              style={{
                height: 8,
                background: "#263b46",
                borderRadius: 20,
                overflow: "hidden",
              }}
            >
              <div
                style={{
                  height: "100%",
                  width: `${(value / max) * 100}%`,
                  background: "#32c6d6",
                  borderRadius: 20,
                }}
              />
            </div>
          </div>
        ))
      )}
    </section>
  );
}

export default function AnalyticsPage() {
  const [data, setData] = useState<AnalyticsData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");


async function loadAnalytics() {
  setLoading(true);
  setError("");

  try {
    const [alertsJson, detectionJson] = await Promise.all([
      apiFetch<{
        message: string;
        alerts: AnalyticsData["alerts"];
      }>("/analytics/alerts"),

      apiFetch<{
        message: string;
        detection: AnalyticsData["detection"];
      }>("/analytics/detection"),
    ]);

    setData({
      alerts: alertsJson.alerts,
      detection: detectionJson.detection,
    });
  } catch (err) {
    setError(
      err instanceof Error
        ? err.message
        : "Unable to load analytics."
    );
  } finally {
    setLoading(false);
  }
}

  useEffect(() => {
    void loadAnalytics();
  }, []);

  return (
    <main
      style={{
        minHeight: "100vh",
        background: "#0b151a",
        color: "#e5eff2",
        padding: "32px",
        fontFamily: "Arial, sans-serif",
      }}
    >
      <header
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          gap: 16,
          flexWrap: "wrap",
          marginBottom: 28,
        }}
      >
        <div>
          <div
            style={{
              color: "#32c6d6",
              fontSize: 12,
              letterSpacing: 2,
              marginBottom: 8,
            }}
          >
            CYBERSHIELD SOC / SECURITY INTELLIGENCE
          </div>
          <h1 style={{ fontSize: 30, margin: "0 0 8px" }}>
            SOC Analytics
          </h1>
          <p style={{ color: "#9eb2bd", margin: 0 }}>
            Threat detection, alert severity and security event statistics.
          </p>
        </div>

        <button
          onClick={() => void loadAnalytics()}
          style={{
            padding: "11px 16px",
            background: "#163b47",
            color: "#b8f5fb",
            border: "1px solid #286071",
            borderRadius: 8,
            cursor: "pointer",
          }}
        >
          Refresh data
        </button>
      </header>

      <div style={{ marginBottom: 24 }}>
        <Link href="/" style={{ color: "#76d6ed", textDecoration: "none" }}>
          ← Back to dashboard
        </Link>
      </div>

      {loading && <p style={{ color: "#9eb2bd" }}>Loading security analytics…</p>}

      {error && (
        <div
          role="alert"
          style={{
            ...panel,
            borderColor: "#9a4545",
            color: "#ffaaaa",
            marginBottom: 24,
          }}
        >
          {error}
          <p style={{ fontSize: 13, color: "#c4d4dc" }}>
            If authentication is required, use your existing authenticated API
            helper instead of plain fetch.
          </p>
          <button onClick={() => void loadAnalytics()}>Try again</button>
        </div>
      )}

      {data && (
        <>
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(175px, 1fr))",
              gap: 16,
              marginBottom: 22,
            }}
          >
            <Stat
              label="Security Events"
              value={data.detection.total_events}
              note="Events recorded"
            />
            <Stat
              label="Detected Threats"
              value={data.detection.detected_threats}
              note={`${data.detection.detection_rate_percent}% detection rate`}
            />
            <Stat
              label="Total Alerts"
              value={data.alerts.total_alerts}
              note={`${data.alerts.high_risk_alerts} high-risk alerts`}
            />
            <Stat
              label="Average Risk Score"
              value={data.alerts.average_risk_score.toFixed(2)}
              note="Out of 100"
            />
            <Stat
              label="MITRE-Mapped Alerts"
              value={data.alerts.mitre_mapped_alerts}
              note="Alerts with ATT&CK mapping"
            />
            <Stat
              label="Critical Detections"
              value={data.detection.critical_detections}
              note={`${data.detection.high_risk_detections} high-risk detections`}
            />
          </div>

          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(280px, 1fr))",
              gap: 18,
              marginBottom: 18,
            }}
          >
            <Bars title="Alert Severity" data={data.alerts.severity} />
            <Bars title="Alert Status" data={data.alerts.status} />
            <Bars
              title="Security Event Severity"
              data={data.detection.event_severity}
            />
            <Bars
              title="Security Event Types"
              data={data.detection.event_types}
            />
            <Bars
              title="Detection Sources"
              data={data.detection.detection_sources}
            />
          </div>

          <footer style={{ color: "#718994", fontSize: 12 }}>
            CyberShield SOC · Analytics powered by your FastAPI backend
          </footer>
        </>
      )}
    </main>
  );
}
