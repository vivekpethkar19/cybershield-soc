
"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import {
  Activity,
  AlertTriangle,
  ArrowDownToLine,
  ArrowLeft,
  BarChart3,
  CalendarDays,
  CheckCircle2,
  Clock3,
  FileText,
  RefreshCw,
  ShieldCheck,
  ShieldAlert,
  TrendingUp,
} from "lucide-react";
import { apiFetch } from "@/lib/api";

type SecurityEvent = {
  id?: string;
  event_type?: string;
  event_name?: string;
  severity?: string;
  source_ip?: string;
  source?: string;
  description?: string;
  message?: string;
  created_at?: string;
  risk_score?: number;
  status?: string;
};


type DashboardData = {
  overview?: {
    total_security_events?: number;
    total_alerts?: number;
    active_alerts?: number;
    total_incidents?: number;
    active_incidents?: number;
    total_vulnerabilities?: number;
    open_vulnerabilities?: number;
    total_phishing_scans?: number;
    high_risk_items?: number;
    critical_risk_items?: number;
  };
  alerts?: {
    total_alerts?: number;
    high_risk_alerts?: number;
  };
  incidents?: {
    total_incidents?: number;
    active_incidents?: number;
    resolved_incidents?: number;
  };
  vulnerabilities?: {
    total_findings?: number;
    status?: {
      open?: number;
      accepted?: number;
      remediated?: number;
    };
  };
  phishing?: {
    total_scans?: number;
  };
  [key: string]: unknown;
};

type DashboardResponse = {
  dashboard?: DashboardData;
  message?: string;
};

const styles = {
  page: {
    minHeight: "100vh",
    background: "#03090c",
    color: "#e8f4f5",
    fontFamily: "Arial, Helvetica, sans-serif",
    padding: "28px",
  } as React.CSSProperties,
  muted: { color: "#789096" } as React.CSSProperties,
  panel: {
    background: "linear-gradient(145deg, #09171c, #061116)",
    border: "1px solid #173039",
    borderRadius: 16,
    padding: 22,
  } as React.CSSProperties,
  button: {
    display: "inline-flex",
    alignItems: "center",
    justifyContent: "center",
    gap: 8,
    padding: "11px 15px",
    border: "1px solid #24434b",
    borderRadius: 9,
    background: "#0b1d22",
    color: "#dffafa",
    fontWeight: 700,
    cursor: "pointer",
  } as React.CSSProperties,
};

function numberValue(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (value && typeof value === "object" && "total" in value) {
    const total = (value as { total?: unknown }).total;
    if (typeof total === "number") return total;
  }
  return null;
}

function metric(
  dashboard: DashboardData | null,
  keys: string[],
  nestedKey?: string
): number | null {
  if (!dashboard) return null;

  for (const key of keys) {
    const value = dashboard[key];

    if (typeof value === "number" && Number.isFinite(value)) {
      return value;
    }

    if (
      nestedKey &&
      value &&
      typeof value === "object" &&
      nestedKey in value
    ) {
      const nested = (value as Record<string, unknown>)[nestedKey];
      if (typeof nested === "number") return nested;
    }

    const total = numberValue(value);
    if (total !== null) return total;
  }

  return null;
}

function displayNumber(value: number | null) {
  return value === null ? "—" : value.toLocaleString();
}

function severityColor(severity?: string) {
  const value = (severity ?? "").toLowerCase();

  if (value.includes("critical")) return "#ff6474";
  if (value.includes("high")) return "#ff9b70";
  if (value.includes("medium")) return "#ffc45c";
  if (value.includes("low")) return "#42e6a4";

  return "#8fa8ad";
}

function formatDate(value?: string) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime())
    ? value
    : date.toLocaleString();
}

export default function ReportsPage() {
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [dashboard, setDashboard] = useState<DashboardData | null>(null);
  const [days, setDays] = useState(30);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);

  const loadReports = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      const [eventResult, dashboardResult] = await Promise.all([
        apiFetch<SecurityEvent[] | { events?: SecurityEvent[]; items?: SecurityEvent[] }>(
          "/events?limit=100"
        ),
        apiFetch<DashboardResponse>("/analytics/soc-dashboard"),
      ]);

      const eventList = Array.isArray(eventResult)
        ? eventResult
        : eventResult.events ?? eventResult.items ?? [];

      const dashboardData =
        dashboardResult.dashboard ??
        (dashboardResult as unknown as DashboardData);

      setEvents(eventList);
      setDashboard(dashboardData);
      setLastUpdated(new Date());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to load reports.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadReports();
  }, [loadReports]);

  const filteredEvents = useMemo(() => {
    const cutoff = Date.now() - days * 24 * 60 * 60 * 1000;

    return events.filter((event) => {
      if (!event.created_at) return true;
      const timestamp = new Date(event.created_at).getTime();
      return Number.isNaN(timestamp) || timestamp >= cutoff;
    });
  }, [events, days]);

  const summary = useMemo(() => {
    const counts = { critical: 0, high: 0, medium: 0, low: 0 };

    filteredEvents.forEach((event) => {
      const severity = (event.severity ?? "").toLowerCase();

      if (severity.includes("critical")) counts.critical += 1;
      else if (severity.includes("high")) counts.high += 1;
      else if (severity.includes("medium")) counts.medium += 1;
      else if (severity.includes("low")) counts.low += 1;
    });

    return counts;
  }, [filteredEvents]);

  function exportCsv() {
    const columns = [
      "id",
      "event_type",
      "event_name",
      "severity",
      "source_ip",
      "source",
      "description",
      "message",
      "risk_score",
      "status",
      "created_at",
    ] as const;

    const escapeCsv = (value: unknown) => {
      const text = value == null ? "" : String(value);
      return `"${text.replace(/"/g, '""')}"`;
    };

    const csv = [
      columns.join(","),
      ...filteredEvents.map((event) =>
        columns.map((column) => escapeCsv(event[column])).join(",")
      ),
    ].join("\r\n");

    const blob = new Blob(["\uFEFF", csv], {
      type: "text/csv;charset=utf-8;",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");

    link.href = url;
    link.download = `cybershield-soc-report-${days}d-${new Date()
      .toISOString()
      .slice(0, 10)}.csv`;

    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }


const cards = [
  {
    label: "Security Events",
    value: metric(dashboard, ["overview"], "total_security_events"),
    note: `Last ${days} days`,
    icon: Activity,
    color: "#2de7df",
  },
  {
    label: "Total Alerts",
    value: metric(dashboard, ["overview"], "total_alerts"),
    note: `${displayNumber(metric(dashboard, ["overview"], "active_alerts"))} active alerts`,
    icon: ShieldAlert,
    color: "#ff9b70",
  },
  {
    label: "Incidents",
    value: metric(dashboard, ["overview"], "total_incidents"),
    note: `${displayNumber(metric(dashboard, ["overview"], "active_incidents"))} active incidents`,
    icon: AlertTriangle,
    color: "#ffc45c",
  },
  {
    label: "Vulnerabilities",
    value: metric(dashboard, ["overview"], "total_vulnerabilities"),
    note: `${displayNumber(metric(dashboard, ["overview"], "open_vulnerabilities"))} open findings`,
    icon: ShieldCheck,
    color: "#42e6a4",
  },
];



  return (
    <main style={styles.page}>
      <style jsx global>{`
        * {
          box-sizing: border-box;
        }

        body {
          margin: 0;
          background: #03090c;
        }

        .report-wrap {
          max-width: 1500px;
          margin: 0 auto;
        }

        .report-top {
          display: flex;
          justify-content: space-between;
          align-items: center;
          flex-wrap: wrap;
          gap: 18px;
          margin-bottom: 30px;
        }

        .report-actions {
          display: flex;
          gap: 10px;
          flex-wrap: wrap;
        }

        .report-metrics {
          display: grid;
          grid-template-columns: repeat(4, minmax(0, 1fr));
          gap: 16px;
          margin: 24px 0;
        }

        .report-metric {
          position: relative;
          overflow: hidden;
          background: linear-gradient(145deg, #0b1a1f, #061116);
          border: 1px solid #173039;
          border-radius: 15px;
          padding: 20px;
        }

        .report-metric:after {
          content: "";
          position: absolute;
          width: 100px;
          height: 100px;
          right: -45px;
          top: -45px;
          border-radius: 50%;
          background: var(--glow);
          opacity: 0.08;
          filter: blur(18px);
        }

        .report-metric-label {
          color: #91a9ad;
          font-size: 12px;
          text-transform: uppercase;
          letter-spacing: 1.2px;
        }

        .report-metric-value {
          margin: 17px 0 8px;
          font-size: clamp(27px, 3vw, 36px);
          font-weight: 800;
          letter-spacing: -1px;
        }

        .report-panel-title {
          margin: 0;
          font-size: 16px;
          font-weight: 750;
        }

        .report-table-wrap {
          width: 100%;
          overflow-x: auto;
        }

        .report-table {
          width: 100%;
          border-collapse: collapse;
          min-width: 850px;
          text-align: left;
        }

        .report-table th {
          color: #789096;
          font-size: 11px;
          letter-spacing: 1px;
          text-transform: uppercase;
          font-weight: 700;
          padding: 14px 12px;
          border-bottom: 1px solid #173039;
        }

        .report-table td {
          padding: 15px 12px;
          border-bottom: 1px solid #10272d;
          font-size: 13px;
          vertical-align: top;
        }

        .report-table tbody tr:hover {
          background: #0c1b20;
        }

        .report-select {
          background: #071216;
          color: #e8f4f5;
          border: 1px solid #24434b;
          border-radius: 8px;
          padding: 10px 12px;
          outline: none;
        }

        .report-severity {
          display: inline-flex;
          align-items: center;
          gap: 7px;
          border: 1px solid currentColor;
          border-radius: 999px;
          padding: 5px 9px;
          font-size: 11px;
          font-weight: 750;
          white-space: nowrap;
        }

        .report-dot {
          width: 6px;
          height: 6px;
          border-radius: 50%;
          background: currentColor;
        }

        .report-severity-grid {
          display: grid;
          grid-template-columns: repeat(4, minmax(0, 1fr));
          gap: 12px;
          margin-top: 18px;
        }

        .report-severity-box {
          border: 1px solid #173039;
          background: #061116;
          border-radius: 11px;
          padding: 14px;
        }

        @media (max-width: 900px) {
          .report-metrics {
            grid-template-columns: repeat(2, minmax(0, 1fr));
          }
        }

        @media (max-width: 560px) {
          .report-metrics,
          .report-severity-grid {
            grid-template-columns: 1fr 1fr;
          }

          .report-page {
            padding: 18px !important;
          }
        }
      `}</style>

      <div className="report-wrap report-page">
        <div className="report-top">
          <div>
            <Link
              href="/"
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: 7,
                color: "#70dce0",
                textDecoration: "none",
                fontSize: 13,
                marginBottom: 22,
              }}
            >
              <ArrowLeft size={15} /> Back to Command Center
            </Link>

            <div
              style={{
                display: "flex",
                alignItems: "center",
                gap: 8,
                color: "#2de7df",
                fontSize: 11,
                fontWeight: 800,
                letterSpacing: 2,
                marginBottom: 12,
              }}
            >
              <FileText size={15} /> CYBERSHIELD SOC / REPORTING CENTER
            </div>

            <h1
              style={{
                margin: 0,
                fontSize: "clamp(28px, 4vw, 38px)",
                letterSpacing: "-1.2px",
              }}
            >
              Security Reports
            </h1>

            <p style={{ ...styles.muted, margin: "10px 0 0", lineHeight: 1.6 }}>
              Security telemetry, severity distribution, and exportable event
              records.
            </p>
          </div>

          <div className="report-actions">
            <button
              type="button"
              onClick={() => void loadReports()}
              disabled={loading}
              style={{ ...styles.button, opacity: loading ? 0.65 : 1 }}
            >
              <RefreshCw size={15} className={loading ? "animate-spin" : ""} />
              Refresh
            </button>

            <button
              type="button"
              onClick={exportCsv}
              disabled={filteredEvents.length === 0}
              style={{
                ...styles.button,
                background: "#0b3335",
                borderColor: "#176164",
                opacity: filteredEvents.length === 0 ? 0.5 : 1,
              }}
            >
              <ArrowDownToLine size={15} />
              Export CSV
            </button>
          </div>
        </div>

        {error && (
          <div
            role="alert"
            style={{
              marginBottom: 20,
              padding: 15,
              background: "#28151b",
              border: "1px solid #65303b",
              borderRadius: 10,
              color: "#ffb7c5",
              overflowWrap: "anywhere",
            }}
          >
            <strong>Unable to load report data.</strong>
            <p style={{ marginBottom: 0 }}>{error}</p>
          </div>
        )}

        <section
          style={{
            ...styles.panel,
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            flexWrap: "wrap",
            gap: 16,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            <div
              style={{
                width: 42,
                height: 42,
                borderRadius: 12,
                display: "grid",
                placeItems: "center",
                background: "#0d3034",
                color: "#2de7df",
              }}
            >
              <CalendarDays size={20} />
            </div>
            <div>
              <div style={{ fontWeight: 750 }}>Report time range</div>
              <div style={{ ...styles.muted, fontSize: 12, marginTop: 5 }}>
                Filter events by creation date
              </div>
            </div>
          </div>

          <select
            aria-label="Report time range"
            value={days}
            onChange={(event) => setDays(Number(event.target.value))}
            className="report-select"
          >
            <option value={7}>Last 7 days</option>
            <option value={30}>Last 30 days</option>
            <option value={90}>Last 90 days</option>
          </select>
        </section>

        <section className="report-metrics">
          {cards.map((card) => {
            const Icon = card.icon;

            return (
              <article
                key={card.label}
                className="report-metric"
                style={{ "--glow": card.color } as React.CSSProperties}
              >
                <div
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: 10,
                  }}
                >
                  <span className="report-metric-label">{card.label}</span>
                  <Icon size={19} color={card.color} />
                </div>

                <div className="report-metric-value">
                  {loading ? "…" : displayNumber(card.value)}
                </div>

                <div style={{ ...styles.muted, fontSize: 12 }}>
                  {card.note}
                </div>
              </article>
            );
          })}
        </section>

        <section style={{ ...styles.panel, marginBottom: 22 }}>
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              flexWrap: "wrap",
              gap: 12,
            }}
          >
            <div>
              <h2 className="report-panel-title">Severity distribution</h2>
              <p style={{ ...styles.muted, fontSize: 12, marginBottom: 0 }}>
                Based on the events currently shown in this report
              </p>
            </div>

            <span
              style={{
                color: "#2de7df",
                fontSize: 12,
                fontWeight: 750,
              }}
            >
              {filteredEvents.length.toLocaleString()} EVENTS
            </span>
          </div>

          <div className="report-severity-grid">
            {[
              { label: "Critical", count: summary.critical, color: "#ff6474" },
              { label: "High", count: summary.high, color: "#ff9b70" },
              { label: "Medium", count: summary.medium, color: "#ffc45c" },
              { label: "Low", count: summary.low, color: "#42e6a4" },
            ].map((item) => (
              <div key={item.label} className="report-severity-box">
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: 7,
                    color: item.color,
                    fontSize: 12,
                    fontWeight: 750,
                  }}
                >
                  <span className="report-dot" />
                  {item.label}
                </div>
                <div style={{ fontSize: 26, fontWeight: 800, marginTop: 12 }}>
                  {loading ? "…" : item.count.toLocaleString()}
                </div>
              </div>
            ))}
          </div>
        </section>

        <section style={styles.panel}>
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "flex-start",
              flexWrap: "wrap",
              gap: 14,
              marginBottom: 18,
            }}
          >
            <div>
              <h2 className="report-panel-title">Security event records</h2>
              <p style={{ ...styles.muted, fontSize: 12, marginBottom: 0 }}>
                Showing {filteredEvents.length} events in the selected range
              </p>
            </div>

            <div
              style={{
                display: "flex",
                alignItems: "center",
                gap: 7,
                color: "#789096",
                fontSize: 11,
              }}
            >
              <Clock3 size={14} />
              {lastUpdated
                ? `Updated ${lastUpdated.toLocaleTimeString()}`
                : "Not yet refreshed"}
            </div>
          </div>

          {loading ? (
            <div style={{ padding: "45px 15px", textAlign: "center" }}>
              <RefreshCw
                size={25}
                color="#2de7df"
                style={{ margin: "0 auto 12px" }}
              />
              <p style={styles.muted}>Loading security event records…</p>
            </div>
          ) : filteredEvents.length === 0 ? (
            <div
              style={{
                padding: "48px 15px",
                textAlign: "center",
                border: "1px dashed #24434b",
                borderRadius: 12,
              }}
            >
              <BarChart3
                size={30}
                color="#2de7df"
                style={{ margin: "0 auto 12px" }}
              />
              <h3 style={{ margin: "0 0 8px", fontSize: 15 }}>
                No events in this time range
              </h3>
              <p style={{ ...styles.muted, fontSize: 13, margin: 0 }}>
                Try a wider date range or refresh the report.
              </p>
            </div>
          ) : (
            <div className="report-table-wrap">
              <table className="report-table">
                <thead>
                  <tr>
                    <th>Event</th>
                    <th>Severity</th>
                    <th>Risk score</th>
                    <th>Source</th>
                    <th>Status</th>
                    <th>Timestamp</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredEvents.map((event, index) => {
                    const severity = event.severity ?? "Unknown";
                    const color = severityColor(severity);

                    return (
                      <tr key={event.id ?? `${event.created_at}-${index}`}>
                        <td>
                          <div style={{ fontWeight: 750, color: "#e8f4f5" }}>
                            {event.event_name ??
                              event.event_type ??
                              "Security event"}
                          </div>
                          <div
                            style={{
                              ...styles.muted,
                              fontSize: 12,
                              marginTop: 5,
                              maxWidth: 340,
                              overflowWrap: "anywhere",
                            }}
                          >
                            {event.description ?? event.message ?? "—"}
                          </div>
                        </td>
                        <td>
                          <span
                            className="report-severity"
                            style={{
                              color,
                              background: `${color}0c`,
                            }}
                          >
                            <span className="report-dot" />
                            {severity}
                          </span>
                        </td>
                        <td>
                          <span
                            style={{
                              color:
                                (event.risk_score ?? 0) >= 70
                                  ? "#ff6474"
                                  : (event.risk_score ?? 0) >= 40
                                    ? "#ffc45c"
                                    : "#42e6a4",
                              fontWeight: 800,
                            }}
                          >
                            {typeof event.risk_score === "number"
                              ? event.risk_score
                              : "—"}
                          </span>
                        </td>
                        <td>{event.source_ip ?? event.source ?? "—"}</td>
                        <td style={{ color: "#9bb2b7" }}>
                          {event.status ?? "Recorded"}
                        </td>
                        <td style={{ color: "#9bb2b7", whiteSpace: "nowrap" }}>
                          {formatDate(event.created_at)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <footer
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            flexWrap: "wrap",
            gap: 12,
            padding: "22px 2px 4px",
            color: "#607a80",
            fontSize: 11,
          }}
        >
          <span>CYBERSHIELD SOC · SECURITY REPORTING</span>
          <span style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <CheckCircle2 size={13} color="#42e6a4" />
            Report data from connected SOC APIs
          </span>
        </footer>
      </div>
    </main>
  );
}
