
"use client";

import { useState } from "react";
import Link from "next/link";
import { apiFetch } from "@/lib/api";

type Detection = {
  rule_id?: string;
  rule_name?: string;
  description?: string;
  category?: string;
  severity?: string;
  risk_score?: number;
  risk_level?: string;
  risk_factors?: unknown;
  evidence?: Record<string, unknown>;
  mitre?: {
    found?: boolean;
    technique_id?: string;
    name?: string;
    tactic?: string;
    [key: string]: unknown;
  };
};

type AnalysisResult = {
  event?: Record<string, unknown>;
  detections?: Detection[];
  detection_count?: number;
};

export default function DetectionPage() {
  const [eventType, setEventType] = useState("LOGIN_FAILURE");
  const [severity, setSeverity] = useState("high");
  const [username, setUsername] = useState("testuser");
  const [sourceIp, setSourceIp] = useState("10.10.10.50");
  const [asset, setAsset] = useState("TEST-SERVER-01");
  const [attempts, setAttempts] = useState("5");
  const [command, setCommand] = useState("");
  const [eventId, setEventId] = useState("");

  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function analyzeEvent() {
    setLoading(true);
    setError("");
    setMessage("");
    setResult(null);

    const evidence: Record<string, unknown> = {
      username,
      source_ip: sourceIp,
      asset,
    };

    if (eventType === "LOGIN_FAILURE") {
      evidence.attempts = Number(attempts);
      evidence.window = "5 minutes";
    }

    const event: Record<string, unknown> = {
      event_type: eventType,
      severity,
      username,
      source_ip: sourceIp,
      asset,
      evidence,
    };

    if (command.trim()) {
      event.command = command.trim();
    }

    try {
      const data = await apiFetch<AnalysisResult>(
        "/detection/analyze",
        {
          method: "POST",
          body: JSON.stringify(event),
        }
      );

      setResult(data);

      if (!data.detections?.length) {
        setMessage(
          "Analysis completed. No detection rules matched this event."
        );
      }
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Detection analysis failed."
      );
    } finally {
      setLoading(false);
    }
  }

  async function createAlert() {
    if (!eventId.trim()) {
      setError("Enter the ID of an existing stored security event.");
      return;
    }

    setLoading(true);
    setError("");
    setMessage("");

    try {
      const data = await apiFetch<{
        message?: string;
        alert_created?: boolean;
        alert?: { id?: string; title?: string };
        primary_detection?: Detection;
      }>(
        `/detection/events/${encodeURIComponent(eventId.trim())}/create-alert`,
        { method: "POST" }
      );

      setMessage(
        data.alert_created
          ? `Alert created successfully: ${data.alert?.title ?? data.alert?.id ?? "Alert saved"}`
          : data.message ?? "No alert was created."
      );
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Unable to create alert."
      );
    } finally {
      setLoading(false);
    }
  }

  return (
    <main
      style={{
        minHeight: "100vh",
        background: "#0b151a",
        color: "#e5eff2",
        padding: "28px 20px",
        fontFamily: "Arial, sans-serif",
      }}
    >
      <div style={{ maxWidth: 1050, margin: "0 auto" }}>
        <Link href="/" style={{ color: "#83d8ef", fontSize: 13 }}>
          ← Back to dashboard
        </Link>

        <header style={{ margin: "24px 0" }}>
          <p
            style={{
              color: "#83d8ef",
              fontSize: 11,
              fontWeight: 700,
              letterSpacing: 2,
            }}
          >
            CYBERSHIELD SOC / SECURITY OPERATIONS
          </p>
          <h1 style={{ fontSize: 30, margin: "8px 0" }}>
            Threat Detection
          </h1>
          <p style={{ color: "#a9bec5", lineHeight: 1.6 }}>
            Analyze security events, calculate risk, and map findings to
            MITRE ATT&CK using your existing detection engine.
          </p>
        </header>

        <section
          style={{
            background: "#122128",
            border: "1px solid #29434a",
            borderRadius: 14,
            padding: 20,
          }}
        >
          <h2 style={{ fontSize: 18, marginTop: 0 }}>Analyze a security event</h2>

          <p style={{ color: "#9db2ba", fontSize: 12, lineHeight: 1.6 }}>
            Use a sample event or enter your own test values. Analysis requires
            an account with analyst permissions.
          </p>

          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
              gap: 16,
              marginTop: 20,
            }}
          >
            <Field label="Event type">
              <select
                value={eventType}
                onChange={(e) => setEventType(e.target.value)}
                style={inputStyle}
              >
                <option value="LOGIN_FAILURE">LOGIN_FAILURE</option>
                <option value="COMMAND_EXECUTION">COMMAND_EXECUTION</option>
                <option value="NETWORK_CONNECTION">NETWORK_CONNECTION</option>
                <option value="FILE_ACCESS">FILE_ACCESS</option>
              </select>
            </Field>

            <Field label="Event severity">
              <select
                value={severity}
                onChange={(e) => setSeverity(e.target.value)}
                style={inputStyle}
              >
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
                <option value="critical">Critical</option>
              </select>
            </Field>

            <Field label="Username">
              <input
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                style={inputStyle}
              />
            </Field>

            <Field label="Source IP">
              <input
                value={sourceIp}
                onChange={(e) => setSourceIp(e.target.value)}
                style={inputStyle}
              />
            </Field>

            <Field label="Affected asset">
              <input
                value={asset}
                onChange={(e) => setAsset(e.target.value)}
                style={inputStyle}
              />
            </Field>

            {eventType === "LOGIN_FAILURE" && (
              <Field label="Failed login attempts">
                <input
                  type="number"
                  min="0"
                  value={attempts}
                  onChange={(e) => setAttempts(e.target.value)}
                  style={inputStyle}
                />
              </Field>
            )}

            <div style={{ gridColumn: "1 / -1" }}>
              <Field label="Command (optional)">
                <input
                  value={command}
                  onChange={(e) => setCommand(e.target.value)}
                  placeholder="Example: powershell.exe"
                  style={inputStyle}
                />
              </Field>
            </div>
          </div>

          <button
            type="button"
            disabled={loading}
            onClick={() => void analyzeEvent()}
            style={buttonStyle}
          >
            {loading ? "Analyzing..." : "Analyze Event"}
          </button>
        </section>

        {error && (
          <div role="alert" style={noticeStyle("#48262b", "#ffaaaa")}>
            {error}
            {error.includes("403") && (
              <p style={{ marginBottom: 0 }}>
                Your account may need the analyst role. Sign in with an
                authorized analyst account; do not bypass backend permissions.
              </p>
            )}
          </div>
        )}

        {message && (
          <div role="status" style={noticeStyle("#19392f", "#a2f0cb")}>
            {message}
          </div>
        )}

        {result && (
          <section style={{ marginTop: 24 }}>
            <h2 style={{ fontSize: 21 }}>Analysis results</h2>

            <div
              style={{
                display: "flex",
                gap: 12,
                flexWrap: "wrap",
                margin: "14px 0",
              }}
            >
              <Metric
                label="DETECTIONS"
                value={String(result.detection_count ?? result.detections?.length ?? 0)}
              />
              <Metric
                label="EVENT TYPE"
                value={String(result.event?.event_type ?? eventType)}
              />
              <Metric
                label="SEVERITY"
                value={String(result.event?.severity ?? severity).toUpperCase()}
              />
            </div>

            {!result.detections?.length ? (
              <div style={noticeStyle("#172a30", "#d4e4e9")}>
                No rules matched this event. Try five or more failed login
                attempts, a high or critical severity, or a suspicious command
                such as powershell.exe to test the existing rules.
              </div>
            ) : (
              <div style={{ display: "grid", gap: 14 }}>
                {result.detections.map((detection, index) => {
                  const level = (
                    detection.risk_level ??
                    detection.severity ??
                    "unknown"
                  ).toLowerCase();

                  return (
                    <article
                      key={`${detection.rule_id ?? "rule"}-${index}`}
                      style={{
                        background: "#122128",
                        border: "1px solid #29434a",
                        borderRadius: 12,
                        padding: 18,
                      }}
                    >
                      <div
                        style={{
                          display: "flex",
                          alignItems: "flex-start",
                          justifyContent: "space-between",
                          gap: 12,
                          flexWrap: "wrap",
                        }}
                      >
                        <div>
                          <p style={{ color: "#83d8ef", fontSize: 11 }}>
                            {detection.rule_id ?? "DETECTION RULE"}
                          </p>
                          <h3 style={{ margin: "4px 0", fontSize: 17 }}>
                            {detection.rule_name ?? "Threat detected"}
                          </h3>
                        </div>

                        <span
                          style={{
                            color: ["high", "critical"].includes(level)
                              ? "#ffaaaa"
                              : "#a2f0cb",
                            background: ["high", "critical"].includes(level)
                              ? "#48262b"
                              : "#19392f",
                            borderRadius: 6,
                            padding: "6px 9px",
                            fontSize: 11,
                            fontWeight: 700,
                          }}
                        >
                          {level.toUpperCase()}
                        </span>
                      </div>

                      <p style={{ color: "#b8cbd1", lineHeight: 1.6 }}>
                        {detection.description}
                      </p>

                      <div
                        style={{
                          display: "grid",
                          gridTemplateColumns: "repeat(auto-fit, minmax(130px, 1fr))",
                          gap: 12,
                        }}
                      >
                        <Metric
                          label="RISK SCORE"
                          value={String(detection.risk_score ?? "—")}
                        />
                        <Metric
                          label="RISK LEVEL"
                          value={String(detection.risk_level ?? level).toUpperCase()}
                        />
                        <Metric
                          label="CATEGORY"
                          value={String(detection.category ?? "General")}
                        />
                      </div>

                      {detection.risk_factors != null && (
                        <div style={{ marginTop: 16 }}>
                          <strong style={{ fontSize: 12 }}>Risk factors</strong>
                          <pre style={preStyle}>
                            {JSON.stringify(detection.risk_factors, null, 2)}
                          </pre>
                        </div>
                      )}

                      {detection.mitre && (
                        <div style={{ marginTop: 16 }}>
                          <strong style={{ fontSize: 12 }}>MITRE ATT&CK mapping</strong>
                          {detection.mitre.found ? (
                            <p style={{ color: "#9edcf0", lineHeight: 1.6 }}>
                              {detection.mitre.technique_id ?? "Technique"}{" "}
                              — {detection.mitre.name ?? "Mapped technique"}
                              {detection.mitre.tactic
                                ? ` · ${detection.mitre.tactic}`
                                : ""}
                            </p>
                          ) : (
                            <p style={{ color: "#a9bec5", fontSize: 13 }}>
                              No matching MITRE technique was found for this rule.
                            </p>
                          )}
                        </div>
                      )}

                      {detection.evidence && (
                        <details style={{ marginTop: 14 }}>
                          <summary style={{ cursor: "pointer", fontSize: 12 }}>
                            View detection evidence
                          </summary>
                          <pre style={preStyle}>
                            {JSON.stringify(detection.evidence, null, 2)}
                          </pre>
                        </details>
                      )}
                    </article>
                  );
                })}
              </div>
            )}
          </section>
        )}

        <section
          style={{
            marginTop: 28,
            padding: 18,
            border: "1px solid #29434a",
            borderRadius: 12,
            background: "#101d23",
          }}
        >
          <h2 style={{ fontSize: 17, marginTop: 0 }}>Create an alert from a stored event</h2>
          <p style={{ color: "#a9bec5", fontSize: 12, lineHeight: 1.6 }}>
            Enter an existing security event ID from your database. This action
            runs the stored-event detection pipeline and may create an alert.
          </p>

          <Field label="Stored security event ID">
            <input
              value={eventId}
              onChange={(e) => setEventId(e.target.value)}
              placeholder="Paste an existing event UUID"
              style={inputStyle}
            />
          </Field>

          <button
            type="button"
            disabled={loading}
            onClick={() => void createAlert()}
            style={buttonStyle}
          >
            {loading ? "Processing..." : "Analyze Stored Event & Create Alert"}
          </button>
        </section>
      </div>
    </main>
  );
}
function Field({
  label,
  children,
}: {
  label: string;
  children: React.ReactNode;
}) {
  return (
    <label style={{ display: "flex", flexDirection: "column", gap: 7 }}>
      <span style={{ color: "#a9bec5", fontSize: 12 }}>{label}</span>
      {children}
    </label>
  );
}

function Metric({ label, value }: { label: string; value: string }) {
  return (
    <div
      style={{
        background: "#0b171c",
        border: "1px solid #29434a",
        borderRadius: 9,
        padding: 12,
        minWidth: 110,
        flex: "1 1 110px",
      }}
    >
      <div style={{ color: "#8fa8b1", fontSize: 10 }}>{label}</div>
      <div
        style={{
          color: "#e5eff2",
          fontWeight: 700,
          fontSize: 17,
          marginTop: 6,
          overflowWrap: "anywhere",
        }}
      >
        {value}
      </div>
    </div>
  );
}

const inputStyle: React.CSSProperties = {
  width: "100%",
  boxSizing: "border-box",
  padding: "11px 12px",
  background: "#0b171c",
  color: "#e5eff2",
  border: "1px solid #35515a",
  borderRadius: 7,
  outline: "none",
};

const buttonStyle: React.CSSProperties = {
  marginTop: 18,
  padding: "11px 16px",
  background: "#1d8397",
  color: "#ffffff",
  border: 0,
  borderRadius: 7,
  fontWeight: 700,
  cursor: "pointer",
};

const preStyle: React.CSSProperties = {
  whiteSpace: "pre-wrap",
  overflowWrap: "anywhere",
  fontSize: 11,
  lineHeight: 1.6,
  padding: 12,
  background: "#0b171c",
  borderRadius: 8,
  color: "#c4d5da",
  overflowX: "auto",
};

function noticeStyle(
  background: string,
  color: string
): React.CSSProperties {
  return {
    marginTop: 16,
    padding: 14,
    borderRadius: 9,
    background,
    color,
    fontSize: 13,
    lineHeight: 1.6,
  };
}
