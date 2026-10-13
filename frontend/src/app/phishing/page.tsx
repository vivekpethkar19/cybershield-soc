"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import Link from "next/link";
import {
  Activity,
  ArrowLeft,
  CheckCircle2,
  ExternalLink,
  Globe,
  LoaderCircle,
  Radar,
  RefreshCw,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  Target,
  TriangleAlert,
} from "lucide-react";
import { apiFetch } from "@/lib/api";

type Scan = {
  id?: string;
  url?: string;
  target?: string;
  classification?: string;
  verdict?: string;
  risk_level?: string;
  severity?: string;
  risk_score?: number;
  score?: number;
  findings?: string[] | { title?: string; description?: string }[];
  explanation?: string;
  recommendation?: string;
  created_at?: string;
  status?: string;
};

type ScanResponse = {
  scans?: Scan[];
  results?: Scan[];
  items?: Scan[];
  message?: string;
  url?: string;
  classification?: string;
  verdict?: string;
  risk_level?: string;
  severity?: string;
  risk_score?: number;
  score?: number;
  findings?: string[] | { title?: string; description?: string }[];
  explanation?: string;
  recommendation?: string;
  created_at?: string;
  status?: string;
};

const panel: React.CSSProperties = {
  background: "linear-gradient(145deg, #081a20, #061218)",
  border: "1px solid #12373d",
  borderRadius: 10,
};

const muted: React.CSSProperties = {
  color: "#71949a",
  fontSize: 12,
};

function formatDate(value?: string) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function riskColor(value?: string) {
  const risk = (value ?? "").toLowerCase();
  if (risk.includes("critical")) return "#ff4d6d";
  if (risk.includes("high") || risk.includes("malicious")) return "#ff8a65";
  if (risk.includes("medium") || risk.includes("suspicious")) return "#fbbf24";
  if (risk.includes("low") || risk.includes("safe") || risk.includes("benign"))
    return "#42e6c4";
  return "#8caeb4";
}

function scanScore(scan: Scan) {
  return scan.risk_score ?? scan.score ?? 0;
}

function scanLabel(scan: Scan) {
  return (
    scan.classification ??
    scan.verdict ??
    scan.risk_level ??
    scan.severity ??
    scan.status ??
    "Analyzed"
  );
}

function getFindings(scan: Scan) {
  return Array.isArray(scan.findings) ? scan.findings : [];
}

export default function PhishingPage() {
  const [url, setUrl] = useState("");
  const [scans, setScans] = useState<Scan[]>([]);
  const [latest, setLatest] = useState<Scan | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadingHistory, setLoadingHistory] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const loadHistory = useCallback(async () => {
    setLoadingHistory(true);
    try {
      const result = await apiFetch<Scan[] | ScanResponse>("/phishing/scans");
      const list = Array.isArray(result)
        ? result
        : result.scans ?? result.results ?? result.items ?? [];
      setScans(list);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Unable to load scan history."
      );
    } finally {
      setLoadingHistory(false);
    }
  }, []);

  useEffect(() => {
    void loadHistory();
  }, [loadHistory]);

  async function handleScan(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setNotice("");
    setLatest(null);

    const input = url.trim();
    if (!input) {
      setError("Enter a URL to analyze.");
      return;
    }

    setLoading(true);
    try {
      const result = await apiFetch<ScanResponse>("/phishing/analyze", {
        method: "POST",
        body: JSON.stringify({ url: input }),
      });

      setLatest({
        ...result,
        url: result.url ?? input,
      });
      setNotice(result.message ?? "Analysis request completed.");
      await loadHistory();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Phishing analysis failed."
      );
    } finally {
      setLoading(false);
    }
  }

  const highRisk = scans.filter((scan) =>
    ["high", "critical", "malicious"].some((word) =>
      scanLabel(scan).toLowerCase().includes(word)
    )
  ).length;

  const risk = latest ? riskColor(scanLabel(latest)) : "#42e6c4";

  return (
    <main
      style={{
        minHeight: "100vh",
        background: "#030d11",
        color: "#d9eeee",
        fontFamily: "Arial, sans-serif",
        padding: "24px clamp(16px, 2vw, 32px)",
      }}
    >
      <header
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          flexWrap: "wrap",
          gap: 16,
          borderBottom: "1px solid #123137",
          paddingBottom: 18,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
          <div
            style={{
              width: 40,
              height: 40,
              border: "1px solid #087f86",
              borderRadius: 10,
              display: "grid",
              placeItems: "center",
              color: "#35e6df",
              background: "#062126",
            }}
          >
            <ShieldCheck size={22} />
          </div>
          <div>
            <strong style={{ letterSpacing: 2, fontSize: 13 }}>
              CYBERSHIELD <span style={{ color: "#32e6df" }}>SOC</span>
            </strong>
            <div
              style={{
                ...muted,
                fontSize: 9,
                letterSpacing: 2,
                marginTop: 4,
              }}
            >
              SECURITY OPERATIONS PLATFORM
            </div>
          </div>
        </div>
        <Link
          href="/"
          style={{
            color: "#6cece5",
            textDecoration: "none",
            fontSize: 13,
            display: "flex",
            alignItems: "center",
            gap: 8,
          }}
        >
          <ArrowLeft size={16} /> Command Center
        </Link>
      </header>

      <section
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "flex-end",
          gap: 20,
          flexWrap: "wrap",
          margin: "28px 0 22px",
        }}
      >
        <div>
          <div
            style={{
              ...muted,
              color: "#35e6df",
              letterSpacing: 2,
              display: "flex",
              gap: 8,
              alignItems: "center",
            }}
          >
            <span style={{ color: "#35e6df" }}>◉</span> THREAT INTELLIGENCE / URL
            ANALYSIS
          </div>
          <h1
            style={{
              fontSize: "clamp(26px, 3vw, 34px)",
              fontWeight: 500,
              margin: "12px 0 8px",
            }}
          >
            Phishing Scanner
          </h1>
          <p style={{ color: "#86a7ad", fontSize: 13, margin: 0 }}>
            Analyze suspicious URLs and review risk signals from the security
            engine.
          </p>
        </div>
        <div
          style={{
            ...muted,
            display: "flex",
            gap: 8,
            alignItems: "center",
            border: "1px solid #164047",
            borderRadius: 7,
            padding: "10px 12px",
          }}
        >
          <span
            style={{
              width: 7,
              height: 7,
              background: "#42e6c4",
              borderRadius: "50%",
              display: "inline-block",
              boxShadow: "0 0 10px #42e6c4",
            }}
          />
          SCANNER CONSOLE
        </div>
      </section>

      <section style={{ ...panel, padding: 22, marginBottom: 18 }}>
        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: 9,
            color: "#4ce8df",
            fontSize: 11,
            letterSpacing: 2,
            marginBottom: 12,
          }}
        >
          <Radar size={16} /> URL THREAT ANALYSIS
        </div>
        <h2 style={{ fontSize: 17, fontWeight: 500, margin: "0 0 8px" }}>
          Inspect a suspicious link
        </h2>
        <p style={{ ...muted, marginBottom: 18 }}>
          Submit a URL to the configured CyberShield phishing-analysis endpoint.
        </p>

        <form
          onSubmit={handleScan}
          style={{ display: "flex", flexWrap: "wrap", gap: 10 }}
        >
          <div
            style={{
              flex: "1 1 320px",
              display: "flex",
              alignItems: "center",
              gap: 10,
              background: "#030d11",
              border: "1px solid #174047",
              borderRadius: 7,
              padding: "0 14px",
            }}
          >
            <Globe size={18} color="#4b969e" />
            <input
              aria-label="URL to analyze"
              value={url}
              onChange={(event) => setUrl(event.target.value)}
              placeholder="https://example.com"
              required
              type="url"
              style={{
                width: "100%",
                padding: "14px 0",
                outline: "none",
                border: 0,
                background: "transparent",
                color: "#e1f5f4",
                fontSize: 14,
              }}
            />
          </div>
          <button
            type="submit"
            disabled={loading}
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              gap: 9,
              padding: "0 22px",
              minHeight: 48,
              background: loading ? "#16474b" : "#087f86",
              border: "1px solid #14a5a7",
              borderRadius: 7,
              color: "#edffff",
              fontWeight: 700,
              cursor: loading ? "wait" : "pointer",
            }}
          >
            {loading ? <LoaderCircle size={17} /> : <ScanSearch size={17} />}
            {loading ? "Analyzing..." : "Analyze URL"}
          </button>
        </form>
        <p style={{ ...muted, marginBottom: 0, marginTop: 12 }}>
          Use only URLs you are permitted to inspect. Analysis results depend
          on the backend detection rules and data sources configured.
        </p>
      </section>

      {error && (
        <div
          role="alert"
          style={{
            marginBottom: 18,
            padding: 14,
            borderRadius: 8,
            background: "#2b151e",
            border: "1px solid #793449",
            color: "#ffb9c7",
            overflowWrap: "anywhere",
          }}
        >
          <div
            style={{
              display: "flex",
              gap: 8,
              alignItems: "center",
              fontWeight: 700,
            }}
          >
            <TriangleAlert size={17} /> Scanner notice
          </div>
          <p style={{ marginBottom: 0, fontSize: 13 }}>{error}</p>
        </div>
      )}

      {notice && !error && (
        <div
          role="status"
          style={{
            marginBottom: 18,
            padding: 13,
            borderRadius: 8,
            background: "#092723",
            border: "1px solid #176254",
            color: "#8cf5d9",
            fontSize: 13,
            display: "flex",
            alignItems: "center",
            gap: 8,
          }}
        >
          <CheckCircle2 size={17} /> {notice}
        </div>
      )}

      {latest && (
        <section
          style={{ ...panel, padding: 22, marginBottom: 18, borderColor: risk }}
        >
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              flexWrap: "wrap",
              gap: 14,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <ShieldAlert color={risk} size={23} />
              <div>
                <div style={{ ...muted, letterSpacing: 1.5 }}>
                  LATEST ANALYSIS RESULT
                </div>
                <h2 style={{ fontSize: 18, fontWeight: 500, margin: "6px 0" }}>
                  {scanLabel(latest)}
                </h2>
              </div>
            </div>
            <div style={{ textAlign: "right" }}>
              <div style={{ ...muted, letterSpacing: 1 }}>RISK SCORE</div>
              <strong style={{ fontSize: 30, color: risk }}>
                {scanScore(latest)}
              </strong>
            </div>
          </div>

          <p
            style={{
              fontSize: 13,
              overflowWrap: "anywhere",
              color: "#a9c8cc",
            }}
          >
            <ExternalLink
              size={13}
              style={{ verticalAlign: "middle", marginRight: 6 }}
            />
            {latest.url ?? url}
          </p>
          {latest.explanation && (
            <p style={{ fontSize: 13, lineHeight: 1.7 }}>
              {latest.explanation}
            </p>
          )}
          {latest.recommendation && (
            <div
              style={{
                padding: 14,
                borderRadius: 7,
                background: "#07171b",
                border: "1px solid #174047",
                fontSize: 13,
              }}
            >
              <strong style={{ color: "#52e4da" }}>Recommended action</strong>
              <p style={{ marginBottom: 0, lineHeight: 1.6 }}>
                {latest.recommendation}
              </p>
            </div>
          )}
          {getFindings(latest).length > 0 && (
            <div style={{ marginTop: 16 }}>
              <h3 style={{ fontSize: 13 }}>Findings</h3>
              <ul style={{ paddingLeft: 20, lineHeight: 1.8, fontSize: 13 }}>
                {getFindings(latest).map((finding, index) => (
                  <li key={index}>
                    {typeof finding === "string"
                      ? finding
                      : `${finding.title ?? "Finding"}${
                          finding.description ? `: ${finding.description}` : ""
                        }`}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>
      )}

      <section
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))",
          gap: 14,
          marginBottom: 22,
        }}
      >
        {[
          {
            label: "Recorded Scans",
            value: scans.length,
            color: "#4ce8df",
            icon: <Activity size={17} />,
          },
          {
            label: "High-Risk Results",
            value: highRisk,
            color: "#ff8a65",
            icon: <ShieldAlert size={17} />,
          },
          {
            label: "Latest Risk Score",
            value: latest ? scanScore(latest) : "—",
            color: "#fbbf24",
            icon: <Target size={17} />,
          },
        ].map((card) => (
          <article key={card.label} style={{ ...panel, padding: 18 }}>
            <div
              style={{
                color: card.color,
                display: "flex",
                alignItems: "center",
                gap: 8,
                fontSize: 12,
              }}
            >
              {card.icon}
              {card.label}
            </div>
            <div
              style={{
                fontSize: 30,
                fontWeight: 700,
                color: card.color,
                marginTop: 12,
              }}
            >
              {card.value}
            </div>
          </article>
        ))}
      </section>

      <section style={{ ...panel, padding: 20 }}>
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 12,
            flexWrap: "wrap",
            marginBottom: 18,
          }}
        >
          <div>
            <div
              style={{
                ...muted,
                color: "#4ce8df",
                letterSpacing: 1.7,
              }}
            >
              INVESTIGATION LOG
            </div>
            <h2 style={{ fontSize: 17, fontWeight: 500, margin: "8px 0 0" }}>
              Recent URL scans
            </h2>
          </div>
          <button
            type="button"
            onClick={() => void loadHistory()}
            disabled={loadingHistory}
            style={{
              display: "flex",
              alignItems: "center",
              gap: 8,
              padding: "9px 12px",
              background: "#091b20",
              border: "1px solid #174047",
              borderRadius: 7,
              color: "#b5d5d9",
              cursor: "pointer",
            }}
          >
            <RefreshCw size={14} /> Refresh
          </button>
        </div>

        {loadingHistory ? (
          <p style={muted}>Loading scan history...</p>
        ) : scans.length === 0 ? (
          <p style={muted}>No scan history was returned for this account.</p>
        ) : (
          <div style={{ overflowX: "auto" }}>
            <table
              style={{
                width: "100%",
                minWidth: 650,
                borderCollapse: "collapse",
                textAlign: "left",
                fontSize: 12,
              }}
            >
              <thead>
                <tr>
                  {["URL", "Classification", "Risk Score", "Date"].map(
                    (heading) => (
                      <th
                        key={heading}
                        style={{
                          padding: 12,
                          color: "#71949a",
                          fontWeight: 500,
                          borderBottom: "1px solid #174047",
                        }}
                      >
                        {heading}
                      </th>
                    )
                  )}
                </tr>
              </thead>
              <tbody>
                {scans.map((scan, index) => (
                  <tr
                    key={
                      scan.id ??
                      `${scan.url ?? scan.target ?? "scan"}-${index}`
                    }
                  >
                    <td
                      style={{
                        padding: 12,
                        borderBottom: "1px solid #102d33",
                        maxWidth: 400,
                        overflowWrap: "anywhere",
                      }}
                    >
                      {scan.url ?? scan.target ?? "—"}
                    </td>
                    <td
                      style={{
                        padding: 12,
                        borderBottom: "1px solid #102d33",
                      }}
                    >
                      <span style={{ color: riskColor(scanLabel(scan)) }}>
                        {scanLabel(scan)}
                      </span>
                    </td>
                    <td
                      style={{
                        padding: 12,
                        borderBottom: "1px solid #102d33",
                        color: riskColor(scanLabel(scan)),
                      }}
                    >
                      {scanScore(scan)}
                    </td>
                    <td
                      style={{
                        padding: 12,
                        borderBottom: "1px solid #102d33",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {formatDate(scan.created_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <footer
        style={{
          marginTop: 20,
          color: "#476f74",
          fontSize: 10,
          display: "flex",
          alignItems: "center",
          gap: 7,
        }}
      >
        <ShieldCheck size={13} /> CyberShield SOC · URL analysis console ·
        Results are generated by the configured backend.
      </footer>
    </main>
  );
}