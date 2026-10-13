"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { apiFetch } from "@/lib/api";

type Operation =
| "alert-explain"
| "incident-explain"
| "incident-summary"
| "incident-recommendations"
| "incident-investigation"
| "incident-executive";

type RecordItem = {
id: string;
title?: string;
name?: string;
severity?: string;
status?: string;
risk_score?: number | null;
created_at?: string;
};

type ListResponse = {
count: number;
alerts?: RecordItem[];
incidents?: RecordItem[];
};

const operations: {
value: Operation;
label: string;
kind: "alert" | "incident";
endpoint: string;
description: string;
}[] = [
{
value: "alert-explain",
label: "Explain an alert",
kind: "alert",
endpoint: "/copilot/alerts/{id}/explain",
description: "Understand an alert, its risk, and supporting evidence.",
},
{
value: "incident-explain",
label: "Explain an incident",
kind: "incident",
endpoint: "/copilot/incidents/{id}/explain",
description: "Review the incident and its linked alerts.",
},
{
value: "incident-summary",
label: "Incident summary",
kind: "incident",
endpoint: "/copilot/incidents/{id}/summary",
description: "Generate a concise incident overview.",
},
{
value: "incident-recommendations",
label: "Remediation recommendations",
kind: "incident",
endpoint: "/copilot/incidents/{id}/recommendations",
description: "Review suggested steps to contain and remediate an incident.",
},
{
value: "incident-investigation",
label: "Investigation assistance",
kind: "incident",
endpoint: "/copilot/incidents/{id}/investigation",
description: "Review investigation guidance and useful evidence.",
},
{
value: "incident-executive",
label: "Executive security summary",
kind: "incident",
endpoint: "/copilot/incidents/{id}/executive-summary",
description: "Prepare a management-friendly incident summary.",
},
];

export default function CopilotPage() {
const [operation, setOperation] = useState<Operation>("alert-explain");
const [recordId, setRecordId] = useState("");
const [alerts, setAlerts] = useState<RecordItem[]>([]);
const [incidents, setIncidents] = useState<RecordItem[]>([]);
const [loadingRecords, setLoadingRecords] = useState(true);
const [loading, setLoading] = useState(false);
const [result, setResult] = useState<unknown>(null);
const [error, setError] = useState("");
const [recordsError, setRecordsError] = useState("");

const selectedOperation = operations.find(
(item) => item.value === operation
)!;

const records =
selectedOperation.kind === "alert" ? alerts : incidents;

useEffect(() => {
let active = true;


async function loadRecords() {
  setLoadingRecords(true);
  setRecordsError("");

  const results = await Promise.allSettled([
    apiFetch<ListResponse>("/alerts?limit=100"),
    apiFetch<ListResponse>("/incidents?limit=100"),
  ]);

  if (!active) return;

  const errors: string[] = [];

  if (results[0].status === "fulfilled") {
    setAlerts(results[0].value.alerts ?? []);
  } else {
    setAlerts([]);
    errors.push(
      `Alerts: ${
        results[0].reason instanceof Error
          ? results[0].reason.message
          : "Unable to load alerts."
      }`
    );
  }

  if (results[1].status === "fulfilled") {
    setIncidents(results[1].value.incidents ?? []);
  } else {
    setIncidents([]);
    errors.push(
      `Incidents: ${
        results[1].reason instanceof Error
          ? results[1].reason.message
          : "Unable to load incidents."
      }`
    );
  }

  setRecordsError(errors.join("\n"));
  setLoadingRecords(false);
}

void loadRecords();

return () => {
  active = false;
};


}, []);

function changeOperation(value: Operation) {
setOperation(value);
setRecordId("");
setResult(null);
setError("");
}

async function runCopilot() {
if (!recordId) {
setError(`Select an existing ${selectedOperation.kind}.`);
return;
}


setLoading(true);
setError("");
setResult(null);

const endpoint = selectedOperation.endpoint.replace(
  "{id}",
  encodeURIComponent(recordId)
);
try {
  const response = await apiFetch<{
    message?: string;
    copilot?: unknown;
  }>(endpoint, { method: "POST" });

  setResult(response.copilot ?? response);
} catch (err) {
  setError(
    err instanceof Error
      ? err.message
      : "Copilot could not process this request."
  );
} finally {
  setLoading(false);
}


}

function recordLabel(record: RecordItem) {
const title = record.title || record.name || "Untitled record";
const details = [
record.severity,
record.status,
record.risk_score != null ? `Risk ${record.risk_score}` : null,
].filter(Boolean);


return `${title} — ${details.join(" · ") || record.id}`;


}

return ( <main style={pageStyle}>
<div style={{ maxWidth: 1050, margin: "0 auto" }}>
<Link href="/" style={{ color: "#83d8ef", fontSize: 13 }}>
← Back to dashboard </Link>


    <header style={{ margin: "24px 0" }}>
      <p style={eyebrow}>CYBERSHIELD SOC / SECURITY INTELLIGENCE</p>
      <h1 style={{ fontSize: 30, margin: "8px 0" }}>
        AI Security Copilot
      </h1>
      <p style={{ color: "#a9bec5", lineHeight: 1.7 }}>
        Investigate alerts and incidents, review remediation guidance,
        and generate security summaries using your existing Copilot engine.
      </p>
    </header>

    <section style={panelStyle}>
      <h2 style={{ fontSize: 19, marginTop: 0 }}>
        Investigation workspace
      </h2>

      <label style={labelStyle}>
        Copilot operation
        <select
          value={operation}
          onChange={(event) =>
            changeOperation(event.target.value as Operation)
          }
          style={inputStyle}
        >
          {operations.map((item) => (
            <option key={item.value} value={item.value}>
              {item.label}
            </option>
          ))}
        </select>
      </label>

      <p style={{ color: "#a9bec5", fontSize: 13, lineHeight: 1.7 }}>
        {selectedOperation.description}
      </p>

      <label style={labelStyle}>
        Select {selectedOperation.kind}
        <select
          value={recordId}
          onChange={(event) => {
            setRecordId(event.target.value);
            setResult(null);
            setError("");
          }}
          style={inputStyle}
          disabled={loadingRecords || records.length === 0}
        >
          <option value="">
            {loadingRecords
              ? "Loading records..."
              : records.length === 0
                ? `No ${selectedOperation.kind}s available`
                : `Choose an ${selectedOperation.kind}`}
          </option>
          {records.map((record) => (
            <option key={record.id} value={record.id}>
              {recordLabel(record)}
            </option>
          ))}
        </select>
      </label>

      {recordsError && (
        <div role="alert" style={errorStyle}>
          <strong>Some records could not be loaded</strong>
          <p style={{ whiteSpace: "pre-wrap", marginBottom: 0 }}>
            {recordsError}
          </p>
          <button
            type="button"
            onClick={() => window.location.reload()}
            style={secondaryButtonStyle}
          >
            Reload records
          </button>
        </div>
      )}

      {!loadingRecords && records.length > 0 && (
        <p style={{ color: "#8fa8b1", fontSize: 12 }}>
          {records.length} {selectedOperation.kind}
          {records.length === 1 ? "" : "s"} loaded. Only the latest 100
          records are available in this selector.
        </p>
      )}


      <button
        type="button"
        onClick={() => void runCopilot()}
        disabled={loading || loadingRecords || !recordId}
        style={{
          ...buttonStyle,
          opacity:
            loading || loadingRecords || !recordId ? 0.65 : 1,
        }}
      >
        {loading ? "Processing request..." : "Run Copilot"}
      </button>

      <p style={{ color: "#8fa8b1", fontSize: 12, lineHeight: 1.6 }}>
        Requires a valid signed-in session and access to the selected
        record. This operation does not create an incident or change
        its status.
      </p>
    </section>

    {error && (
      <section role="alert" style={errorStyle}>
        <strong>Request failed</strong>
        <p style={{ marginBottom: 0, whiteSpace: "pre-wrap" }}>{error}</p>
        {error.includes("404") && (
          <p>Check that the selected record still exists.</p>
        )}
        {error.includes("403") && (
          <p>
            Your account may not have permission to access this record.
            Use an authorized account; do not bypass backend access controls.
          </p>
        )}
      </section>
    )}

    {result !== null && (
      <section style={{ ...panelStyle, marginTop: 22 }}>
        <p style={eyebrow}>COPILOT RESULT</p>
        <h2 style={{ fontSize: 20, marginTop: 8 }}>
          {selectedOperation.label}
        </h2>
        <ResultView value={result} />
      </section>
    )}

    <section style={{ ...panelStyle, marginTop: 22 }}>
      <h2 style={{ fontSize: 16, marginTop: 0 }}>
        Available capabilities
      </h2>
      <div style={{ display: "grid", gap: 10 }}>
        {operations.map((item) => (
          <button
            key={item.value}
            onClick={() => changeOperation(item.value)}
            style={{
              textAlign: "left",
              padding: 12,
              borderRadius: 8,
              border:
                operation === item.value
                  ? "1px solid #4b9db0"
                  : "1px solid #29434a",
              background:
                operation === item.value ? "#19343e" : "#0b171c",
              color: "#e5eff2",
              cursor: "pointer",
            }}
          >
            <strong style={{ fontSize: 13 }}>{item.label}</strong>
            <p
              style={{
                margin: "5px 0 0",
                color: "#a9bec5",
                fontSize: 12,
              }}
            >
              {item.description}
            </p>
          </button>
        ))}
      </div>
    </section>
  </div>
</main>

);
}

function ResultView({ value }: { value: unknown }) {
if (typeof value === "string" || typeof value === "number") {
return <p style={{ lineHeight: 1.8 }}>{String(value)}</p>;
}

if (value === null || value === undefined) {
return <p style={{ color: "#a9bec5" }}>No result was returned.</p>;
}

if (Array.isArray(value)) {
if (value.length === 0) {
return <p style={{ color: "#a9bec5" }}>No items returned.</p>;
}


return (
  <div style={{ display: "grid", gap: 12 }}>
    {value.map((item, index) => (
      <div key={index} style={resultCardStyle}>
        <ResultView value={item} />
      </div>
    ))}
  </div>
);


}

if (typeof value === "object") {
const entries = Object.entries(value as Record<string, unknown>);


return (
  <div style={{ display: "grid", gap: 12, marginTop: 14 }}>
    {entries.map(([key, item]) => (
      <div key={key} style={resultCardStyle}>
        <h3
          style={{
            color: "#83d8ef",
            fontSize: 12,
            textTransform: "capitalize",
            margin: "0 0 8px",
          }}
        >
          {key.replace(/_/g, " ")}
        </h3>
        {item !== null && typeof item === "object" ? (
          <ResultView value={item} />
        ) : (
          <p
            style={{
              color: "#d4e2e6",
              fontSize: 13,
              lineHeight: 1.8,
              whiteSpace: "pre-wrap",
              overflowWrap: "anywhere",
              margin: 0,
            }}
          >
            {item === null || item === undefined ? "—" : String(item)}
          </p>
        )}
      </div>
    ))}
  </div>
);


}

return <pre style={rawResultStyle}>{String(value)}</pre>;
}

const pageStyle: React.CSSProperties = {
minHeight: "100vh",
background: "#0b151a",
color: "#e5eff2",
padding: "28px 20px",
fontFamily: "Arial, sans-serif",
};

const eyebrow: React.CSSProperties = {
color: "#83d8ef",
fontSize: 11,
fontWeight: 700,
letterSpacing: 2,
};

const panelStyle: React.CSSProperties = {
background: "#122128",
border: "1px solid #29434a",
borderRadius: 14,
padding: 20,
};

const labelStyle: React.CSSProperties = {
display: "flex",
flexDirection: "column",
gap: 8,
color: "#c4d5da",
fontSize: 13,
marginTop: 18,
};

const inputStyle: React.CSSProperties = {
width: "100%",
boxSizing: "border-box",
padding: "12px",
background: "#0b171c",
color: "#e5eff2",
border: "1px solid #35515a",
borderRadius: 8,
};

const buttonStyle: React.CSSProperties = {
marginTop: 18,
padding: "12px 17px",
background: "#1d8397",
color: "#ffffff",
border: 0,
borderRadius: 8,
fontWeight: 700,
cursor: "pointer",
};

const secondaryButtonStyle: React.CSSProperties = {
marginTop: 12,
padding: "9px 12px",
background: "#19343e",
color: "#e5eff2",
border: "1px solid #4b9db0",
borderRadius: 7,
cursor: "pointer",
};

const errorStyle: React.CSSProperties = {
marginTop: 18,
padding: 15,
borderRadius: 9,
background: "#48262b",
color: "#ffb7b7",
fontSize: 13,
lineHeight: 1.7,
};

const resultCardStyle: React.CSSProperties = {
padding: 14,
border: "1px solid #29434a",
borderRadius: 9,
background: "#0b171c",
minWidth: 0,
};

const rawResultStyle: React.CSSProperties = {
whiteSpace: "pre-wrap",
overflowWrap: "anywhere",
fontSize: 12,
lineHeight: 1.7,
padding: 14,
background: "#0b171c",
borderRadius: 8,
};
