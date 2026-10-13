
"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { apiFetch } from "@/lib/api";

type Technique = {
  id: string;
  name: string;
  description?: string | null;
  tactic?: string | null;
  url?: string | null;
};

type TechniqueResponse = {
  message: string;
  count: number;
  techniques: Technique[];
};

type DetailResponse = {
  message: string;
  technique: Technique;
};

export default function MitrePage() {
  const [techniques, setTechniques] = useState<Technique[]>([]);
  const [selected, setSelected] = useState<Technique | null>(null);
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [detailLoading, setDetailLoading] = useState(false);
  const [error, setError] = useState("");

  const loadTechniques = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      // API allows up to 100 techniques per request.
      const data = await apiFetch<TechniqueResponse>(
        "/mitre/techniques?limit=100"
      );
      setTechniques(data.techniques ?? []);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to load MITRE ATT&CK techniques."
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadTechniques();
  }, [loadTechniques]);

  async function openTechnique(item: Technique) {
    setSelected(item);
    setDetailLoading(true);
    setError("");

    try {
      const data = await apiFetch<DetailResponse>(
        `/mitre/techniques/${encodeURIComponent(item.id)}`
      );
      setSelected(data.technique);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to load technique details."
      );
    } finally {
      setDetailLoading(false);
    }
  }

  const filtered = techniques.filter((technique) => {
    const query = search.trim().toLowerCase();

    return (
      technique.id.toLowerCase().includes(query) ||
      technique.name.toLowerCase().includes(query) ||
      (technique.tactic ?? "").toLowerCase().includes(query) ||
      (technique.description ?? "").toLowerCase().includes(query)
    );
  });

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
      <div style={{ maxWidth: 1150, margin: "0 auto" }}>
        <Link href="/" style={{ color: "#83d8ef", fontSize: 13 }}>
          ← Back to dashboard
        </Link>

        <header style={{ margin: "24px 0" }}>
          <p style={eyebrow}>CYBERSHIELD SOC / THREAT INTELLIGENCE</p>
          <h1 style={{ fontSize: 30, margin: "8px 0" }}>
            MITRE ATT&CK Explorer
          </h1>
          <p style={{ color: "#a9bec5", lineHeight: 1.7 }}>
            Explore imported adversary tactics and techniques. Search by
            technique ID, name, tactic, or description.
          </p>
        </header>

        <section
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(160px, 1fr))",
            gap: 12,
            marginBottom: 22,
          }}
        >
          <Metric label="LOADED TECHNIQUES" value={String(techniques.length)} />
          <Metric label="SEARCH RESULTS" value={String(filtered.length)} />
          <Metric
            label="DATA SOURCE"
            value="Supabase"
          />
        </section>

        <section style={panel}>
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 12,
              flexWrap: "wrap",
            }}
          >
            <h2 style={{ margin: 0, fontSize: 18 }}>Technique library</h2>
            <button
              onClick={() => void loadTechniques()}
              disabled={loading}
              style={buttonStyle}
            >
              {loading ? "Loading..." : "Refresh"}
            </button>
          </div>

          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search T1110, Brute Force, Credential Access..."
            aria-label="Search MITRE techniques"
            style={{
              ...inputStyle,
              marginTop: 18,
              marginBottom: 16,
            }}
          />

          {error && (
            <div role="alert" style={noticeStyle}>
              {error}
            </div>
          )}

          {loading ? (
            <p style={{ color: "#a9bec5" }}>
              Loading techniques from your database...
            </p>
          ) : filtered.length === 0 ? (
            <p style={{ color: "#a9bec5", lineHeight: 1.7 }}>
              No techniques found. Try another search. This API returns at most
              100 records per request, so the current list may not include all
              imported techniques.
            </p>
          ) : (
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fit, minmax(250px, 1fr))",
                gap: 12,
              }}
            >
              {filtered.map((technique) => (
                <button
                  key={technique.id}
                  onClick={() => void openTechnique(technique)}
                  style={{
                    textAlign: "left",
                    background:
                      selected?.id === technique.id ? "#19343e" : "#0b171c",
                    color: "#e5eff2",
                    border:
                      selected?.id === technique.id
                        ? "1px solid #4b9db0"
                        : "1px solid #29434a",
                    borderRadius: 10,
                    padding: 15,
                    cursor: "pointer",
                  }}
                >
                  <span style={{ color: "#83d8ef", fontSize: 12 }}>
                    {technique.id}
                  </span>
                  <div style={{ fontSize: 15, fontWeight: 700, marginTop: 7 }}>
                    {technique.name}
                  </div>
                  <div style={{ color: "#a9bec5", fontSize: 12, marginTop: 8 }}>
                    {technique.tactic || "Tactic not specified"}
                  </div>
                </button>
              ))}
            </div>
          )}
        </section>

        {selected && (
          <section style={{ ...panel, marginTop: 20 }}>
            <p style={eyebrow}>SELECTED TECHNIQUE</p>
            {detailLoading ? (
              <p style={{ color: "#a9bec5" }}>Loading details...</p>
            ) : (
              <>
                <h2 style={{ fontSize: 22, marginBottom: 8 }}>
                  {selected.name}
                </h2>

                <p style={{ color: "#83d8ef" }}>{selected.id}</p>

                <Metric
                  label="TACTIC"
                  value={selected.tactic || "Not specified"}
                />

                <h3 style={{ fontSize: 14, marginTop: 22 }}>Description</h3>
                <p style={{ color: "#b8cbd1", lineHeight: 1.8 }}>
                  {selected.description || "No description is available."}
                </p>

                {selected.url && (
                  <a
                    href={selected.url}
                    target="_blank"
                    rel="noreferrer"
                    style={{
                      color: "#83d8ef",
                      display: "inline-block",
                      marginTop: 10,
                    }}
                  >
                    Open official MITRE ATT&CK reference ↗
                  </a>
                )}
              </>
            )}
          </section>
        )}
      </div>
    </main>
  );
}

function Metric({ label, value }: { label: string; value: string }) {
  return (
    <div
      style={{
        background: "#0b171c",
        border: "1px solid #29434a",
        borderRadius: 9,
        padding: 13,
        minWidth: 0,
      }}
    >
      <div style={{ color: "#8fa8b1", fontSize: 10 }}>{label}</div>
      <div
        style={{
          color: "#e5eff2",
          fontWeight: 700,
          fontSize: 17,
          marginTop: 7,
          overflowWrap: "anywhere",
        }}
      >
        {value}
      </div>
    </div>
  );
}

const eyebrow: React.CSSProperties = {
  color: "#83d8ef",
  fontSize: 11,
  fontWeight: 700,
  letterSpacing: 2,
};

const panel: React.CSSProperties = {
  background: "#122128",
  border: "1px solid #29434a",
  borderRadius: 14,
  padding: 20,
};

const inputStyle: React.CSSProperties = {
  width: "100%",
  boxSizing: "border-box",
  padding: "12px 13px",
  background: "#0b171c",
  color: "#e5eff2",
  border: "1px solid #35515a",
  borderRadius: 8,
};

const buttonStyle: React.CSSProperties = {
  padding: "10px 14px",
  background: "#1d8397",
  color: "#ffffff",
  border: 0,
  borderRadius: 7,
  fontWeight: 700,
  cursor: "pointer",
};

const noticeStyle: React.CSSProperties = {
  background: "#48262b",
  color: "#ffaaaa",
  borderRadius: 8,
  padding: 13,
  marginBottom: 15,
  fontSize: 13,
  lineHeight: 1.6,
};
