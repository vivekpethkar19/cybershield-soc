"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { usePathname, useRouter } from "next/navigation";
import {
  Activity,
  AlertTriangle,
  Bell,
  Bot,
  ChevronDown,
  CircleDot,
  Crosshair,
  Globe2,
  LayoutDashboard,
  Menu,
  MessageSquareText,
  Network,
  Radar,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Target,
  Terminal,
  X,
  Zap,
} from "lucide-react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import { getAnalyticsTrends, getSocDashboard } from "@/lib/analytics";
import { apiFetch } from "@/lib/api";
import { supabase } from "@/lib/supabase";

type DrawerType = "copilot" | "event" | "mitre" | null;

type SecurityEvent = {
  id: string;
  type: string;
  asset: string;
  severity: string;
  time: string;
  timestamp: string;
  source: string;
  username: string | null;
  source_ip: string | null;
  process_name: string | null;
  command: string | null;
  evidence: Record<string, unknown> | null;
};

type SecurityEventApiRecord = {
  id: string;
  event_type: string;
  source: string;
  timestamp: string;
  asset: string | null;
  username: string | null;
  source_ip: string | null;
  process_name: string | null;
  command: string | null;
  evidence: Record<string, unknown> | null;
  severity: string;
  created_at: string;
};

type SecurityEventsResponse = {
  count: number;
  events: SecurityEventApiRecord[];
};

type Technique = {
  id: string;
  name: string;
  tactic: string;
  description: string;
  url: string;
};

type Metric = {
  title: string;
  value: number;
  sub: string;
  icon: typeof Activity;
  target: string;
};

type DashboardData = {
  overview?: {
    total_security_events?: number;
    active_alerts?: number;
    total_alerts?: number;
    active_incidents?: number;
    total_incidents?: number;
    high_risk_items?: number;
    critical_risk_items?: number;
    total_vulnerabilities?: number;
    total_phishing_scans?: number;
  };
  breakdown?: {
    high_risk_alerts?: number;
  };
  risk_distribution?: {
    overall?: {
      medium?: number;
    };
  };
  detection?: {
    detection_rate?: number;
  };
  [key: string]: unknown;
};

const nav = [
  { label: "Command Center", icon: LayoutDashboard, href: "/" },
  { label: "Alerts", icon: ShieldAlert, href: "/alerts" },
  { label: "Incidents", icon: AlertTriangle, href: "/incidents" },
  { label: "Threat Detection", icon: Crosshair, href: "/detection" },
  { label: "Phishing Scanner", icon: Target, href: "/phishing" },
  { label: "Vulnerability", icon: ShieldCheck, href: "/vulnerability" },
  { label: "MITRE ATT&CK", icon: Network, href: "/mitre" },
  { label: "AI Copilot", icon: Bot, href: "/copilot" },
  { label: "Analytics", icon: Activity, href: "/analytics" },
  { label: "Reports", icon: Activity, href: "/reports" },
] as const;

function formatRelativeTime(value: string): string {
  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return "Time unavailable";
  }

  const seconds = Math.max(
    0,
    Math.floor((Date.now() - date.getTime()) / 1000)
  );

  if (seconds < 60) return "Just now";
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  if (seconds < 7 * 86400) return `${Math.floor(seconds / 86400)}d ago`;

  return date.toLocaleString([], {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function formatSourceLabel(source: string): string {
  const labels: Record<string, string> = {
    "automated-regression-test": "Automated Regression Test",
    "MITRE-ATTACK-TEST": "MITRE ATT&CK Test",
    "threat-detection-engine": "Threat Detection Engine",
    "correlation-engine": "Correlation Engine",
    "windows-security": "Windows Security",
    "windows-security-log": "Windows Security",
  };

  return labels[source] ?? source.replace(/[-_]+/g, " ");
}

function formatSeverity(value: string): string {
  const normalized = value.trim().toLowerCase();

  if (!normalized) return "UNKNOWN";

  return normalized.charAt(0).toUpperCase() + normalized.slice(1);
}

function Severity({ value }: { value: string }) {
  const normalized = value.toLowerCase();

  return (
    <span
      className={`severity ${normalized}`}
      aria-label={`Severity: ${formatSeverity(value)}`}
    >
      {formatSeverity(value)}
    </span>
  );
}

function LoadingScreen() {
  return (
    <main
      style={{
        minHeight: "100vh",
        display: "grid",
        placeItems: "center",
        background: "#02080b",
        color: "#2de7df",
        fontFamily: "monospace",
      }}
    >
      <div style={{ textAlign: "center" }}>
        <div
          style={{
            fontSize: "12px",
            letterSpacing: "2px",
            marginBottom: "8px",
          }}
        >
          CYBERSHIELD SOC
        </div>
        <div
          style={{
            fontSize: "9px",
            color: "#60777c",
            letterSpacing: "1px",
          }}
        >
          VERIFYING SECURE SESSION...
        </div>
      </div>
    </main>
  );
}

export default function Home() {
  const router = useRouter();
  const pathname = usePathname();

  const [authChecking, setAuthChecking] = useState(true);
  const [active, setActive] = useState("Command Center");
  const [drawer, setDrawer] = useState<DrawerType>(null);

  const [selectedEvent, setSelectedEvent] = useState<SecurityEvent | null>(
    null
  );
  const [selectedTechnique, setSelectedTechnique] =
    useState<Technique | null>(null);

  const [query, setQuery] = useState("");
  const [copilotLoading, setCopilotLoading] = useState(false);
  const [copilotResponse, setCopilotResponse] = useState("");
  const [copilotError, setCopilotError] = useState("");
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [eventsLoading, setEventsLoading] = useState(true);
  const [eventsError, setEventsError] = useState<string | null>(null);

  const [mobileOpen, setMobileOpen] = useState(false);
  const [profileMenuOpen, setProfileMenuOpen] = useState(false);
  const [signingOut, setSigningOut] = useState(false);
  const [signOutError, setSignOutError] = useState("");

  const [range, setRange] = useState("Last 30 Days");
  const [techniques, setTechniques] = useState<Technique[]>([]);
  const [techniquesLoading, setTechniquesLoading] = useState(true);
  const [techniquesError, setTechniquesError] = useState<string | null>(null);

  const [trendData, setTrendData] = useState<{ t: string; v: number }[]>([]);
  const [trendLoading, setTrendLoading] = useState(true);
  const [trendError, setTrendError] = useState<string | null>(null);

  const [dashboard, setDashboard] = useState<DashboardData | null>(null);
  const [dashboardLoading, setDashboardLoading] = useState(true);
  const [dashboardError, setDashboardError] = useState<string | null>(null);

  // Authentication guard: keep the dashboard private.
  useEffect(() => {
    let mounted = true;

    async function checkAuthentication() {
      try {
        const {
          data: { session },
          error,
        } = await supabase.auth.getSession();

        if (error) throw error;
        if (!mounted) return;

        if (!session) {
          router.replace("/login");
          return;
        }

        setAuthChecking(false);
      } catch (error) {
        console.error("Authentication check failed:", error);

        if (mounted) {
          router.replace("/login");
        }
      }
    }

    void checkAuthentication();

    const {
      data: { subscription },
    } = supabase.auth.onAuthStateChange((_event, session) => {
      if (!session) {
        router.replace("/login");
      }
    });

    return () => {
      mounted = false;
      subscription.unsubscribe();
    };
  }, [router]);

  const runCopilotAction = async (
    action: "high-risk-alerts" | "active-incidents"
  ) => {
    setCopilotLoading(true);
    setCopilotError("");
    setCopilotResponse("");

    try {
      if (action === "high-risk-alerts") {
        const response = await apiFetch<{
          alerts: Array<{
            id: string;
            severity?: string;
            title?: string;
            name?: string;
          }>;
        }>("/alerts?limit=100");

        const alerts = response.alerts ?? [];
        const highRisk = alerts.filter((alert) =>
          ["high", "critical"].includes((alert.severity ?? "").toLowerCase())
        );

        if (!highRisk.length) {
          setCopilotResponse("No high-risk or critical alerts were found.");
          return;
        }

        const results = await Promise.all(
          highRisk.slice(0, 5).map(async (alert) => {
            const result = await apiFetch<{ copilot?: unknown }>(
              `/copilot/alerts/${alert.id}/explain`,
              { method: "POST" }
            );

            return {
              alert: alert.title ?? alert.name ?? alert.id,
              analysis: result.copilot ?? result,
            };
          })
        );

        setCopilotResponse(JSON.stringify(results, null, 2));
      } else {
        const response = await apiFetch<{
          incidents: Array<{
            id: string;
            status?: string;
            title?: string;
            name?: string;
          }>;
        }>("/incidents?limit=100");

        const activeIncidents = (response.incidents ?? []).filter(
          (incident) =>
            !["resolved", "closed"].includes(
              (incident.status ?? "").toLowerCase()
            )
        );

        if (!activeIncidents.length) {
          setCopilotResponse("No active incidents were found.");
          return;
        }

        const results = await Promise.all(
          activeIncidents.slice(0, 5).map(async (incident) => {
            const result = await apiFetch<{ copilot?: unknown }>(
              `/copilot/incidents/${incident.id}/summary`,
              { method: "POST" }
            );

            return {
              incident: incident.title ?? incident.name ?? incident.id,
              analysis: result.copilot ?? result,
            };
          })
        );

        setCopilotResponse(JSON.stringify(results, null, 2));
      }
    } catch (error) {
      setCopilotError(
        error instanceof Error ? error.message : "Copilot request failed."
      );
    } finally {
      setCopilotLoading(false);
    }
  };

  const handleSignOut = useCallback(async () => {
    if (signingOut) return;

    setSigningOut(true);
    setSignOutError("");

    try {
      const { error } = await supabase.auth.signOut();

      if (error) throw error;

      setProfileMenuOpen(false);
      router.replace("/login");
    } catch (error) {
      setSignOutError(
        error instanceof Error
          ? error.message
          : "Unable to sign out. Please try again."
      );
      setSigningOut(false);
    }
  }, [router, signingOut]);

  // Derive the highlighted sidebar item from the current route.
  useEffect(() => {
    const matched = nav.find((item) => item.href === pathname);

    if (matched) {
      setActive(matched.label);
    }
  }, [pathname]);

  // Load MITRE ATT&CK techniques from the backend.
  useEffect(() => {
    if (authChecking) return;

    let cancelled = false;

    async function loadTechniques() {
      try {
        setTechniquesLoading(true);
        setTechniquesError(null);

        const response = await apiFetch<{
          message?: string;
          count?: number;
          techniques?: Technique[];
        }>("/mitre/techniques?limit=20");

        if (!cancelled) {
          setTechniques(response.techniques ?? []);
        }
      } catch (error) {
        console.error("MITRE techniques loading error:", error);

        if (!cancelled) {
          setTechniquesError(
            error instanceof Error
              ? error.message
              : "Unable to load MITRE ATT&CK techniques."
          );
        }
      } finally {
        if (!cancelled) {
          setTechniquesLoading(false);
        }
      }
    }

    void loadTechniques();

    return () => {
      cancelled = true;
    };
  }, [authChecking]);

  // Load security events from the backend.
  useEffect(() => {
    if (authChecking) return;

    let cancelled = false;

    async function loadSecurityEvents() {
      try {
        setEventsLoading(true);
        setEventsError(null);

        const response = await apiFetch<SecurityEventsResponse>("/events");
        const records = Array.isArray(response.events) ? response.events : [];

        const normalized: SecurityEvent[] = records.map((record) => ({
          id: record.id,
          type: record.event_type || "UNKNOWN_EVENT",
          asset: record.asset || "Unspecified asset",
          severity: (record.severity || "unknown").toUpperCase(),
          time: formatRelativeTime(record.timestamp || record.created_at),
          timestamp: record.timestamp || record.created_at,
          source: record.source || "Unknown source",
          username: record.username,
          source_ip: record.source_ip,
          process_name: record.process_name,
          command: record.command,
          evidence: record.evidence,
        }));

        if (!cancelled) {
          setEvents(normalized);
        }
      } catch (error) {
        console.error("CyberShield SOC security events loading error:", error);

        if (!cancelled) {
          setEventsError(
            error instanceof Error
              ? error.message
              : "Unable to load security events."
          );
        }
      } finally {
        if (!cancelled) {
          setEventsLoading(false);
        }
      }
    }

    void loadSecurityEvents();

    return () => {
      cancelled = true;
    };
  }, [authChecking]);

  // Load event trends for the selected time window.
  useEffect(() => {
    if (authChecking) return;

    let cancelled = false;

    async function loadTrends() {
      try {
        setTrendLoading(true);
        setTrendError(null);

        const trendDays = range === "Last 7 Days" ? 7 : 30;
        const response = await getAnalyticsTrends(trendDays);

        const rows =
          response?.trends?.daily_trends ??
          response?.daily_trends ??
          response?.data?.daily_trends ??
          (Array.isArray(response?.trends) ? response.trends : []);

        const normalized = Array.isArray(rows)
          ? rows.map((item: any) => ({
              t:
                typeof item.date === "string"
                  ? new Date(`${item.date}T00:00:00`).toLocaleDateString([], {
                      month: "short",
                      day: "numeric",
                    })
                  : String(item.label ?? item.day ?? item.period ?? ""),
              v: Number(
                item.security_events ??
                  item.events ??
                  item.count ??
                  item.total ??
                  item.value ??
                  0
              ),
            }))
          : [];

        if (!cancelled) {
          setTrendData(normalized);
        }
      } catch (error) {
        console.error("CyberShield SOC trend error:", error);

        if (!cancelled) {
          setTrendData([]);
          setTrendError(
            error instanceof Error
              ? error.message
              : "Trend data is temporarily unavailable."
          );
        }
      } finally {
        if (!cancelled) {
          setTrendLoading(false);
        }
      }
    }

    void loadTrends();

    return () => {
      cancelled = true;
    };
  }, [authChecking, range]);

  // Load dashboard metrics from FastAPI.
  useEffect(() => {
    if (authChecking) return;

    let cancelled = false;

    async function loadDashboard() {
      try {
        setDashboardLoading(true);
        setDashboardError(null);

        const data = await getSocDashboard();

        if (!cancelled) {
          setDashboard((data.dashboard ?? data) as DashboardData);
        }
      } catch (error) {
        console.error("SOC dashboard loading error:", error);

        if (!cancelled) {
          setDashboardError(
            error instanceof Error
              ? error.message
              : "Unable to load SOC dashboard data."
          );
        }
      } finally {
        if (!cancelled) {
          setDashboardLoading(false);
        }
      }
    }

    void loadDashboard();

    return () => {
      cancelled = true;
    };
  }, [authChecking]);

  const filteredEvents = useMemo(() => {
    const q = query.trim().toLowerCase();

    if (!q) return events;

    return events.filter((event) =>
      [
        event.id,
        event.type,
        event.asset,
        event.severity,
        event.source,
        formatSourceLabel(event.source),
        event.username ?? "",
        event.source_ip ?? "",
        event.process_name ?? "",
        event.command ?? "",
      ]
        .join(" ")
        .toLowerCase()
        .includes(q)
    );
  }, [query, events]);

  const openEvent = useCallback((event: SecurityEvent) => {
    setSelectedEvent(event);
    setDrawer("event");
  }, []);

  const navigateTo = useCallback(
    (label: string, href: string) => {
      setMobileOpen(false);
      setActive(label);

      if (href === "/") {
        router.push("/");
        return;
      }

      router.push(href);
    },
    [router]
  );

  const metrics: Metric[] = [
    {
      title: "SECURITY EVENTS",
      value: dashboard?.overview?.total_security_events ?? 0,
      sub: "LIVE TELEMETRY",
      icon: Activity,
      target: "Analytics",
    },
    {
      title: "ACTIVE ALERTS",
      value: dashboard?.overview?.active_alerts ?? 0,
      sub: `${dashboard?.overview?.total_alerts ?? 0} TOTAL`,
      icon: ShieldAlert,
      target: "Alerts",
    },
    {
      title: "ACTIVE INCIDENTS",
      value: dashboard?.overview?.active_incidents ?? 0,
      sub: `${dashboard?.overview?.total_incidents ?? 0} TOTAL`,
      icon: AlertTriangle,
      target: "Incidents",
    },
    {
      title: "HIGH-RISK ITEMS",
      value: dashboard?.overview?.high_risk_items ?? 0,
      sub: `${dashboard?.overview?.critical_risk_items ?? 0} CRITICAL`,
      icon: Zap,
      target: "Analytics",
    },
  ];

  const closeDrawer = useCallback(() => {
    setDrawer(null);
  }, []);

  useEffect(() => {
    if (!drawer) return;

    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        closeDrawer();
      }
    }

    window.addEventListener("keydown", handleKeyDown);

    return () => {
      window.removeEventListener("keydown", handleKeyDown);
    };
  }, [drawer, closeDrawer]);

  if (authChecking) {
    return <LoadingScreen />;
  }

  return (
    <main className="soc-shell">
      <div className="ambient ambient-a" />
      <div className="ambient ambient-b" />

      <aside className={`sidebar ${mobileOpen ? "mobile-open" : ""}`}>
        <div className="brand">
          <div className="brand-icon">
            <Shield size={20} />
          </div>
          <div>
            <strong>CYBERSHIELD</strong>
            <span>SOC PLATFORM</span>
          </div>
        </div>

        <div className="sidebar-label">OPERATIONS</div>

        <nav aria-label="Main navigation">
          {nav.map(({ label, icon: Icon, href }) => (
            <button
              key={label}
              type="button"
              className={`nav-item ${active === label ? "active" : ""}`}
              aria-current={active === label ? "page" : undefined}
              onClick={() => navigateTo(label, href)}
            >
              <Icon size={17} />
              <span>{label}</span>

              {label === "Alerts" && (
                <b>{dashboard?.overview?.total_alerts ?? 0}</b>
              )}

              {label === "Incidents" && (
                <b>{dashboard?.overview?.total_incidents ?? 0}</b>
              )}
            </button>
          ))}
        </nav>

        <div className="sidebar-spacer" />

        <button
          type="button"
          className="nav-item"
          onClick={() => {
            setMobileOpen(false);
            setActive("Security Controls");
          }}
        >
          <Settings size={17} />
          <span>Security Controls</span>
        </button>

        <div className="analyst">
          <div className="avatar">V</div>
          <div>
            <strong>Security Analyst</strong>
            <small>
              <i /> Online
            </small>
          </div>
        </div>
      </aside>

      {mobileOpen && (
        <button
          type="button"
          className="sidebar-backdrop"
          aria-label="Close navigation menu"
          onClick={() => setMobileOpen(false)}
        />
      )}

      <section className="main-area">
        <header className="topbar">
          <button
            type="button"
            className="mobile-menu"
            aria-label={mobileOpen ? "Close menu" : "Open menu"}
            aria-expanded={mobileOpen}
            onClick={() => setMobileOpen((open) => !open)}
          >
            {mobileOpen ? <X size={19} /> : <Menu size={19} />}
          </button>

          <div className="top-logo">
            <span />
            CYBERSHIELD <em>SOC</em>
          </div>

          <div className="filters">
            <button type="button" title="Current team">
              Team: Global SOC <ChevronDown size={12} />
            </button>
            <button type="button" title="Current region">
              Region: Asia Pacific <ChevronDown size={12} />
            </button>
            <button
              type="button"
              aria-label={`Change time range. Current range: ${range}`}
              onClick={() =>
                setRange((current) =>
                  current === "Last 7 Days" ? "Last 30 Days" : "Last 7 Days"
                )
              }
            >
              Time: {range} <ChevronDown size={12} />
            </button>
            <button type="button" title="Threat framework">
              Threat: MITRE ATT&CK <ChevronDown size={12} />
            </button>
          </div>

          <div className="top-actions">
            <label className="search">
              <Search size={14} />
              <input
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="Search security data..."
                aria-label="Search security events"
              />
              <kbd>/</kbd>
            </label>

            <button
              type="button"
              className="icon-button"
              aria-label="Notifications"
              title="Notifications"
            >
              <Bell size={16} />
              <i />
            </button>

            <div className="profile-menu-container">
              <button
                type="button"
                className="avatar"
                aria-label="Open user menu"
                aria-expanded={profileMenuOpen}
                onClick={() => {
                  setProfileMenuOpen((open) => !open);
                  setSignOutError("");
                }}
              >
                V
              </button>

              {profileMenuOpen && (
                <div className="profile-menu">
                  <div className="profile-menu-heading">
                    <strong>Security Analyst</strong>
                    <small>CyberShield SOC</small>
                  </div>

                  {signOutError && (
                    <p role="alert" className="profile-menu-error">
                      {signOutError}
                    </p>
                  )}

                  <button
                    type="button"
                    className="profile-menu-signout"
                    onClick={handleSignOut}
                    disabled={signingOut}
                  >
                    {signingOut ? "Signing out..." : "Sign out"}
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>

        <div className="content">
          <div className="page-heading">
            <div>
              <div className="eyebrow">
                <CircleDot size={10} />
                SECURITY OPERATIONS CENTER
              </div>
              <h1>Command Center</h1>
              <p>
                Real-time threat intelligence, detection and incident response.
              </p>
            </div>

            <div className="system-status">
              <span>
                <i />
                Detection Engine Online
              </span>
              <span>
                API{" "}
                <b>
                  {dashboardLoading
                    ? "LOADING"
                    : dashboardError
                      ? "ERROR"
                      : "CONNECTED"}
                </b>
              </span>
            </div>
          </div>

          {dashboardError && (
            <div
              role="alert"
              style={{
                marginBottom: 12,
                padding: "12px 14px",
                border: "1px solid rgba(255,93,104,.35)",
                borderRadius: 8,
                background: "rgba(255,93,104,.06)",
                color: "#ff9ca3",
                fontSize: 11,
              }}
            >
              <strong>SOC API connection failed</strong>
              <div style={{ marginTop: 5, color: "#b5a0a3" }}>
                {dashboardError}
              </div>
            </div>
          )}

          <section className="hero-grid">
            <div className="panel threat-field">
              <div className="panel-head">
                <div>
                  <small>LIVE SECURITY FIELD</small>
                  <h2>Threat Activity Network</h2>
                </div>
                <span className="live-button">
                  <i /> LIVE
                </span>
              </div>

              <div className="network-stage">
                <div className="network-grid" />
                <div className="globe">
                  <div className="globe-ring r1" />
                  <div className="globe-ring r2" />
                  <div className="globe-ring r3" />
                  <div className="globe-core">
                    <Shield size={37} />
                    <span>SECURE</span>
                  </div>
                </div>

                {Array.from({ length: 18 }).map((_, index) => (
                  <span
                    key={index}
                    className="signal"
                    style={{
                      left: `${12 + ((index * 31) % 76)}%`,
                      top: `${13 + ((index * 43) % 70)}%`,
                      animationDelay: `${-(index * 0.35)}s`,
                    }}
                  />
                ))}

                <span className="network-line line-1" />
                <span className="network-line line-2" />
                <span className="network-line line-3" />

                <div className="field-stat">
                  <small>NORMALIZED EVENT STREAM</small>
                  <strong>
                    {dashboard?.overview?.total_security_events ?? 0}
                  </strong>
                  <span>security events analyzed</span>
                </div>
              </div>
            </div>

            <div className="panel radar-panel">
              <div className="panel-head">
                <div>
                  <small>GLOBAL THREAT RADAR</small>
                  <h2>Risk Posture</h2>
                </div>
                <Radar size={17} />
              </div>

              <div className="radar">
                <div className="radar-ring rr1" />
                <div className="radar-ring rr2" />
                <div className="radar-ring rr3" />
                <div className="radar-cross h" />
                <div className="radar-cross v" />
                <div className="radar-sweep" />
                <span className="blip blip-a" />
                <span className="blip blip-b" />
                <span className="blip blip-c" />

                <div className="radar-value">
                  <small>HIGH RISK</small>
                  <strong>{dashboard?.overview?.high_risk_items ?? 0}</strong>
                  <span>ACTIVE ITEMS</span>
                </div>
              </div>

              <div className="radar-legend">
                <span>
                  <i className="critical-dot" />
                  Critical <b>{dashboard?.overview?.critical_risk_items ?? 0}</b>
                </span>
                <span>
                  <i className="high-dot" />
                  High <b>{dashboard?.breakdown?.high_risk_alerts ?? 0}</b>
                </span>
                <span>
                  <i className="medium-dot" />
                  Medium{" "}
                  <b>{dashboard?.risk_distribution?.overall?.medium ?? 0}</b>
                </span>
              </div>
            </div>
          </section>

          <section className="metrics" aria-label="SOC overview metrics">
            {metrics.map(({ title, value, sub, icon: Icon, target }) => (
              <button
                key={title}
                type="button"
                className="metric-card"
                onClick={() => {
                  const targetRoute = nav.find((item) => item.label === target);
                  if (targetRoute) navigateTo(target, targetRoute.href);
                }}
                aria-label={`${title}: ${dashboardLoading ? "loading" : value}. Open ${target}`}
              >
                <div className="metric-icon">
                  <Icon size={16} />
                </div>
                <div>
                  <small>{title}</small>
                  <strong>{dashboardLoading ? "—" : value}</strong>
                  <span>{sub}</span>
                </div>
                <div className="metric-arrow" aria-hidden="true">
                  ↗
                </div>
              </button>
            ))}
          </section>

          <section className="lower-grid">
            <div className="panel activity-panel">
              <div className="panel-head">
                <div>
                  <small>THREAT DETECTION</small>
                  <h2>Event Activity</h2>
                </div>
                <button
                  type="button"
                  className="panel-action"
                  onClick={() => navigateTo("Analytics", "/analytics")}
                >
                  View all ↗
                </button>
              </div>

              <div className="chart-wrap" style={{ position: "relative" }}>
                {trendLoading && (
                  <div
                    role="status"
                    style={{
                      position: "absolute",
                      inset: 0,
                      display: "grid",
                      placeItems: "center",
                      color: "#789096",
                      fontSize: 11,
                      letterSpacing: 1,
                      pointerEvents: "none",
                      zIndex: 2,
                    }}
                  >
                    LOADING LIVE EVENT TELEMETRY...
                  </div>
                )}

                {!trendLoading && trendError && (
                  <div
                    role="status"
                    style={{
                      position: "absolute",
                      inset: 0,
                      display: "grid",
                      placeItems: "center",
                      color: "#789096",
                      fontSize: 11,
                      textAlign: "center",
                      padding: 16,
                      pointerEvents: "none",
                      zIndex: 1,
                    }}
                  >
                    TREND DATA UNAVAILABLE
                  </div>
                )}

                {!trendLoading &&
                  !trendError &&
                  trendData.length > 0 &&
                  trendData.every((item) => item.v === 0) && (
                    <div
                      role="status"
                      style={{
                        position: "absolute",
                        inset: 0,
                        display: "grid",
                        placeItems: "center",
                        color: "#789096",
                        fontSize: 11,
                        textAlign: "center",
                        padding: 16,
                        pointerEvents: "none",
                        zIndex: 1,
                      }}
                    >
                      NO SECURITY EVENTS RECORDED IN THIS{" "}
                      {range === "Last 7 Days" ? "7-DAY" : "30-DAY"} PERIOD
                    </div>
                  )}

                {!trendLoading && !trendError && trendData.length === 0 && (
                  <div
                    role="status"
                    style={{
                      position: "absolute",
                      inset: 0,
                      display: "grid",
                      placeItems: "center",
                      color: "#789096",
                      fontSize: 11,
                      pointerEvents: "none",
                      zIndex: 1,
                    }}
                  >
                    NO TREND DATA AVAILABLE
                  </div>
                )}

                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={trendData}>
                    <defs>
                      <linearGradient
                        id="eventFill"
                        x1="0"
                        y1="0"
                        x2="0"
                        y2="1"
                      >
                        <stop
                          offset="0%"
                          stopColor="#20e4dc"
                          stopOpacity={0.28}
                        />
                        <stop offset="100%" stopColor="#20e4dc" stopOpacity={0} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid stroke="#17313a" vertical={false} />
                    <XAxis
                      dataKey="t"
                      stroke="#52666c"
                      tick={{ fontSize: 10 }}
                      axisLine={false}
                      tickLine={false}
                      minTickGap={12}
                    />
                    <YAxis
                      stroke="#52666c"
                      tick={{ fontSize: 10 }}
                      axisLine={false}
                      tickLine={false}
                      width={28}
                      allowDecimals={false}
                    />
                    <Tooltip
                      contentStyle={{
                        background: "#081317",
                        border: "1px solid #21424a",
                        borderRadius: 8,
                        color: "#dcebed",
                        fontSize: 12,
                      }}
                      labelStyle={{ color: "#20e4dc" }}
                      formatter={(value) => [value, "Security events"]}
                    />
                    <Area
                      type="monotone"
                      dataKey="v"
                      name="Security events"
                      stroke="#31e6df"
                      strokeWidth={2}
                      fill="url(#eventFill)"
                      activeDot={{ r: 4 }}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>

              <div className="activity-footer">
                <span>
                  <i />
                  {dashboard?.overview?.total_security_events ?? 0} events
                  analyzed
                </span>
                <span>
                  Detection rate{" "}
                  <b>{dashboard?.detection?.detection_rate ?? 0}%</b>
                </span>
                <span>Window {range}</span>
              </div>
            </div>

            <div className="panel copilot-panel">
              <div className="panel-head">
                <div>
                  <small>AI SECURITY COPILOT</small>
                  <h2>CyberShield Intelligence</h2>
                </div>
                <Sparkles size={16} />
              </div>

              <div className="copilot-body">
                <div className="ai-orb">
                  <Bot size={22} />
                </div>
                <h3>Ask your security copilot</h3>
                <p>
                  Investigate alerts, explain threats, summarize incidents and
                  recommend response actions.
                </p>
                <button
                  type="button"
                  className="copilot-open"
                  onClick={() => setDrawer("copilot")}
                >
                  <MessageSquareText size={15} />
                  Open AI Investigation
                  <span>↗</span>
                </button>
                <div className="prompt-row">
                  <button type="button" onClick={() => setDrawer("copilot")}>
                    Explain high-risk alerts
                  </button>
                  <button type="button" onClick={() => setDrawer("copilot")}>
                    Investigate incidents
                  </button>
                </div>
              </div>
            </div>
          </section>

          <section className="bottom-grid">
            <div className="panel event-panel">
              <div className="panel-head">
                <div>
                  <small>LIVE TELEMETRY</small>
                  <h2>Recent Security Events</h2>
                </div>
                <span className="event-count">
                  {eventsLoading
                    ? "LOADING"
                    : `${filteredEvents.length} MATCHED`}
                </span>
              </div>

              {eventsError && (
                <div
                  className="technique-message"
                  role="alert"
                  style={{ padding: "12px 16px" }}
                >
                  Unable to load security events: {eventsError}
                </div>
              )}

              <div className="event-list">
                {eventsLoading && (
                  <p
                    className="technique-message"
                    style={{ padding: "12px 16px" }}
                  >
                    Loading live security events...
                  </p>
                )}

                {!eventsLoading &&
                  !eventsError &&
                  filteredEvents.length === 0 && (
                    <p
                      className="technique-message"
                      style={{ padding: "12px 16px" }}
                    >
                      {events.length === 0
                        ? "No security events have been returned by the API."
                        : "No events match your search."}
                    </p>
                  )}

                {!eventsLoading &&
                  filteredEvents.map((event) => (
                    <button
                      key={event.id}
                      type="button"
                      className="event-row"
                      onClick={() => openEvent(event)}
                      aria-label={`Inspect ${event.type} event from ${formatSourceLabel(event.source)}, severity ${formatSeverity(event.severity)}`}
                    >
                      <div className="event-icon">
                        <Terminal size={14} />
                      </div>

                      <div className="event-main">
                        <strong>{event.type.replace(/_/g, " ")}</strong>
                        <span title={event.asset}>{event.asset}</span>
                      </div>

                      <div className="event-risk">
                        <span
                          title={event.source}
                          style={{
                            display: "block",
                            maxWidth: "180px",
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                          }}
                        >
                          {formatSourceLabel(event.source)}
                        </span>
                        <small>SOURCE</small>
                      </div>

                      <Severity value={event.severity} />

                      <time
                        dateTime={event.timestamp}
                        title={new Date(event.timestamp).toLocaleString()}
                      >
                        {event.time}
                      </time>

                      <span className="row-arrow" aria-hidden="true">
                        ›
                      </span>
                    </button>
                  ))}
              </div>
            </div>

            <div className="panel mitre-panel">
              <div className="panel-head">
                <div>
                  <small>ADVERSARY BEHAVIOR</small>
                  <h2>MITRE ATT&CK</h2>
                </div>
                <button
                  type="button"
                  className="panel-action"
                  onClick={() => navigateTo("MITRE ATT&CK", "/mitre")}
                >
                  Explorer ↗
                </button>
              </div>

              <div className="technique-list">
                {techniquesLoading && (
                  <p className="technique-message">
                    Loading live MITRE ATT&CK techniques...
                  </p>
                )}

                {techniquesError && (
                  <p className="technique-message" role="alert">
                    Unable to load techniques: {techniquesError}
                  </p>
                )}

                {!techniquesLoading &&
                  !techniquesError &&
                  techniques.length === 0 && (
                    <p className="technique-message">
                      No MITRE techniques found.
                    </p>
                  )}

                {techniques.map((technique) => (
                  <button
                    key={technique.id}
                    type="button"
                    className="technique"
                    onClick={() => {
                      setSelectedTechnique(technique);
                      setDrawer("mitre");
                    }}
                  >
                    <div>
                      <strong>{technique.id}</strong>
                      <span>{technique.name}</span>
                    </div>
                    <small>{technique.tactic}</small>
                  </button>
                ))}
              </div>
            </div>
          </section>

          <div className="dev-banner">
            <Globe2 size={14} />
            <span>
              <b>CyberShield SOC</b> · Live backend analytics integration.
            </span>
            <span className="dev-end">
              {dashboard
                ? `${dashboard.overview?.total_security_events ?? 0} events · ${
                    dashboard.overview?.total_alerts ?? 0
                  } alerts · ${
                    dashboard.overview?.total_incidents ?? 0
                  } incidents · ${
                    dashboard.overview?.total_vulnerabilities ?? 0
                  } vulnerabilities · ${
                    dashboard.overview?.total_phishing_scans ?? 0
                  } phishing scans`
                : "Loading live SOC data..."}
            </span>
          </div>
        </div>
      </section>

      {drawer && (
        <div
          className="drawer-backdrop"
          onClick={closeDrawer}
          role="presentation"
        >
          <aside
            className="drawer"
            role="dialog"
            aria-modal="true"
            aria-label={
              drawer === "copilot"
                ? "CyberShield Intelligence"
                : drawer === "event"
                  ? "Security event details"
                  : "MITRE ATT&CK technique details"
            }
            onClick={(event) => event.stopPropagation()}
          >
            <div className="drawer-head">
              <div>
                <small>
                  {drawer === "copilot"
                    ? "AI SECURITY COPILOT"
                    : drawer === "event"
                      ? "EVENT INVESTIGATION"
                      : "MITRE ATT&CK"}
                </small>
                <h2>
                  {drawer === "copilot"
                    ? "CyberShield Intelligence"
                    : drawer === "event"
                      ? "Security Event"
                      : selectedTechnique?.id}
                </h2>
              </div>
              <button
                type="button"
                aria-label="Close details"
                onClick={closeDrawer}
              >
                <X size={18} />
              </button>
            </div>

            {drawer === "copilot" && (
              <div className="drawer-content">
                <div className="drawer-ai">
                  <Bot size={24} />
                  <div>
                    <strong>Investigation assistant</strong>
                    <span>Ready to analyze your SOC data</span>
                  </div>
                </div>

                <div className="chat-bubble">
                  What should I investigate first?
                </div>

                <button
                  type="button"
                  className="ai-suggestion"
                  onClick={() => void runCopilotAction("high-risk-alerts")}
                  disabled={copilotLoading}
                  style={{
                    width: "100%",
                    textAlign: "left",
                    background: "transparent",
                    border: "1px solid #1a3c44",
                    borderRadius: 8,
                    padding: 10,
                    cursor: "pointer",
                    color: "#dcebed",
                    marginBottom: 8,
                  }}
                >
                  Analyze the current high-risk alerts and explain their evidence.
                </button>

                <button
                  type="button"
                  className="ai-suggestion"
                  onClick={() => void runCopilotAction("active-incidents")}
                  disabled={copilotLoading}
                  style={{
                    width: "100%",
                    textAlign: "left",
                    background: "transparent",
                    border: "1px solid #1a3c44",
                    borderRadius: 8,
                    padding: 10,
                    cursor: "pointer",
                    color: "#dcebed",
                    marginBottom: 12,
                  }}
                >
                  Summarize active incidents requiring analyst attention.
                </button>

                {copilotLoading && (
                  <p className="technique-message">Analyzing SOC records...</p>
                )}

                {copilotError && (
                  <p className="technique-message" role="alert">
                    {copilotError}
                  </p>
                )}

                {copilotResponse && (
  <div
    style={{
      display: "flex",
      flexDirection: "column",
      gap: 12,
      maxHeight: 440,
      overflowY: "auto",
      padding: "4px 2px",
    }}
  >
    {(() => {
      let records: unknown[];

      try {
        const parsed: unknown = JSON.parse(copilotResponse);
        records = Array.isArray(parsed) ? parsed : [parsed];
      } catch {
        return (
          <div className="technique-message">
            {copilotResponse}
          </div>
        );
      }

      return records.map((record, index) => {
        const item = record as Record<string, any>;
        const analysis = (item.analysis ?? item) as Record<string, any>;
        const risk = (analysis.risk_explanation ?? {}) as Record<string, any>;
        const evidence = (analysis.evidence ?? {}) as Record<string, any>;
        const techniques = Array.isArray(analysis.mitre_context)
          ? analysis.mitre_context
          : [];
        const actions = Array.isArray(analysis.recommended_actions)
          ? analysis.recommended_actions
          : [];

        const severity = String(
          risk.severity ?? analysis.severity ?? "Information"
        );
        const isHighRisk = ["high", "critical"].includes(
          severity.toLowerCase()
        );

        return (
          <div
            key={String(item.alert ?? item.incident ?? index)}
            style={{
              border: "1px solid #29434a",
              borderRadius: 12,
              padding: 14,
              background: "#101d23",
              color: "#e5eff2",
            }}
          >
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "flex-start",
                gap: 10,
                flexWrap: "wrap",
              }}
            >
              <strong style={{ fontSize: 14, flex: "1 1 180px" }}>
                {String(
                  item.alert ??
                    item.incident ??
                    analysis.title ??
                    `Investigation ${index + 1}`
                )}
              </strong>

              <span
                style={{
                  fontSize: 10,
                  fontWeight: 700,
                  padding: "5px 8px",
                  borderRadius: 6,
                  background: isHighRisk ? "#49252b" : "#203b36",
                  color: isHighRisk ? "#ff9b9b" : "#9ce5c7",
                  textTransform: "uppercase",
                }}
              >
                {severity}
              </span>
            </div>

            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fit, minmax(110px, 1fr))",
                gap: 8,
                marginTop: 12,
              }}
            >
              <div>
                <small style={{ color: "#8fa8b1" }}>RISK SCORE</small>
                <div style={{ fontSize: 20, fontWeight: 700 }}>
                  {risk.risk_score ?? analysis.risk_score ?? "—"}
                  {risk.risk_score != null || analysis.risk_score != null
                    ? "/100"
                    : ""}
                </div>
              </div>

              <div>
                <small style={{ color: "#8fa8b1" }}>AFFECTED ASSET</small>
                <div style={{ fontSize: 12, overflowWrap: "anywhere" }}>
                  {String(risk.asset ?? evidence.asset ?? "Not recorded")}
                </div>
              </div>

              <div>
                <small style={{ color: "#8fa8b1" }}>SOURCE IP</small>
                <div style={{ fontSize: 12, overflowWrap: "anywhere" }}>
                  {String(
                    risk.source_ip ?? evidence.source_ip ?? "Not recorded"
                  )}
                </div>
              </div>
            </div>

            {analysis.summary && (
              <div style={{ marginTop: 14 }}>
                <strong style={{ fontSize: 12 }}>AI ANALYSIS</strong>
                <p
                  style={{
                    fontSize: 12,
                    lineHeight: 1.6,
                    color: "#c4d5da",
                    margin: "5px 0",
                  }}
                >
                  {String(analysis.summary)}
                </p>
              </div>
            )}

            {analysis.why_it_matters && (
              <div style={{ marginTop: 10 }}>
                <strong style={{ fontSize: 12 }}>WHY IT MATTERS</strong>
                <p
                  style={{
                    fontSize: 12,
                    lineHeight: 1.6,
                    color: "#c4d5da",
                    margin: "5px 0",
                  }}
                >
                  {String(analysis.why_it_matters)}
                </p>
              </div>
            )}

            {techniques.length > 0 && (
              <div style={{ marginTop: 12 }}>
                <strong style={{ fontSize: 12 }}>MITRE ATT&CK</strong>
                <div
                  style={{
                    display: "flex",
                    flexWrap: "wrap",
                    gap: 6,
                    marginTop: 7,
                  }}
                >
                  {techniques.map((technique: any, techniqueIndex: number) => (
                    <span
                      key={`${technique.technique_id ?? "technique"}-${techniqueIndex}`}
                      style={{
                        border: "1px solid #315d68",
                        borderRadius: 6,
                        padding: "5px 7px",
                        fontSize: 10,
                        color: "#9edcf0",
                      }}
                    >
                      {String(technique.technique_id ?? "MITRE")} ·{" "}
                      {String(technique.name ?? "Technique")}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {actions.length > 0 && (
              <div style={{ marginTop: 12 }}>
                <strong style={{ fontSize: 12 }}>
                  RECOMMENDED ACTIONS
                </strong>
                <ul
                  style={{
                    margin: "7px 0 0",
                    paddingLeft: 19,
                    fontSize: 12,
                    lineHeight: 1.7,
                    color: "#c4d5da",
                  }}
                >
                  {actions.map((action: unknown, actionIndex: number) => (
                    <li key={actionIndex}>{String(action)}</li>
                  ))}
                </ul>
              </div>
            )}

            {!analysis.summary &&
              !analysis.why_it_matters &&
              techniques.length === 0 &&
              actions.length === 0 && (
                <pre
                  style={{
                    whiteSpace: "pre-wrap",
                    overflowWrap: "anywhere",
                    fontSize: 11,
                    color: "#c4d5da",
                    marginTop: 12,
                  }}
                >
                  {JSON.stringify(analysis, null, 2)}
                </pre>
              )}
          </div>
        );
      });
    })()}
  </div>
)}

                <label className="ai-input">
                  <input
                    aria-label="Ask CyberShield Intelligence"
                    placeholder="Ask CyberShield Intelligence..."
                    onKeyDown={(event) => {
                      if (event.key === "Enter") {
                        event.preventDefault();
                      }
                    }}
                  />
                  <button
                    type="button"
                    aria-label="Send question"
                    title="Send question"
                    onClick={() => {
                      alert(
                        "Next, we will connect this button to CyberShield Intelligence."
                      );
                    }}
                  >
                    <Zap size={15} />
                  </button>
                </label>
              </div>
            )}

            {drawer === "event" && selectedEvent && (
              <div className="drawer-content">
                <div className="detail-title">
                  <Terminal size={20} />
                  <div>
                    <strong>{selectedEvent.type}</strong>
                    <span>{selectedEvent.asset}</span>
                  </div>
                  <Severity value={selectedEvent.severity} />
                </div>

                <div className="detail-grid">
                  <div>
                    <small>EVENT ID</small>
                    <strong style={{ overflowWrap: "anywhere" }}>
                      {selectedEvent.id}
                    </strong>
                  </div>
                  <div>
                    <small>SEVERITY</small>
                    <strong>{formatSeverity(selectedEvent.severity)}</strong>
                  </div>
                  <div>
                    <small>TIME</small>
                    <strong>
                      {new Date(selectedEvent.timestamp).toLocaleString()}
                    </strong>
                  </div>
                  <div>
                    <small>SOURCE</small>
                    <strong>{formatSourceLabel(selectedEvent.source)}</strong>
                  </div>
                  <div>
                    <small>USERNAME</small>
                    <strong>{selectedEvent.username || "Not recorded"}</strong>
                  </div>
                  <div>
                    <small>SOURCE IP</small>
                    <strong>{selectedEvent.source_ip || "Not recorded"}</strong>
                  </div>
                  <div>
                    <small>PROCESS</small>
                    <strong>
                      {selectedEvent.process_name || "Not recorded"}
                    </strong>
                  </div>
                  <div>
                    <small>COMMAND</small>
                    <strong>{selectedEvent.command || "Not recorded"}</strong>
                  </div>
                </div>

                <div className="evidence-box">
                  <small>RAW EVENT EVIDENCE</small>
                  {selectedEvent.evidence &&
                  Object.keys(selectedEvent.evidence).length > 0 ? (
                    <pre
                      style={{
                        whiteSpace: "pre-wrap",
                        overflowWrap: "anywhere",
                        fontSize: 11,
                        color: "#b8c9cc",
                      }}
                    >
                      {JSON.stringify(selectedEvent.evidence, null, 2)}
                    </pre>
                  ) : (
                    <p>No evidence object was recorded for this event.</p>
                  )}
                </div>

                <button
                  type="button"
                  className="primary-action"
                  onClick={() => {
                    closeDrawer();
                    navigateTo("Alerts", "/alerts");
                  }}
                >
                  Open Alert Management ↗
                </button>
              </div>
            )}

            {drawer === "mitre" && selectedTechnique && (
              <div className="drawer-content">
                <div className="mitre-hero">
                  <div className="tech-id large">{selectedTechnique.id}</div>
                  <div>
                    <strong>{selectedTechnique.name}</strong>
                    <span>{selectedTechnique.tactic}</span>
                  </div>
                </div>

                <div className="evidence-box">
                  <small>OFFICIAL TECHNIQUE DESCRIPTION</small>
                  <p>
                    {selectedTechnique.description ||
                      "No description is available."}
                  </p>
                </div>

                <div className="detail-grid">
                  <div>
                    <small>TECHNIQUE ID</small>
                    <strong>{selectedTechnique.id}</strong>
                  </div>
                  <div>
                    <small>FRAMEWORK</small>
                    <strong>Enterprise ATT&CK</strong>
                  </div>
                </div>

                <button
                  type="button"
                  className="primary-action"
                  onClick={() => {
                    const url = selectedTechnique.url;

                    if (
                      url &&
                      /^https:\/\/(attack\.mitre\.org|www\.mitre\.org)\//i.test(
                        url
                      )
                    ) {
                      window.open(url, "_blank", "noopener,noreferrer");
                    }
                  }}
                  disabled={!selectedTechnique.url}
                >
                  Open Official MITRE Page ↗
                </button>
              </div>
            )}
          </aside>
        </div>
      )}
    </main>
  );
}