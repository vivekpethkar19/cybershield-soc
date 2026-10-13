from supabase import create_client
from app.core.config import SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY

db = create_client(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY)

tables = [
    "profiles",
    "security_events",
    "alerts",
    "incidents",
    "incident_alerts",
    "audit_logs",
    "phishing_scans",
    "vulnerability_findings",
    "correlations",
    "mitre_techniques",
]

print("\nCyberShield SOC — Exact Record Counts")
print("=" * 50)

for table in tables:
    try:
        result = (
            db.table(table)
            .select("*", count="exact", head=True)
            .execute()
        )
        print(f"{table:26} {result.count}")
    except Exception as exc:
        print(f"{table:26} ERROR: {getattr(exc, 'message', type(exc).__name__)}")

print("=" * 50)
print("Read-only audit complete. No records modified.")
