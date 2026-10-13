from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.auth.routes import router as auth_router
from app.events.routes import router as events_router
from app.detection.routes import router as detection_router
from app.core.supabase import supabase
from app.alerts.routes import router as alerts_router
from app.incidents.routes import router as incidents_router
from app.audit.routes import router as audit_router
from app.phishing.routes import router as phishing_router
from app.vulnerability.routes import router as vulnerability_router
from app.correlation.routes import router as correlation_router
from app.copilot.routes import router as copilot_router
from app.analytics.routes import router as analytics_router
from app.mitre.routes import router as mitre_router
app = FastAPI(
    title="CyberShield SOC API",
    description="Intelligent Cyber Security Operations Platform",
    version="0.1.0"
)
app.add_middleware(
    CORSMiddleware,
    
    allow_origins=[
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "https://cybershield-soc-tawny.vercel.app",
    ],

    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


app.include_router(auth_router)
app.include_router(events_router)
app.include_router(detection_router)
app.include_router(alerts_router)
app.include_router(incidents_router)
app.include_router(audit_router)
app.include_router(phishing_router)
app.include_router(vulnerability_router)
app.include_router(correlation_router)
app.include_router(copilot_router)
app.include_router(analytics_router)
app.include_router(mitre_router)

@app.get("/")
def root():
    return {
        "message": "CyberShield SOC API is running",
        "version": "0.1.0",
        "status": "online"
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy"
    }


@app.get("/database-test")
def database_test():
    response = (
        supabase
        .table("mitre_techniques")
        .select("*")
        .limit(1)
        .execute()
    )

    return {
        "database": "connected",
        "data": response.data
    }