from fastapi import APIRouter, Depends, HTTPException
from supabase import create_client

from app.auth.dependencies import require_viewer
from app.core.supabase import supabase
from app.core.config import SUPABASE_URL, SUPABASE_ANON_KEY

from app.analytics.engine import (
    get_dashboard_statistics,
    get_alert_statistics,
    get_incident_statistics,
    get_detection_statistics,
    get_vulnerability_statistics,
    get_phishing_statistics,
    get_risk_distribution,
    get_time_based_trends,
    get_soc_dashboard_statistics,
)
router = APIRouter(
    prefix="/analytics",
    tags=["Reporting & Analytics"],
)

# -----------------------------------------------------
# 1. Dashboard Statistics
# -----------------------------------------------------
@router.get("/dashboard")
def get_dashboard(current=Depends(require_viewer)):
    try:
        statistics = get_dashboard_statistics(supabase)

        return {
            "message": "Dashboard statistics retrieved successfully",
            "dashboard": statistics,
        }

    except Exception as e:
        print("GET DASHBOARD ANALYTICS ERROR:", repr(e))
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve dashboard statistics",
        )


# -----------------------------------------------------
# 2. Alert Statistics
# -----------------------------------------------------
@router.get("/alerts")
def get_alert_statistics_endpoint(current=Depends(require_viewer)):
    try:
        user_supabase = create_client(
            SUPABASE_URL,
            SUPABASE_ANON_KEY,
        )
        user_supabase.postgrest.auth(current["token"])

        statistics = get_alert_statistics(user_supabase)

        return {
            "message": "Alert statistics retrieved successfully",
            "alerts": statistics,
        }

    except Exception as e:
        print("GET ALERT STATISTICS ERROR:", repr(e))
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve alert statistics",
        )

@router.get("/incidents")
def get_incident_statistics_endpoint(
    current=Depends(require_viewer),
):
    try:
        statistics = get_incident_statistics(
            supabase
        )

        return {
            "message": "Incident statistics retrieved successfully",
            "incidents": statistics,
        }

    except Exception as e:
        print(
            "GET INCIDENT STATISTICS ERROR:",
            repr(e),
        )

        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve incident statistics",
        )
@router.get("/detection")
def get_detection_statistics_endpoint(current=Depends(require_viewer)):
    try:
        user_supabase = create_client(
            SUPABASE_URL,
            SUPABASE_ANON_KEY,
        )
        user_supabase.postgrest.auth(current["token"])

        statistics = get_detection_statistics(user_supabase)

        return {
            "message": "Threat detection statistics retrieved successfully",
            "detection": statistics,
        }

    except Exception as e:
        print("GET DETECTION STATISTICS ERROR:", repr(e))
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve threat detection statistics",
        )
@router.get("/vulnerabilities")
def get_vulnerability_statistics_endpoint(
    current=Depends(require_viewer),
):
    try:
        user_token = current["token"]

        user_supabase = create_client(
            SUPABASE_URL,
            SUPABASE_ANON_KEY,
        )

        user_supabase.postgrest.auth(user_token)

        statistics = get_vulnerability_statistics(
            user_supabase
        )

        return {
            "message": "Vulnerability statistics retrieved successfully",
            "vulnerabilities": statistics,
        }

    except Exception as e:
        print(
            "GET VULNERABILITY STATISTICS ERROR:",
            repr(e),
        )

        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve vulnerability statistics",
        )
@router.get("/phishing")
def get_phishing_statistics_endpoint(current=Depends(require_viewer)):
    try:
        user_token = current["token"]

        user_supabase = create_client(
            SUPABASE_URL,
            SUPABASE_ANON_KEY
        )

        user_supabase.postgrest.auth(user_token)

        statistics = get_phishing_statistics(user_supabase)

        return {
            "message": "Phishing statistics retrieved successfully",
            "phishing": statistics,
        }

    except Exception as e:
        print("GET PHISHING STATISTICS ERROR:", repr(e))
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve phishing statistics"
        )
@router.get("/risk-distribution")
def get_risk_distribution_endpoint(current=Depends(require_viewer)):
    try:
        user_token = current["token"]

        user_supabase = create_client(
            SUPABASE_URL,
            SUPABASE_ANON_KEY
        )

        user_supabase.postgrest.auth(user_token)

        statistics = get_risk_distribution(user_supabase)

        return {
            "message": "Risk distribution retrieved successfully",
            "risk_distribution": statistics,
        }

    except Exception as e:
        print("GET RISK DISTRIBUTION ERROR:", repr(e))
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve risk distribution"
        )
@router.get("/trends")
def get_time_based_trends_endpoint(
    days: int = 7,
    current=Depends(require_viewer),
):
    if not 1 <= days <= 90:
        raise HTTPException(
            status_code=400,
            detail="Days must be between 1 and 90",
        )

    try:
        user_token = current["token"]

        user_supabase = create_client(
            SUPABASE_URL,
            SUPABASE_ANON_KEY,
        )
        user_supabase.postgrest.auth(user_token)

        statistics = get_time_based_trends(
            user_supabase,
            days=days,
        )

        return {
            "message": "Time-based trends retrieved successfully",
            "trends": statistics,
        }

    except Exception as e:
        print("GET TIME-BASED TRENDS ERROR:", repr(e))
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve time-based trends",
        )
@router.get("/soc-dashboard")
def get_soc_dashboard_endpoint(
    trend_days: int = 7,
    current=Depends(require_viewer),
):
    if not 1 <= trend_days <= 90:
        raise HTTPException(
            status_code=400,
            detail="Trend days must be between 1 and 90",
        )

    try:
        user_token = current["token"]

        user_supabase = create_client(
            SUPABASE_URL,
            SUPABASE_ANON_KEY,
        )

        user_supabase.postgrest.auth(user_token)

        statistics = get_soc_dashboard_statistics(
            user_supabase,
            trend_days=trend_days,
        )

        return {
            "message": "SOC dashboard statistics retrieved successfully",
            "dashboard": statistics,
        }

    except Exception as e:
        print("GET SOC DASHBOARD ERROR:", repr(e))
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve SOC dashboard statistics",
        )
