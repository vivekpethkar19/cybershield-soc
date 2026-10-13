from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from supabase import create_client

from app.auth.dependencies import require_viewer, require_analyst
from app.audit.service import create_audit_log
from app.core.config import SUPABASE_URL, SUPABASE_ANON_KEY
from app.phishing.engine import analyze_phishing_url


router = APIRouter(
    prefix="/phishing",
    tags=["Phishing Detection"]
)


# ============================================================
# REQUEST MODEL
# ============================================================

class PhishingScanRequest(BaseModel):
    url: str = Field(
        ...,
        min_length=3,
        max_length=2048
    )


# ============================================================
# AUTHENTICATED SUPABASE CLIENT
# ============================================================

def get_authenticated_client(token: str):
    client = create_client(
        SUPABASE_URL,
        SUPABASE_ANON_KEY
    )

    client.postgrest.auth(token)

    return client


# ============================================================
# EXPLANATION BUILDER
# ============================================================

def build_explanation(
    result: dict[str, Any]
) -> str:

    classification = result["classification"]
    risk_score = result["risk_score"]
    finding_count = result["finding_count"]

    return (
        f"The URL was classified as {classification} "
        f"with a risk score of {risk_score}/100. "
        f"The analysis identified {finding_count} "
        f"security indicator(s)."
    )


# ============================================================
# RECOMMENDATION BUILDER
# ============================================================

def build_recommendation(
    result: dict[str, Any]
) -> str:

    classification = result["classification"]

    if classification == "malicious":

        return (
            "Do not open or share this URL. "
            "Block the domain if appropriate and "
            "investigate related activity."
        )

    if classification == "high_risk":

        return (
            "Avoid opening this URL until it has been "
            "independently verified. Investigate the "
            "domain and related activity."
        )

    if classification == "suspicious":

        return (
            "Treat this URL with caution. Verify the "
            "destination through a trusted source "
            "before accessing it."
        )

    return (
        "No strong phishing indicators were detected "
        "by the current rule-based analysis. Continue "
        "using normal security precautions."
    )


# ============================================================
# POST /phishing/analyze
# ============================================================

@router.post("/analyze")
def analyze_url(
    request: PhishingScanRequest,
    current=Depends(require_analyst)
) -> dict[str, Any]:

    try:

        # ----------------------------------------------------
        # Run phishing detection engine
        # ----------------------------------------------------

        result = analyze_phishing_url(
            request.url
        )

        # ----------------------------------------------------
        # Authentication information
        # ----------------------------------------------------

        token = current["token"]
        user = current["user"]

        # ----------------------------------------------------
        # Authenticated Supabase client
        # ----------------------------------------------------

        client = get_authenticated_client(
            token
        )

        # ----------------------------------------------------
        # Prepare database record
        # ----------------------------------------------------

        scan_data = {
            "input_type": "url",
            "input_value": request.url,
            "risk_score": result["risk_score"],
            "severity": result["risk_level"],
            "indicators": {
                "findings": result["findings"],
                "features": result["features"]
            },
            "explanation": build_explanation(
                result
            ),
            "recommendation": build_recommendation(
                result
            ),
            "created_by": user["id"]
        }

        # ----------------------------------------------------
        # Save phishing scan
        # ----------------------------------------------------

        response = (
            client
            .table("phishing_scans")
            .insert(scan_data)
            .execute()
        )

        if not response.data:

            raise HTTPException(
                status_code=500,
                detail="Unable to save phishing scan"
            )

        saved_scan = response.data[0]

        # ----------------------------------------------------
        # Create audit log
        # ----------------------------------------------------

        create_audit_log(
            token=token,
            user_id=user["id"],
            action="PHISHING_SCAN_CREATED",
            resource_type="phishing_scan",
            resource_id=saved_scan["id"],
            metadata={
                "input_type": "url",
                "risk_score": result["risk_score"],
                "severity": result["risk_level"],
                "classification": result["classification"],
                "finding_count": result["finding_count"]
            }
        )

        # ----------------------------------------------------
        # Return result
        # ----------------------------------------------------

        return {
            "message": (
                "Phishing analysis completed "
                "and saved"
            ),
            "scan": result,
            "database_record": saved_scan
        }

    except HTTPException:
        raise

    except ValueError as e:

        raise HTTPException(
            status_code=400,
            detail=str(e)
        )

    except Exception as e:

        print(
            "PHISHING SCAN ERROR:",
            repr(e)
        )

        raise HTTPException(
            status_code=500,
            detail=(
                "Unable to analyze and save URL"
            )
        )


# ============================================================
# GET /phishing/scans
# User's own phishing scan history
# ============================================================

@router.get("/scans")
def get_my_phishing_scans(
    current=Depends(require_viewer)
) -> dict[str, Any]:

    try:

        token = current["token"]
        user = current["user"]

        client = get_authenticated_client(
            token
        )

        response = (
            client
            .table("phishing_scans")
            .select(
                "id,input_type,input_value,"
                "risk_score,severity,indicators,"
                "explanation,recommendation,"
                "created_by,created_at"
            )
            .eq(
                "created_by",
                user["id"]
            )
            .order(
                "created_at",
                desc=True
            )
            .limit(50)
            .execute()
        )

        return {
            "message": (
                "Phishing scan history "
                "retrieved successfully"
            ),
            "count": len(response.data),
            "scans": response.data
        }

    except Exception as e:

        print(
            "PHISHING HISTORY ERROR:",
            repr(e)
        )

        raise HTTPException(
            status_code=500,
            detail=(
                "Unable to retrieve "
                "phishing scan history"
            )
        )


# ============================================================
# GET /phishing/scans/{scan_id}
# Individual user's phishing scan
# ============================================================

@router.get("/scans/{scan_id}")
def get_phishing_scan(
    scan_id: str,
    current=Depends(require_viewer)
) -> dict[str, Any]:

    try:

        token = current["token"]
        user = current["user"]

        client = get_authenticated_client(
            token
        )

        response = (
            client
            .table("phishing_scans")
            .select(
                "id,input_type,input_value,"
                "risk_score,severity,indicators,"
                "explanation,recommendation,"
                "created_by,created_at"
            )
            .eq(
                "id",
                scan_id
            )
            .eq(
                "created_by",
                user["id"]
            )
            .limit(1)
            .execute()
        )

        if not response.data:

            raise HTTPException(
                status_code=404,
                detail="Phishing scan not found"
            )

        return {
            "message": (
                "Phishing scan retrieved "
                "successfully"
            ),
            "scan": response.data[0]
        }

    except HTTPException:
        raise

    except Exception as e:

        print(
            "PHISHING SCAN DETAIL ERROR:",
            repr(e)
        )

        raise HTTPException(
            status_code=500,
            detail=(
                "Unable to retrieve "
                "phishing scan"
            )
        )


# ============================================================
# GET /phishing/admin/scans
# Analyst/Admin SOC-wide scan history
# ============================================================

@router.get("/admin/scans")
def get_all_phishing_scans(
    current=Depends(require_analyst)
) -> dict[str, Any]:

    try:

        token = current["token"]

        client = get_authenticated_client(
            token
        )

        response = (
            client
            .table("phishing_scans")
            .select(
                "id,input_type,input_value,"
                "risk_score,severity,indicators,"
                "explanation,recommendation,"
                "created_by,created_at"
            )
            .order(
                "created_at",
                desc=True
            )
            .limit(100)
            .execute()
        )

        return {
            "message": (
                "Phishing scan records "
                "retrieved successfully"
            ),
            "count": len(response.data),
            "scans": response.data
        }

    except Exception as e:

        print(
            "PHISHING ADMIN HISTORY ERROR:",
            repr(e)
        )

        raise HTTPException(
            status_code=500,
            detail=(
                "Unable to retrieve "
                "phishing scan records"
            )
        )


# ============================================================
# GET /phishing/admin/statistics
# Analyst/Admin phishing statistics
# ============================================================

@router.get("/admin/statistics")
def get_phishing_statistics(
    current=Depends(require_analyst)
) -> dict[str, Any]:

    try:

        token = current["token"]

        client = get_authenticated_client(
            token
        )

        # ----------------------------------------------------
        # Retrieve scan data
        # ----------------------------------------------------

        response = (
            client
            .table("phishing_scans")
            .select(
                "id,risk_score,severity,created_at"
            )
            .limit(1000)
            .execute()
        )

        scans = response.data or []

        # ----------------------------------------------------
        # Counters
        # ----------------------------------------------------

        total_scans = len(scans)

        malicious_count = 0
        high_risk_count = 0
        suspicious_count = 0
        likely_safe_count = 0

        critical_count = 0
        high_severity_count = 0
        medium_severity_count = 0
        low_severity_count = 0

        risk_scores = []

        # ----------------------------------------------------
        # Calculate statistics
        # ----------------------------------------------------

        for scan in scans:

            score = float(
                scan.get("risk_score") or 0
            )

            risk_scores.append(score)

            severity = str(
                scan.get("severity") or ""
            ).lower()

            # Severity statistics
            if severity == "critical":

                critical_count += 1

            elif severity == "high":

                high_severity_count += 1

            elif severity == "medium":

                medium_severity_count += 1

            elif severity == "low":

                low_severity_count += 1

            # Classification statistics
            if score >= 70:

                malicious_count += 1

            elif score >= 50:

                high_risk_count += 1

            elif score >= 25:

                suspicious_count += 1

            else:

                likely_safe_count += 1

        # ----------------------------------------------------
        # Average risk score
        # ----------------------------------------------------

        if risk_scores:

            average_risk_score = round(
                sum(risk_scores)
                / len(risk_scores),
                2
            )

        else:

            average_risk_score = 0

        # ----------------------------------------------------
        # Return statistics
        # ----------------------------------------------------

        return {
            "message": (
                "Phishing statistics "
                "retrieved successfully"
            ),

            "statistics": {

                "total_scans": total_scans,

                "classification": {
                    "malicious": malicious_count,
                    "high_risk": high_risk_count,
                    "suspicious": suspicious_count,
                    "likely_safe": likely_safe_count
                },

                "severity": {
                    "critical": critical_count,
                    "high": high_severity_count,
                    "medium": medium_severity_count,
                    "low": low_severity_count
                },

                "average_risk_score": (
                    average_risk_score
                )
            }
        }

    except Exception as e:

        print(
            "PHISHING STATISTICS ERROR:",
            repr(e)
        )

        raise HTTPException(
            status_code=500,
            detail=(
                "Unable to retrieve "
                "phishing statistics"
            )
        )