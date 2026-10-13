from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException
from supabase import create_client

from app.core.config import SUPABASE_URL, SUPABASE_ANON_KEY
from app.auth.dependencies import require_viewer
from app.core.supabase import supabase
from app.copilot.engine import (
    build_alert_explanation,
    build_incident_explanation,
    build_incident_summary,
    build_remediation_recommendations,
    build_investigation_assistance,
    build_executive_security_summary,
)
from app.copilot.gemini_service import generate_gemini_response

router = APIRouter(
    prefix="/copilot",
    tags=["AI Security Copilot"],
)

def get_authenticated_client(token: str):
    client = create_client(
        SUPABASE_URL,
        SUPABASE_ANON_KEY
    )
    client.postgrest.auth(token)
    return client

# -----------------------------------------------------
# 1. Explain Alert
# -----------------------------------------------------
@router.post("/alerts/{alert_id}/explain")
def explain_alert(
    alert_id: UUID,
    current=Depends(require_viewer)
):
    try:
        client = get_authenticated_client(current["token"])

        response = (
            client
            .table("alerts")
            .select("*")
            .eq("id", str(alert_id))
            .limit(1)
            .execute()
        )

        if not response.data:
            raise HTTPException(
                status_code=404,
                detail="Alert not found"
            )

        alert = response.data[0]

        gemini_explanation = generate_gemini_response(
            task="Explain this security alert for a SOC analyst. Describe what happened, its possible risk, evidence available, missing information, and defensive next steps.",
            data=alert,
        )

        if gemini_explanation:
            explanation = {
                "source": "Gemini AI",
                "explanation": gemini_explanation,
            }
        else:
            explanation = build_alert_explanation(alert)

        return {
            "message": "Alert explanation generated successfully",
            "copilot": explanation,
        }

    except HTTPException:
        raise

    except Exception as e:
        print(
            "COPILOT ALERT EXPLANATION ERROR:",
            repr(e)
        )
        raise HTTPException(
            status_code=500,
            detail="Unable to generate alert explanation"
        )


# -----------------------------------------------------
# 2. Explain Incident
# -----------------------------------------------------
@router.post("/incidents/{incident_id}/explain")
def explain_incident(incident_id: UUID, current=Depends(require_viewer)):
    try:
        client = get_authenticated_client(current["token"])

        incident_response = (
            client.table("incidents")
            .select("*")
            .eq("id", str(incident_id))
            .limit(1)
            .execute()
        )

        if not incident_response.data:
            raise HTTPException(status_code=404, detail="Incident not found")

        incident = incident_response.data[0]

        link_response = (
            client.table("incident_alerts")
            .select("alert_id")
            .eq("incident_id", str(incident_id))
            .execute()
        )

        alert_ids = [
            item["alert_id"]
            for item in (link_response.data or [])
            if item.get("alert_id")
        ]

        linked_alerts = []
        if alert_ids:
            alert_response = (
                client.table("alerts")
                .select("*")
                .in_("id", alert_ids)
                .execute()
            )
            linked_alerts = alert_response.data or []

        gemini_explanation = generate_gemini_response(
            task=(
                "Explain this security incident for a SOC analyst. "
                "Summarize the incident, assess possible risks based on "
                "the supplied evidence, identify missing information, "
                "and recommend defensive next steps."
            ),
            data={
                "incident": incident,
                "linked_alerts": linked_alerts,
            },
        )

        if gemini_explanation:
            explanation = {
                "source": "Gemini AI",
                "explanation": gemini_explanation,
            }
        else:
            explanation = build_incident_explanation(incident, linked_alerts)

        return {
            "message": "Incident explanation generated successfully",
            "copilot": explanation,
        }

    except HTTPException:
        raise
    except Exception as e:
        print("COPILOT INCIDENT EXPLANATION ERROR:", repr(e))
        raise HTTPException(
            status_code=500,
            detail="Unable to generate incident explanation",
        )


# -----------------------------------------------------
# 3. Summarize Incident
# -----------------------------------------------------
@router.post("/incidents/{incident_id}/summary")
def summarize_incident(incident_id: UUID, current=Depends(require_viewer)):
    try:
        client = get_authenticated_client(current["token"])

        incident_response = (
            client.table("incidents")
            .select("*")
            .eq("id", str(incident_id))
            .limit(1)
            .execute()
        )
        print("SUMMARY INCIDENT ID:", str(incident_id))
        print("SUMMARY ROW COUNT:", len(incident_response.data or []))

        if not incident_response.data:
            raise HTTPException(status_code=404, detail="Incident not found")

        incident = incident_response.data[0]

        link_response = (
            client.table("incident_alerts")
            .select("alert_id")
            .eq("incident_id", str(incident_id))
            .execute()
        )

        alert_ids = [
            item["alert_id"]
            for item in (link_response.data or [])
            if item.get("alert_id")
        ]

        linked_alerts = []
        if alert_ids:
            alert_response = (
                client.table("alerts")
                .select("*")
                .in_("id", alert_ids)
                .execute()
            )
            linked_alerts = alert_response.data or []

        gemini_summary = generate_gemini_response(
            task=(
                "Summarize this security incident for a SOC analyst. "
                "Include the incident overview, severity, status, linked alert evidence, "
                "important findings, missing information, and next steps. "
                "Do not invent facts."
            ),
            data={
                "incident": incident,
                "linked_alerts": linked_alerts,
            },
        )

        if gemini_summary:
            summary = {
                "source": "Gemini AI",
                "summary": gemini_summary,
            }
        else:
            summary = build_incident_summary(incident, linked_alerts)

        return {
            "message": "Incident summary generated successfully",
            "copilot": summary,
        }

    except HTTPException:
        raise
    except Exception as e:
        print("COPILOT INCIDENT SUMMARY ERROR:", repr(e))
        raise HTTPException(
            status_code=500,
            detail="Unable to generate incident summary"
        )


# -----------------------------------------------------
# 4. Recommend Incident Remediation
# -----------------------------------------------------
@router.post("/incidents/{incident_id}/recommendations")
def recommend_incident_remediation(incident_id: UUID, current=Depends(require_viewer)):
    try:
        client = get_authenticated_client(current["token"])

        incident_response = (
            client.table("incidents")
            .select("*")
            .eq("id", str(incident_id))
            .limit(1)
            .execute()
        )

        if not incident_response.data:
            raise HTTPException(status_code=404, detail="Incident not found")

        incident = incident_response.data[0]

        link_response = (
            client.table("incident_alerts")
            .select("alert_id")
            .eq("incident_id", str(incident_id))
            .execute()
        )

        alert_ids = [
            item["alert_id"]
            for item in (link_response.data or [])
            if item.get("alert_id")
        ]

        linked_alerts = []
        if alert_ids:
            alert_response = (
                client.table("alerts")
                .select("*")
                .in_("id", alert_ids)
                .execute()
            )
            linked_alerts = alert_response.data or []

        gemini_recommendations = generate_gemini_response(
            task=(
                "Provide prioritized defensive remediation recommendations for this "
                "security incident. For each recommendation, explain the action, "
                "its purpose, and its priority. Distinguish immediate containment "
                "from investigation and long-term prevention. Use only supplied "
                "evidence, identify missing information, and never claim an action "
                "has already been executed."
            ),
            data={
                "incident": incident,
                "linked_alerts": linked_alerts,
            },
        )

        if gemini_recommendations:
            recommendations = {
                "source": "Gemini AI",
                "recommendations": gemini_recommendations,
            }
        else:
            recommendations = build_remediation_recommendations(
                incident, linked_alerts
            )

        return {
            "message": "Remediation recommendations generated successfully",
            "copilot": recommendations,
        }

    except HTTPException:
        raise
    except Exception as e:
        print("COPILOT REMEDIATION RECOMMENDATIONS ERROR:", repr(e))
        raise HTTPException(
            status_code=500,
            detail="Unable to generate remediation recommendations"
        )


# -----------------------------------------------------
# 5. Investigate Incident
# -----------------------------------------------------
@router.post("/incidents/{incident_id}/investigation")
def investigate_incident(incident_id: UUID, current=Depends(require_viewer)):
    try:
        client = get_authenticated_client(current["token"])

        incident_response = (
            client.table("incidents")
            .select("*")
            .eq("id", str(incident_id))
            .limit(1)
            .execute()
        )

        if not incident_response.data:
            raise HTTPException(status_code=404, detail="Incident not found")

        incident = incident_response.data[0]

        link_response = (
            client.table("incident_alerts")
            .select("alert_id")
            .eq("incident_id", str(incident_id))
            .execute()
        )

        alert_ids = [
            item["alert_id"]
            for item in (link_response.data or [])
            if item.get("alert_id")
        ]

        linked_alerts = []
        if alert_ids:
            alert_response = (
                client.table("alerts")
                .select("*")
                .in_("id", alert_ids)
                .execute()
            )
            linked_alerts = alert_response.data or []

        gemini_investigation = generate_gemini_response(
            task=(
                "Assist an authorized SOC analyst in investigating this security incident. "
                "Provide a structured investigation plan with hypotheses clearly labeled "
                "as unconfirmed, evidence to collect, relevant logs and systems to examine, "
                "questions to answer, and suggested next steps. Use only supplied data "
                "for factual claims. Do not invent findings or claim any investigation "
                "action has already been performed."
            ),
            data={
                "incident": incident,
                "linked_alerts": linked_alerts,
            },
        )

        if gemini_investigation:
            investigation = {
                "source": "Gemini AI",
                "investigation": gemini_investigation,
            }
        else:
            investigation = build_investigation_assistance(
                incident, linked_alerts
            )

        return {
            "message": "Incident investigation assistance generated successfully",
            "copilot": investigation,
        }

    except HTTPException:
        raise
    except Exception as e:
        print("COPILOT INVESTIGATION ASSISTANCE ERROR:", repr(e))
        raise HTTPException(
            status_code=500,
            detail="Unable to generate investigation assistance"
        )


# -----------------------------------------------------
# 6. Executive Security Summary
# -----------------------------------------------------
@router.post("/incidents/{incident_id}/executive-summary")
def executive_security_summary(incident_id: UUID, current=Depends(require_viewer)):
    try:
        client = get_authenticated_client(current["token"])

        incident_response = (
            client.table("incidents")
            .select("*")
            .eq("id", str(incident_id))
            .limit(1)
            .execute()
        )

        if not incident_response.data:
            raise HTTPException(status_code=404, detail="Incident not found")

        incident = incident_response.data[0]

        link_response = (
            client.table("incident_alerts")
            .select("alert_id")
            .eq("incident_id", str(incident_id))
            .execute()
        )

        alert_ids = [
            item["alert_id"]
            for item in (link_response.data or [])
            if item.get("alert_id")
        ]

        linked_alerts = []
        if alert_ids:
            alert_response = (
                client.table("alerts")
                .select("*")
                .in_("id", alert_ids)
                .execute()
            )
            linked_alerts = alert_response.data or []

        gemini_summary = generate_gemini_response(
            task=(
                "Prepare an executive-level security incident summary for CyberShield SOC. "
                "Use clear, non-technical language suitable for management. Include the "
                "incident overview, severity and risk score, current status, known impact, "
                "available evidence, missing information, business risks, and recommended "
                "next steps. Clearly distinguish confirmed facts from uncertainty. "
                "Do not invent business impact or claim that any action has been completed."
            ),
            data={
                "incident": incident,
                "linked_alerts": linked_alerts,
            },
        )

        if gemini_summary:
            summary = {
                "source": "Gemini AI",
                "executive_summary": gemini_summary,
            }
        else:
            summary = build_executive_security_summary(incident, linked_alerts)

        return {
            "message": "Executive security summary generated successfully",
            "copilot": summary,
        }
    except HTTPException:
        raise
    except Exception as e:
        print("COPILOT EXECUTIVE SUMMARY ERROR:", repr(e))
        raise HTTPException(
            status_code=500,
            detail=f"Unable to generate executive security summary: {repr(e)}"
        )