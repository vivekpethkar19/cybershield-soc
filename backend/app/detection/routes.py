from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from supabase import create_client

from app.auth.dependencies import require_viewer, require_analyst
from app.core.config import SUPABASE_URL, SUPABASE_ANON_KEY
from app.detection.engine import detect_threat
from app.risk.engine import calculate_risk
from app.mitre.mapper import map_detection_to_mitre

router = APIRouter(
    prefix="/detection",
    tags=["Threat Detection"]
)


def get_authenticated_client(token: str):
    """
    Create a Supabase client using the authenticated user's token.
    """
    client = create_client(
        SUPABASE_URL,
        SUPABASE_ANON_KEY
    )

    client.postgrest.auth(token)

    return client


def enrich_detection(
    event: dict[str, Any],
    detection: dict[str, Any]
) -> dict[str, Any]:
    """
    Add risk assessment and MITRE ATT&CK mapping
    to a detection result.
    """

    # ---------------------------------------------------------
    # 1. Calculate risk
    # ---------------------------------------------------------

    risk = calculate_risk(
        event,
        detection
    )

    enriched_detection = {
        **detection,
        "risk_score": risk["risk_score"],
        "risk_level": risk["risk_level"],
        "risk_factors": risk["factors"]
    }

    # ---------------------------------------------------------
    # 2. Map detection rule to MITRE ATT&CK
    # ---------------------------------------------------------

    mitre = map_detection_to_mitre(
        enriched_detection
    )

    enriched_detection["mitre"] = mitre

    return enriched_detection


@router.post("/analyze")
def analyze_event(
    event: dict[str, Any],
    current=Depends(require_analyst)
):
    """
    Analyze a security event using the CyberShield
    threat detection and risk engines.
    """

    detections = detect_threat(event)

    enriched_detections = []

    for detection in detections:

        enriched_detection = enrich_detection(
            event,
            detection
        )

        enriched_detections.append(
            enriched_detection
        )

    return {
        "event": event,
        "detections": enriched_detections,
        "detection_count": len(enriched_detections)
    }


@router.post("/events/{event_id}/analyze")
def analyze_stored_event(
    event_id: str,
    current=Depends(require_analyst)
):
    """
    Retrieve a stored security event and run the
    complete detection → risk → MITRE pipeline.
    """

    token = current["token"]

    client = get_authenticated_client(token)

    # ---------------------------------------------------------
    # 1. Retrieve event
    # ---------------------------------------------------------

    response = (
        client
        .table("security_events")
        .select("*")
        .eq("id", event_id)
        .limit(1)
        .execute()
    )

    if not response.data:
        raise HTTPException(
            status_code=404,
            detail="Security event not found"
        )

    event = response.data[0]

    # ---------------------------------------------------------
    # 2. Detect threats
    # ---------------------------------------------------------

    detections = detect_threat(event)

    # ---------------------------------------------------------
    # 3. Enrich detections
    # ---------------------------------------------------------

    enriched_detections = []

    for detection in detections:

        enriched_detection = enrich_detection(
            event,
            detection
        )

        enriched_detections.append(
            enriched_detection
        )

    # ---------------------------------------------------------
    # 4. Return analysis
    # ---------------------------------------------------------

    return {
        "event": event,
        "detections": enriched_detections,
        "detection_count": len(enriched_detections)
    }


@router.post("/events/{event_id}/create-alert")
def create_alert_from_event(
    event_id: str,
    current=Depends(require_analyst)
):
    """
    Run detection on a stored event and create an alert
    using the highest-risk detection.

    MITRE ATT&CK technique is attached when available.
    """

    token = current["token"]

    client = get_authenticated_client(token)

    # ---------------------------------------------------------
    # 1. Retrieve event
    # ---------------------------------------------------------

    response = (
        client
        .table("security_events")
        .select("*")
        .eq("id", event_id)
        .limit(1)
        .execute()
    )

    if not response.data:
        raise HTTPException(
            status_code=404,
            detail="Security event not found"
        )

    event = response.data[0]

    # ---------------------------------------------------------
    # 2. Run detection
    # ---------------------------------------------------------

    detections = detect_threat(event)

    if not detections:
        return {
            "message": "No threats detected",
            "event_id": event_id,
            "alert_created": False,
            "detections": []
        }

    # ---------------------------------------------------------
    # 3. Enrich every detection
    # ---------------------------------------------------------

    enriched_detections = []

    for detection in detections:

        enriched_detection = enrich_detection(
            event,
            detection
        )

        enriched_detections.append(
            enriched_detection
        )

    # ---------------------------------------------------------
    # 4. Select highest-risk detection
    # ---------------------------------------------------------

    primary_detection = max(
        enriched_detections,
        key=lambda item: item.get("risk_score", 0)
    )

    # ---------------------------------------------------------
    # 5. Extract MITRE mapping
    # ---------------------------------------------------------

    mitre = primary_detection.get("mitre")

    mitre_technique_id = None

    if mitre and mitre.get("found") is True:
        mitre_technique_id = mitre.get(
            "technique_id"
        )

    # ---------------------------------------------------------
    # 6. Prepare alert
    # ---------------------------------------------------------

    alert_data = {
        "title": primary_detection["rule_name"],
        "description": primary_detection["description"],
        "severity": primary_detection["severity"],
        "risk_score": primary_detection["risk_score"],
        "confidence": None,
        "status": "new",
        "source": event.get("source", "detection-engine"),
        "evidence": {
            "event": event,
            "detection": primary_detection,
            "all_detections": enriched_detections,
            "mitre": mitre
        },
        "mitre_technique_id": mitre_technique_id
    }

    # ---------------------------------------------------------
    # 7. Insert alert
    # ---------------------------------------------------------

    alert_response = (
        client
        .table("alerts")
        .insert(alert_data)
        .execute()
    )

    if not alert_response.data:
        raise HTTPException(
            status_code=500,
            detail="Unable to create alert"
        )

    alert = alert_response.data[0]

    # ---------------------------------------------------------
    # 8. Return result
    # ---------------------------------------------------------

    return {
        "message": "Alert created successfully",
        "alert_created": True,
        "alert": alert,
        "primary_detection": primary_detection,
        "all_detections": enriched_detections,
        "mitre": mitre
    }