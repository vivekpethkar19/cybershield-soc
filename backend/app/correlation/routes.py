from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from app.auth.dependencies import require_analyst, require_viewer
from supabase import create_client

from app.core.config import SUPABASE_URL, SUPABASE_ANON_KEY
from app.core.supabase import supabase
from app.correlation.engine import correlate_events


router = APIRouter(
    prefix="/correlation",
    tags=["Correlation Engine"]
)


def _get_authenticated_client(token: str):
    client = create_client(
        SUPABASE_URL,
        SUPABASE_ANON_KEY
    )
    client.postgrest.auth(token)
    return client


def _prepare_event(event: dict[str, Any]) -> dict[str, Any]:
    prepared = dict(event)

    if prepared.get("source_ip") is not None:
        prepared["source_ip"] = str(prepared["source_ip"])

    return prepared


def _correlation_exists(
    client,
    correlation: dict[str, Any]
) -> bool:

    event_ids = sorted(
        str(event_id)
        for event_id in correlation.get("event_ids", [])
    )

    response = (
        client
        .table("correlations")
        .select("id,event_ids")
        .eq(
            "correlation_rule_id",
            correlation["correlation_rule_id"]
        )
        .eq("asset", correlation.get("asset"))
        .eq("username", correlation.get("username"))
        .eq("source_ip", correlation.get("source_ip"))
        .order("created_at", desc=True)
        .limit(20)
        .execute()
    )

    for existing in response.data or []:

        existing_event_ids = sorted(
            str(event_id)
            for event_id in (
                existing.get("event_ids") or []
            )
        )

        if existing_event_ids == event_ids:
            return True

    return False


def _save_correlations(
    client,
    correlations: list[dict[str, Any]],
    user_id: str
) -> list[dict[str, Any]]:

    saved = []

    for correlation in correlations:

        if _correlation_exists(client, correlation):
            continue

        record = {
            "correlation_rule_id":
                correlation["correlation_rule_id"],

            "title":
                correlation["title"],

            "description":
                correlation["description"],

            "severity":
                correlation["severity"],

            "confidence":
                correlation["confidence"],

            "risk_score":
                correlation["risk_score"],

            "status":
                correlation["status"],

            "asset":
                correlation.get("asset"),

            "username":
                correlation.get("username"),

            "source_ip":
                correlation.get("source_ip"),

            "event_ids":
                correlation.get("event_ids", []),

            "evidence":
                correlation.get("evidence", {}),

            "mitre_techniques":
                correlation.get("mitre_techniques", []),

            "created_by":
                user_id,
        }

        response = (
            client
            .table("correlations")
            .insert(record)
            .execute()
        )

        if response.data:
            saved.append(response.data[0])

    return saved


@router.post("/analyze")
def analyze_correlations(
    limit: int = Query(
        default=100,
        ge=1,
        le=500
    ),
    current=Depends(require_viewer)
):
    client = _get_authenticated_client(current["token"])

    response = (
        client
        .table("security_events")
        .select("*")
        .order("timestamp", desc=False)
        .limit(limit)
        .execute()
    )

    events = [
        _prepare_event(event)
        for event in (response.data or [])
    ]

    correlations = correlate_events(events)

    saved = _save_correlations(
        client,
        correlations,
        current["user"]["id"]
    )

    return {
        "message":
            "Correlation analysis completed",

        "events_analyzed":
            len(events),

        "correlations_detected":
            len(correlations),

        "new_correlations_saved":
            len(saved),

        "correlations":
            saved,
    }


@router.get("/correlations")
def get_correlations(
    status: str | None = None,
    limit: int = Query(
        default=50,
        ge=1,
        le=200
    ),
    current=Depends(require_viewer)
):
    client = _get_authenticated_client(current["token"])

    query = (
        client
        .table("correlations")
        .select("*")
        .order("created_at", desc=True)
        .limit(limit)
    )

    if status:
        query = query.eq(
            "status",
            status
        )

    response = query.execute()

    return {
        "message":
            "Correlations retrieved successfully",

        "count":
            len(response.data or []),

        "correlations":
            response.data or [],
    }


@router.get("/correlations/{correlation_id}")
def get_correlation(
    correlation_id: str,
    current=Depends(require_viewer)
):
    client = _get_authenticated_client(current["token"])

    response = (
        client
        .table("correlations")
        .select("*")
        .eq("id", correlation_id)
        .limit(1)
        .execute()
    )

    if not response.data:

        raise HTTPException(
            status_code=404,
            detail="Correlation not found"
        )

    return {
        "message":
            "Correlation retrieved successfully",

        "correlation":
            response.data[0]
    }


@router.post(
    "/correlations/{correlation_id}/create-alert"
)
def create_alert_from_correlation(
    correlation_id: str,
    current=Depends(require_analyst)
):
    client = _get_authenticated_client(current["token"])

    # ---------------------------------------------------------
    # 1. Retrieve correlation
    # ---------------------------------------------------------

    response = (
        client
        .table("correlations")
        .select("*")
        .eq("id", correlation_id)
        .limit(1)
        .execute()
    )

    if not response.data:

        raise HTTPException(
            status_code=404,
            detail="Correlation not found"
        )

    correlation = response.data[0]

    # ---------------------------------------------------------
    # 2. Prevent duplicate alert creation
    # ---------------------------------------------------------

    existing_response = (
        client
        .table("alerts")
        .select("*")
        .contains(
            "evidence",
            {
                "correlation_id":
                    correlation_id
            }
        )
        .limit(1)
        .execute()
    )

    if existing_response.data:

        return {
            "message":
                "Alert already exists for this correlation",

            "alert_created":
                False,

            "alert":
                existing_response.data[0],

            "correlation":
                correlation,
        }

    # ---------------------------------------------------------
    # 3. Extract MITRE techniques
    # ---------------------------------------------------------

    mitre_techniques = (
        correlation.get(
            "mitre_techniques"
        )
        or []
    )

    primary_mitre_id = None

    if mitre_techniques:

        primary_mitre_id = (
            mitre_techniques[0]
            .get("technique_id")
        )

    # ---------------------------------------------------------
    # 4. Prepare alert evidence
    # ---------------------------------------------------------

    evidence = {
        "correlation_id":
            correlation_id,

        "correlation_rule_id":
            correlation.get(
                "correlation_rule_id"
            ),

        "correlation_title":
            correlation.get(
                "title"
            ),

        "correlation":
            correlation,

        "event_ids":
            correlation.get(
                "event_ids",
                []
            ),

        "correlation_evidence":
            correlation.get(
                "evidence",
                {}
            ),

        "mitre_techniques":
            mitre_techniques,

        "source":
            "correlation-engine",
    }

    # ---------------------------------------------------------
    # 5. Create alert
    # ---------------------------------------------------------

    alert_data = {

        "title":
            correlation.get(
                "title",
                "Security Correlation Detected"
            ),

        "description":
            correlation.get(
                "description",
                "A security correlation was detected."
            ),

        "severity":
            correlation.get(
                "severity",
                "medium"
            ),

        "confidence":
            correlation.get(
                "confidence"
            ),

        "risk_score":
            correlation.get(
                "risk_score"
            ),

        "status":
            "new",

        "source":
            "correlation-engine",

        "evidence":
            evidence,

        "mitre_technique_id":
            primary_mitre_id,
    }

    alert_response = (
        client
        .table("alerts")
        .insert(alert_data)
        .execute()
    )

    if not alert_response.data:

        raise HTTPException(
            status_code=500,
            detail="Unable to create correlation alert"
        )

    alert = alert_response.data[0]

    # ---------------------------------------------------------
    # 6. Return result
    # ---------------------------------------------------------

    return {

        "message":
            "Correlation alert created successfully",

        "alert_created":
            True,

        "alert":
            alert,

        "correlation":
            correlation,

        "mitre_techniques":
            mitre_techniques,
    }


@router.patch(
    "/correlations/{correlation_id}/status"
)
def update_correlation_status(
    correlation_id: str,
    status: str,
    current=Depends(require_analyst)
):
    client = _get_authenticated_client(current["token"])

    allowed_statuses = {
        "new",
        "investigating",
        "resolved",
        "dismissed"
    }

    normalized_status = (
        status
        .lower()
        .strip()
    )

    if normalized_status not in allowed_statuses:

        raise HTTPException(
            status_code=400,
            detail=(
                "Invalid correlation status. "
                "Allowed values: "
                "new, investigating, "
                "resolved, dismissed"
            )
        )

    response = (
        client
        .table("correlations")
        .update(
            {
                "status":
                    normalized_status,

                "updated_at":
                    datetime
                    .now(timezone.utc)
                    .isoformat()
            }
        )
        .eq(
            "id",
            correlation_id
        )
        .execute()
    )

    if not response.data:

        raise HTTPException(
            status_code=404,
            detail="Correlation not found"
        )

    return {
        "message":
            "Correlation status updated successfully",

        "correlation":
            response.data[0]
    }