from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from typing import Literal

from pydantic import BaseModel, Field
from supabase import create_client

from app.auth.dependencies import (
    require_viewer,
    require_analyst
)

from app.core.config import (
    SUPABASE_URL,
    SUPABASE_ANON_KEY,
    SUPABASE_SERVICE_ROLE_KEY
)

from app.audit.service import create_audit_log


router = APIRouter(
    prefix="/incidents",
    tags=["Incident Management"]
)


# =========================================================
# REQUEST MODELS
# =========================================================

class IncidentCreate(BaseModel):
    title: str = Field(
        ...,
        min_length=1,
        max_length=255
    )

    description: str | None = Field(
        default=None,
        max_length=5000
    )

    severity: Literal[
        "low",
        "medium",
        "high",
        "critical"
    ] = "medium"

    risk_score: float | None = Field(
        default=None,
        ge=0,
        le=100
    )


class IncidentStatusUpdate(BaseModel):
    status: str = Field(
        ...,
        min_length=1,
        max_length=30
    )


class IncidentAssignment(BaseModel):
    assigned_to: UUID


# =========================================================
# INCIDENT STATUS WORKFLOW
# =========================================================

ALLOWED_STATUS_TRANSITIONS = {
    "open": [
        "investigating",
        "contained"
    ],
    "investigating": [
        "contained"
    ],
    "contained": [
        "remediating"
    ],
    "remediating": [
        "resolved"
    ],
    "resolved": []
}


# =========================================================
# GET ALL INCIDENTS
# =========================================================

@router.get("")
def get_incidents(
    current=Depends(require_viewer),
    limit: int = Query(
        default=50,
        ge=1,
        le=100
    )
):
    try:
        client = create_client(
            SUPABASE_URL,
            SUPABASE_ANON_KEY
        )

        client.postgrest.auth(
            current["token"]
        )

        response = (
            client
            .table("incidents")
            .select("*")
            .order(
                "created_at",
                desc=True
            )
            .limit(limit)
            .execute()
        )

        return {
            "count": len(response.data),
            "incidents": response.data
        }

    except Exception as e:
        print(
            "GET INCIDENTS ERROR:",
            repr(e)
        )

        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve incidents"
        )


# =========================================================
# GET SINGLE INCIDENT
# =========================================================

@router.get("/{incident_id}")
def get_incident(
    incident_id: UUID,
    current=Depends(require_viewer)
):
    try:
        client = create_client(
            SUPABASE_URL,
            SUPABASE_ANON_KEY
        )

        client.postgrest.auth(
            current["token"]
        )

        response = (
            client
            .table("incidents")
            .select("*")
            .eq(
                "id",
                str(incident_id)
            )
            .execute()
        )

        if not response.data:
            raise HTTPException(
                status_code=404,
                detail="Incident not found"
            )

        return {
            "incident": response.data[0]
        }

    except HTTPException:
        raise

    except Exception as e:
        print(
            "GET INCIDENT ERROR:",
            repr(e)
        )

        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve incident"
        )


# =========================================================
# CREATE INCIDENT
# =========================================================

@router.post("")
def create_incident(
    request: IncidentCreate,
    current=Depends(require_analyst)
):
    try:
        client = create_client(
            SUPABASE_URL,
            SUPABASE_ANON_KEY
        )

        client.postgrest.auth(
            current["token"]
        )

        incident_data = request.model_dump(
            exclude_none=True
        )

        response = (
            client
            .table("incidents")
            .insert(incident_data)
            .execute()
        )

        if not response.data:
            raise HTTPException(
                status_code=500,
                detail="Incident creation failed"
            )

        incident = response.data[0]

        # -------------------------------------------------
        # AUDIT LOG
        # -------------------------------------------------

        create_audit_log(
            token=current["token"],
            user_id=current["user"]["id"],
            action="CREATE_INCIDENT",
            resource_type="incident",
            resource_id=incident["id"],
            metadata={
                "title": incident["title"],
                "severity": incident["severity"],
                "risk_score": incident.get(
                    "risk_score"
                )
            }
        )

        return {
            "message": "Incident created successfully",
            "incident": incident
        }

    except HTTPException:
        raise

    except Exception as e:
        print(
            "CREATE INCIDENT ERROR:",
            repr(e)
        )

        raise HTTPException(
            status_code=500,
            detail="Unable to create incident"
        )


# =========================================================
# CREATE INCIDENT FROM ALERT
# =========================================================

@router.post("/from-alert/{alert_id}")
def create_incident_from_alert(
    alert_id: UUID,
    current=Depends(require_analyst)
):
    try:
        client = create_client(
            SUPABASE_URL,
            SUPABASE_ANON_KEY
        )

        client.postgrest.auth(
            current["token"]
        )

        # -------------------------------------------------
        # GET ALERT
        # -------------------------------------------------

        alert_response = (
            client
            .table("alerts")
            .select("*")
            .eq(
                "id",
                str(alert_id)
            )
            .execute()
        )

        if not alert_response.data:
            raise HTTPException(
                status_code=404,
                detail="Alert not found"
            )

        alert = alert_response.data[0]

        # -------------------------------------------------
        # CREATE INCIDENT
        # -------------------------------------------------

        incident_data = {
            "title": (
                f"Incident: {alert['title']}"
            ),
            "description": alert.get(
                "description"
            ),
            "severity": alert.get(
                "severity",
                "medium"
            ),
            "risk_score": alert.get(
                "risk_score"
            ),
            "status": "open"
        }

        incident_response = (
            client
            .table("incidents")
            .insert(incident_data)
            .execute()
        )

        if not incident_response.data:
            raise HTTPException(
                status_code=500,
                detail="Incident creation failed"
            )

        incident = incident_response.data[0]

        # -------------------------------------------------
        # LINK ALERT TO INCIDENT
        # -------------------------------------------------

        relationship_response = (
            client
            .table("incident_alerts")
            .insert({
                "incident_id": incident["id"],
                "alert_id": str(alert_id)
            })
            .execute()
        )

        if not relationship_response.data:
            raise HTTPException(
                status_code=500,
                detail=(
                    "Failed to link alert to incident"
                )
            )

        # -------------------------------------------------
        # AUDIT LOG
        # -------------------------------------------------

        create_audit_log(
            token=current["token"],
            user_id=current["user"]["id"],
            action="CREATE_INCIDENT_FROM_ALERT",
            resource_type="incident",
            resource_id=incident["id"],
            metadata={
                "alert_id": str(alert_id),
                "alert_title": alert.get(
                    "title"
                ),
                "alert_severity": alert.get(
                    "severity"
                ),
                "risk_score": alert.get(
                    "risk_score"
                )
            }
        )

        return {
            "message": (
                "Incident created from alert successfully"
            ),
            "incident": incident,
            "linked_alert": alert
        }

    except HTTPException:
        raise

    except Exception as e:
        print(
            "CREATE INCIDENT FROM ALERT ERROR:",
            repr(e)
        )

        raise HTTPException(
            status_code=500,
            detail=(
                "Unable to create incident from alert"
            )
        )


# =========================================================
# AUTOMATIC ALERT → INCIDENT CORRELATION
# =========================================================

@router.post("/correlate-alert/{alert_id}")
def correlate_alert_to_incident(
    alert_id: UUID,
    current=Depends(require_analyst)
):
    try:
        client = create_client(
            SUPABASE_URL,
            SUPABASE_ANON_KEY
        )

        client.postgrest.auth(
            current["token"]
        )

        # -------------------------------------------------
        # GET ALERT
        # -------------------------------------------------

        alert_response = (
            client
            .table("alerts")
            .select("*")
            .eq(
                "id",
                str(alert_id)
            )
            .execute()
        )

        if not alert_response.data:
            raise HTTPException(
                status_code=404,
                detail="Alert not found"
            )

        alert = alert_response.data[0]

        # -------------------------------------------------
        # CHECK EXISTING CORRELATION
        # -------------------------------------------------

        existing_link_response = (
            client
            .table("incident_alerts")
            .select(
                "incident_id,alert_id"
            )
            .eq(
                "alert_id",
                str(alert_id)
            )
            .execute()
        )

        if existing_link_response.data:

            existing_incident_id = (
                existing_link_response.data[0][
                    "incident_id"
                ]
            )

            existing_incident_response = (
                client
                .table("incidents")
                .select("*")
                .eq(
                    "id",
                    existing_incident_id
                )
                .execute()
            )

            if existing_incident_response.data:

                return {
                    "message": (
                        "Alert is already correlated "
                        "with an existing incident"
                    ),
                    "created": False,
                    "duplicate_prevented": True,
                    "incident": (
                        existing_incident_response
                        .data[0]
                    ),
                    "alert": alert
                }

        # -------------------------------------------------
        # CREATE NEW INCIDENT
        # -------------------------------------------------

        incident_data = {
            "title": (
                f"Incident: {alert['title']}"
            ),
            "description": alert.get(
                "description"
            ),
            "severity": alert.get(
                "severity",
                "medium"
            ),
            "risk_score": alert.get(
                "risk_score"
            ),
            "status": "open"
        }

        incident_response = (
            client
            .table("incidents")
            .insert(incident_data)
            .execute()
        )

        if not incident_response.data:
            raise HTTPException(
                status_code=500,
                detail="Incident creation failed"
            )

        incident = incident_response.data[0]

        # -------------------------------------------------
        # LINK ALERT → INCIDENT
        # -------------------------------------------------

        try:
            relationship_response = (
                client
                .table("incident_alerts")
                .insert({
                    "incident_id": incident["id"],
                    "alert_id": str(alert_id)
                })
                .execute()
            )

        except Exception as relationship_error:

            error_text = str(
                relationship_error
            )

            # ---------------------------------------------
            # DATABASE UNIQUE CONSTRAINT VIOLATION
            # ---------------------------------------------

            if (
                "23505" in error_text
                or
                "incident_alerts_alert_id_unique"
                in error_text
            ):

                existing_link_response = (
                    client
                    .table("incident_alerts")
                    .select(
                        "incident_id,alert_id"
                    )
                    .eq(
                        "alert_id",
                        str(alert_id)
                    )
                    .execute()
                )

                if existing_link_response.data:

                    existing_incident_id = (
                        existing_link_response.data[0][
                            "incident_id"
                        ]
                    )

                    existing_incident_response = (
                        client
                        .table("incidents")
                        .select("*")
                        .eq(
                            "id",
                            existing_incident_id
                        )
                        .execute()
                    )

                    if existing_incident_response.data:

                        raise HTTPException(
                            status_code=409,
                            detail={
                                "message": (
                                    "Alert is already "
                                    "correlated with "
                                    "an existing incident"
                                ),
                                "duplicate_prevented": True,
                                "incident": (
                                    existing_incident_response
                                    .data[0]
                                )
                            }
                        )

            raise HTTPException(
                status_code=500,
                detail=(
                    "Failed to link alert to incident"
                )
            )

        if not relationship_response.data:
            raise HTTPException(
                status_code=500,
                detail=(
                    "Failed to link alert to incident"
                )
            )

        # -------------------------------------------------
        # AUDIT LOG
        # -------------------------------------------------

        create_audit_log(
            token=current["token"],
            user_id=current["user"]["id"],
            action="CORRELATE_ALERT_INCIDENT",
            resource_type="incident",
            resource_id=incident["id"],
            metadata={
                "alert_id": str(alert_id),
                "alert_title": alert.get(
                    "title"
                ),
                "alert_severity": alert.get(
                    "severity"
                ),
                "risk_score": alert.get(
                    "risk_score"
                ),
                "correlation_type": "automatic"
            }
        )

        return {
            "message": (
                "Alert correlated with incident successfully"
            ),
            "created": True,
            "duplicate_prevented": False,
            "incident": incident,
            "alert": alert
        }

    except HTTPException:
        raise

    except Exception as e:

        print(
            "CORRELATE ALERT INCIDENT ERROR:",
            repr(e)
        )

        raise HTTPException(
            status_code=500,
            detail=(
                "Unable to correlate alert with incident"
            )
        )


# =========================================================
# UPDATE INCIDENT STATUS
# =========================================================

@router.patch("/{incident_id}/status")
def update_incident_status(
    incident_id: UUID,
    request: IncidentStatusUpdate,
    current=Depends(require_analyst)
):
    try:
        new_status = (
            request.status
            .lower()
            .strip()
        )

        valid_statuses = {
            "open",
            "investigating",
            "contained",
            "remediating",
            "resolved"
        }

        # -------------------------------------------------
        # VALIDATE STATUS
        # -------------------------------------------------

        if new_status not in valid_statuses:
            raise HTTPException(
                status_code=400,
                detail=(
                    "Invalid status. Allowed values: "
                    "open, investigating, contained, "
                    "remediating, resolved"
                )
            )

        client = create_client(
            SUPABASE_URL,
            SUPABASE_ANON_KEY
        )

        client.postgrest.auth(
            current["token"]
        )

        # -------------------------------------------------
        # GET INCIDENT
        # -------------------------------------------------

        incident_response = (
            client
            .table("incidents")
            .select("*")
            .eq(
                "id",
                str(incident_id)
            )
            .execute()
        )

        if not incident_response.data:
            raise HTTPException(
                status_code=404,
                detail="Incident not found"
            )

        incident = incident_response.data[0]

        current_status = str(
            incident.get(
                "status",
                "open"
            )
        ).lower()

        # -------------------------------------------------
        # VALIDATE TRANSITION
        # -------------------------------------------------

        allowed_next = (
            ALLOWED_STATUS_TRANSITIONS.get(
                current_status,
                []
            )
        )

        if new_status not in allowed_next:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Invalid status transition: "
                    f"{current_status} → {new_status}. "
                    f"Allowed next statuses: "
                    f"{allowed_next}"
                )
            )

        # -------------------------------------------------
        # UPDATE STATUS
        # -------------------------------------------------

        update_response = (
            client
            .table("incidents")
            .update({
                "status": new_status
            })
            .eq(
                "id",
                str(incident_id)
            )
            .execute()
        )

        if not update_response.data:
            raise HTTPException(
                status_code=500,
                detail="Incident status update failed"
            )

        updated_incident = (
            update_response.data[0]
        )

        # -------------------------------------------------
        # AUDIT LOG
        # -------------------------------------------------

        create_audit_log(
            token=current["token"],
            user_id=current["user"]["id"],
            action="UPDATE_INCIDENT_STATUS",
            resource_type="incident",
            resource_id=incident_id,
            metadata={
                "previous_status": current_status,
                "new_status": new_status
            }
        )

        return {
            "message": (
                "Incident status updated successfully"
            ),
            "previous_status": current_status,
            "new_status": new_status,
            "incident": updated_incident
        }

    except HTTPException:
        raise

    except Exception as e:

        print(
            "UPDATE INCIDENT STATUS ERROR:",
            repr(e)
        )

        raise HTTPException(
            status_code=500,
            detail=(
                "Unable to update incident status"
            )
        )


# =========================================================
# ASSIGN INCIDENT
# =========================================================

@router.patch("/{incident_id}/assign")
def assign_incident(
    incident_id: UUID,
    request: IncidentAssignment,
    current=Depends(require_analyst)
):
    try:
        client = create_client(
            SUPABASE_URL,
            SUPABASE_ANON_KEY
        )

        client.postgrest.auth(
            current["token"]
        )

        # -------------------------------------------------
        # VERIFY INCIDENT
        # -------------------------------------------------

        incident_response = (
            client
            .table("incidents")
            .select("*")
            .eq(
                "id",
                str(incident_id)
            )
            .execute()
        )

        if not incident_response.data:
            raise HTTPException(
                status_code=404,
                detail="Incident not found"
            )

        # -------------------------------------------------
        # VERIFY ASSIGNED USER
        # -------------------------------------------------

        service_client = create_client(
            SUPABASE_URL,
            SUPABASE_SERVICE_ROLE_KEY
        )

        profile_response = (
            service_client
            .table("profiles")
            .select(
                "id,full_name,role"
            )
            .eq(
                "id",
                str(request.assigned_to)
            )
            .execute()
        )

        if not profile_response.data:
            raise HTTPException(
                status_code=404,
                detail="Assigned user profile not found"
            )

        assigned_user = profile_response.data[0]

        # -------------------------------------------------
        # VERIFY ASSIGNED USER ROLE
        # -------------------------------------------------

        assigned_role = str(
            assigned_user.get("role", "")
        ).lower()

        if assigned_role not in ("analyst", "admin"):
            raise HTTPException(
                status_code=403,
                detail=(
                    "Incidents can only be assigned "
                    "to analyst or administrator users"
                )
            )

        # -------------------------------------------------
        # ASSIGN INCIDENT
        # -------------------------------------------------

        update_response = (
            client
            .table("incidents")
            .update({
                "assigned_to": str(
                    request.assigned_to
                )
            })
            .eq(
                "id",
                str(incident_id)
            )
            .execute()
        )

        if not update_response.data:
            raise HTTPException(
                status_code=500,
                detail="Incident assignment failed"
            )

        updated_incident = (
            update_response.data[0]
        )

        # -------------------------------------------------
        # AUDIT LOG
        # -------------------------------------------------

        create_audit_log(
            token=current["token"],
            user_id=current["user"]["id"],
            action="ASSIGN_INCIDENT",
            resource_type="incident",
            resource_id=incident_id,
            metadata={
                "assigned_to": str(
                    request.assigned_to
                ),
                "assigned_role": assigned_user[
                    "role"
                ]
            }
        )

        return {
            "message": (
                "Incident assigned successfully"
            ),
            "incident": updated_incident,
            "assigned_user": assigned_user
        }

    except HTTPException:
        raise

    except Exception as e:

        print(
            "ASSIGN INCIDENT ERROR:",
            repr(e)
        )

        raise HTTPException(
            status_code=500,
            detail=(
                "Unable to assign incident"
            )
        )