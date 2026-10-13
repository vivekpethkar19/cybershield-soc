from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from supabase import create_client

from app.auth.dependencies import require_viewer, require_analyst
from app.core.config import SUPABASE_URL, SUPABASE_ANON_KEY


router = APIRouter(
    prefix="/alerts",
    tags=["Alert Management"]
)


class AlertStatusUpdate(BaseModel):
    status: str = Field(..., min_length=1, max_length=30)


ALLOWED_STATUS_TRANSITIONS = {
    "new": ["acknowledged"],
    "acknowledged": ["investigating"],
    "investigating": ["resolved"],
    "resolved": []
}


def get_user_client(token: str):
    """
    Create a Supabase client authenticated as the current user.
    This ensures RLS evaluates the request using the authenticated user.
    """
    client = create_client(
        SUPABASE_URL,
        SUPABASE_ANON_KEY
    )

    client.postgrest.auth(token)

    return client


@router.get("")
def get_alerts(
    current=Depends(require_viewer),
    limit: int = Query(default=50, ge=1, le=100)
):
    """
    Retrieve security alerts.
    """
    try:
        client = get_user_client(current["token"])

        response = (
            client
            .table("alerts")
            .select("*")
            .order("created_at", desc=True)
            .limit(limit)
            .execute()
        )

        return {
            "count": len(response.data),
            "alerts": response.data
        }

    except Exception as e:
        print("GET ALERTS ERROR:", repr(e))
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve alerts"
        )


@router.get("/{alert_id}")
def get_alert(
    alert_id: UUID,
    current=Depends(require_viewer)
):
    """
    Retrieve a single security alert.
    """
    try:
        client = get_user_client(current["token"])

        response = (
            client
            .table("alerts")
            .select("*")
            .eq("id", str(alert_id))
            .execute()
        )

        if not response.data:
            raise HTTPException(
                status_code=404,
                detail="Alert not found"
            )

        return {
            "alert": response.data[0]
        }

    except HTTPException:
        raise

    except Exception as e:
        print("GET ALERT ERROR:", repr(e))
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve alert"
        )


@router.patch("/{alert_id}/status")
def update_alert_status(
    alert_id: UUID,
    request: AlertStatusUpdate,
    current=Depends(require_analyst)
):
    """
    Update an alert status according to the allowed SOC alert lifecycle
    and create an audit log.
    """

    try:
        # ---------------------------------------------------------
        # 1. Validate requested status
        # ---------------------------------------------------------

        new_status = request.status.lower().strip()

        valid_statuses = {
            "new",
            "acknowledged",
            "investigating",
            "resolved"
        }

        if new_status not in valid_statuses:
            raise HTTPException(
                status_code=400,
                detail=(
                    "Invalid status. Allowed values: "
                    "new, acknowledged, investigating, resolved"
                )
            )

        # ---------------------------------------------------------
        # 2. Create authenticated Supabase client
        # ---------------------------------------------------------

        client = get_user_client(current["token"])

        # ---------------------------------------------------------
        # 3. Retrieve current alert
        # ---------------------------------------------------------

        alert_response = (
            client
            .table("alerts")
            .select("*")
            .eq("id", str(alert_id))
            .execute()
        )

        if not alert_response.data:
            raise HTTPException(
                status_code=404,
                detail="Alert not found"
            )

        alert = alert_response.data[0]

        current_status = str(
            alert.get("status", "")
        ).lower()

        # ---------------------------------------------------------
        # 4. Validate lifecycle transition
        # ---------------------------------------------------------

        allowed_next_statuses = ALLOWED_STATUS_TRANSITIONS.get(
            current_status,
            []
        )

        if new_status not in allowed_next_statuses:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Invalid status transition: "
                    f"{current_status} → {new_status}. "
                    f"Allowed next statuses: {allowed_next_statuses}"
                )
            )

        # ---------------------------------------------------------
        # 5. Update alert status
        # ---------------------------------------------------------

        update_response = (
            client
            .table("alerts")
            .update({
                "status": new_status
            })
            .eq("id", str(alert_id))
            .execute()
        )

        if not update_response.data:
            raise HTTPException(
                status_code=500,
                detail="Alert status update failed"
            )

        updated_alert = update_response.data[0]

        # ---------------------------------------------------------
        # 6. Create audit log
        # ---------------------------------------------------------

        audit_payload = {
            "user_id": current["user"]["id"],
            "action": "UPDATE_ALERT_STATUS",
            "resource_type": "alert",
            "resource_id": str(alert_id),
            "metadata": {
                "previous_status": current_status,
                "new_status": new_status
            }
        }

        try:
            audit_client = get_user_client(current["token"])

            audit_response = (
                audit_client
                .table("audit_logs")
                .insert(audit_payload)
                .execute()
            )

            print(
                "ALERT AUDIT LOG CREATED:",
                audit_response.data
            )

            if not audit_response.data:
                print(
                    "ALERT AUDIT LOG WARNING: "
                    "insert returned no data"
                )

        except Exception as audit_error:
            print(
                "ALERT AUDIT LOG ERROR:",
                repr(audit_error)
            )

            # Do not undo the successful alert status update.
            # Audit failure is logged for investigation.

        # ---------------------------------------------------------
        # 7. Return updated alert
        # ---------------------------------------------------------

        return {
            "message": "Alert status updated successfully",
            "previous_status": current_status,
            "new_status": new_status,
            "alert": updated_alert
        }

    except HTTPException:
        raise

    except Exception as e:
        print(
            "UPDATE ALERT STATUS ERROR:",
            repr(e)
        )

        raise HTTPException(
            status_code=500,
            detail="Unable to update alert status"
        )