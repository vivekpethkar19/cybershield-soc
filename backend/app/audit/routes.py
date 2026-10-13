from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query

from supabase import create_client

from app.auth.dependencies import require_viewer
from app.core.config import (
    SUPABASE_URL,
    SUPABASE_ANON_KEY
)


router = APIRouter(
    prefix="/audit-logs",
    tags=["Audit Logs"]
)


# =========================================================
# GET ALL AUDIT LOGS
# =========================================================

@router.get("")
def get_audit_logs(
    current=Depends(require_viewer),
    limit: int = Query(
        default=100,
        ge=1,
        le=200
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
            .table("audit_logs")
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
            "audit_logs": response.data
        }

    except Exception as e:
        print(
            "GET AUDIT LOGS ERROR:",
            repr(e)
        )

        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve audit logs"
        )


# =========================================================
# GET AUDIT LOGS FOR RESOURCE
# =========================================================

@router.get("/resource/{resource_id}")
def get_resource_audit_logs(
    resource_id: UUID,
    current=Depends(require_viewer),
    resource_type: str | None = None
):
    try:
        client = create_client(
            SUPABASE_URL,
            SUPABASE_ANON_KEY
        )

        client.postgrest.auth(
            current["token"]
        )

        query = (
            client
            .table("audit_logs")
            .select("*")
            .eq(
                "resource_id",
                str(resource_id)
            )
        )

        if resource_type:
            query = query.eq(
                "resource_type",
                resource_type
            )

        response = (
            query
            .order(
                "created_at",
                desc=False
            )
            .execute()
        )

        return {
            "count": len(response.data),
            "resource_id": str(resource_id),
            "resource_type": resource_type,
            "timeline": response.data
        }

    except Exception as e:
        print(
            "GET RESOURCE AUDIT LOGS ERROR:",
            repr(e)
        )

        raise HTTPException(
            status_code=500,
            detail=(
                "Unable to retrieve resource audit logs"
            )
        )