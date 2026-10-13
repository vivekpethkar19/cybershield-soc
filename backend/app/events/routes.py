from datetime import datetime
from typing import Optional, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from supabase import create_client

from app.auth.dependencies import (
    require_viewer,
    require_analyst
)
from app.core.config import (
    SUPABASE_URL,
    SUPABASE_ANON_KEY
)


router = APIRouter(
    prefix="/events",
    tags=["Security Events"]
)


# =========================================================
# SECURITY EVENT REQUEST MODEL
# =========================================================

class SecurityEventCreate(BaseModel):
    event_type: str = Field(
        ...,
        min_length=1,
        max_length=100
    )

    source: str = Field(
        ...,
        min_length=1,
        max_length=100
    )

    timestamp: datetime

    asset: Optional[str] = Field(
        default=None,
        max_length=255
    )

    username: Optional[str] = Field(
        default=None,
        max_length=255
    )

    source_ip: Optional[str] = Field(
        default=None,
        max_length=45
    )

    process_name: Optional[str] = Field(
        default=None,
        max_length=255
    )

    command: Optional[str] = Field(
        default=None,
        max_length=2000
    )

    evidence: Optional[dict[str, Any]] = None

    severity: Optional[Literal[
    "low",
    "medium",
    "high",
    "critical"
]] = None

@staticmethod
def validate_severity(value: Optional[str]) -> Optional[str]:
    if value is not None and value.lower() not in {
        "low",
        "medium",
        "high",
        "critical"
    }:
        raise ValueError(
            "Severity must be one of: low, medium, high, critical"
        )
    return value.lower() if value is not None else None


# =========================================================
# CREATE SECURITY EVENT
# Analyst + Admin only
# =========================================================

@router.post("")
def create_security_event(
    event: SecurityEventCreate,
    current=Depends(require_analyst)
):
    try:
        # Convert validated Pydantic model to dictionary
        event_data = event.model_dump(
    mode="json",
    exclude_none=True
)


        # Create a Supabase client
        client = create_client(
            SUPABASE_URL,
            SUPABASE_ANON_KEY
        )

        # Attach the authenticated user's JWT
        # so PostgreSQL RLS sees the actual user.
        client.postgrest.auth(
            current["token"]
        )

        # Insert security event
        response = (
            client
            .table("security_events")
            .insert(event_data)
            .execute()
        )

        return {
            "message": "Security event created successfully",
            "event": response.data[0]
            if response.data
            else None
        }

    except HTTPException:
        raise

    except Exception as e:
        print(
            "CREATE EVENT ERROR:",
            repr(e)
        )

        raise HTTPException(
            status_code=500,
            detail="Unable to create security event"
        )


# =========================================================
# GET SECURITY EVENTS
# Viewer + Analyst + Admin
# =========================================================

@router.get("")
def get_security_events(
    current=Depends(require_viewer),
    limit: int = Query(
        default=50,
        ge=1,
        le=100
    )
):
    try:
        # Create Supabase client
        client = create_client(
            SUPABASE_URL,
            SUPABASE_ANON_KEY
        )

        # Attach authenticated user's JWT
        client.postgrest.auth(
            current["token"]
        )

        # Retrieve events
        response = (
            client
            .table("security_events")
            .select("*")
            .order(
                "timestamp",
                desc=True
            )
            .limit(limit)
            .execute()
        )

        return {
            "count": len(response.data),
            "events": response.data
        }

    except HTTPException:
        raise

    except Exception as e:
        print(
            "GET EVENTS ERROR:",
            repr(e)
        )

        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve security events"
        )


# =========================================================
# GET SINGLE SECURITY EVENT
# Viewer + Analyst + Admin
# =========================================================

@router.get("/{event_id}")
def get_security_event(
    event_id: UUID,
    current=Depends(require_viewer)
):
    try:
        # Create Supabase client
        client = create_client(
            SUPABASE_URL,
            SUPABASE_ANON_KEY
        )

        # Attach authenticated user's JWT
        client.postgrest.auth(
            current["token"]
        )

        # Find event by UUID
        response = (
            client
            .table("security_events")
            .select("*")
            .eq(
                "id",
                str(event_id)
            )
            .execute()
        )

        if not response.data:
            raise HTTPException(
                status_code=404,
                detail="Security event not found"
            )

        return {
            "event": response.data[0]
        }

    except HTTPException:
        raise

    except Exception as e:
        print(
            "GET EVENT ERROR:",
            repr(e)
        )

        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve security event"
        )
