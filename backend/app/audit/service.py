from typing import Any
from uuid import UUID

from supabase import create_client

from app.core.config import (
    SUPABASE_URL,
    SUPABASE_ANON_KEY
)


def create_audit_log(
    token: str,
    user_id: str | UUID,
    action: str,
    resource_type: str | None = None,
    resource_id: str | UUID | None = None,
    metadata: dict[str, Any] | None = None
):
    """
    Create an audit log entry for a security-sensitive action.
    """

    try:
        client = create_client(
            SUPABASE_URL,
            SUPABASE_ANON_KEY
        )

        client.postgrest.auth(token)

        audit_data = {
            "user_id": str(user_id),
            "action": action,
            "resource_type": resource_type,
            "resource_id": (
                str(resource_id)
                if resource_id
                else None
            ),
            "metadata": metadata or {}
        }

        response = (
            client
            .table("audit_logs")
            .insert(audit_data)
            .execute()
        )

        return (
            response.data[0]
            if response.data
            else None
        )

    except Exception as e:
        # Audit failure should be visible in the backend logs.
        # We do not expose internal database details to users.
        print(
            "CREATE AUDIT LOG ERROR:",
            repr(e)
        )

        return None