from fastapi import APIRouter, Depends, HTTPException, Query

from app.auth.dependencies import require_viewer
from app.core.supabase import supabase

router = APIRouter(
    prefix="/mitre",
    tags=["MITRE ATT&CK"],
)


@router.get("/techniques")
def get_mitre_techniques(
    limit: int = Query(default=20, ge=1, le=100),
    current=Depends(require_viewer),
):
    try:
        response = (
            supabase
            .table("mitre_techniques")
            .select("id, name, description, tactic, url")
            .order("id")
            .limit(limit)
            .execute()
        )

        techniques = response.data or []

        return {
            "message": "MITRE ATT&CK techniques retrieved successfully",
            "count": len(techniques),
            "techniques": techniques,
        }

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Failed to retrieve MITRE ATT&CK techniques.",
        )


@router.get("/techniques/{technique_id}")
def get_mitre_technique(
    technique_id: str,
    current=Depends(require_viewer),
):
    normalized_id = technique_id.strip().upper()

    try:
        response = (
            supabase
            .table("mitre_techniques")
            .select("id, name, description, tactic, url")
            .eq("id", normalized_id)
            .limit(1)
            .execute()
        )

        techniques = response.data or []

        if not techniques:
            raise HTTPException(
                status_code=404,
                detail=f"MITRE technique {normalized_id} not found.",
            )

        return {
            "message": "MITRE ATT&CK technique retrieved successfully",
            "technique": techniques[0],
        }

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Failed to retrieve MITRE ATT&CK technique.",
        )
