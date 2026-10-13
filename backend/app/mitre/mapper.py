from typing import Any

from supabase import create_client

from app.core.config import (
    SUPABASE_URL,
    SUPABASE_ANON_KEY
)


# =========================================================
# CYBERSHIELD SOC → MITRE ATT&CK MAPPING
# =========================================================

DETECTION_TO_TECHNIQUE = {

    # Multiple failed authentication attempts
    "AUTH-001": "T1110",

    # Suspicious command execution
    "EXEC-001": "T1059",

}


# =========================================================
# CREATE SUPABASE CLIENT
# =========================================================

def get_mitre_client():

    return create_client(
        SUPABASE_URL,
        SUPABASE_ANON_KEY
    )


# =========================================================
# MAP DETECTION TO MITRE
# =========================================================

def map_detection_to_mitre(
    detection: dict[str, Any]
) -> dict[str, Any] | None:
    """
    Map a CyberShield detection rule to a MITRE
    ATT&CK technique and retrieve the official
    technique metadata from Supabase.

    Returns None when no mapping exists.
    """

    rule_id = str(
        detection.get(
            "rule_id",
            ""
        )
    )

    technique_id = (
        DETECTION_TO_TECHNIQUE.get(
            rule_id
        )
    )

    # -----------------------------------------------------
    # No MITRE mapping
    # -----------------------------------------------------

    if not technique_id:
        return None

    # -----------------------------------------------------
    # Query MITRE database
    # -----------------------------------------------------

    try:

        client = get_mitre_client()

        response = (
            client
            .table("mitre_techniques")
            .select(
                "id,name,tactic,description,url"
            )
            .eq(
                "id",
                technique_id
            )
            .limit(1)
            .execute()
        )

        if not response.data:

            return {
                "technique_id": technique_id,
                "name": None,
                "tactic": None,
                "description": None,
                "url": None,
                "found": False
            }

        technique = response.data[0]

        return {
            "technique_id": technique["id"],
            "name": technique["name"],
            "tactic": technique.get(
                "tactic"
            ),
            "description": technique.get(
                "description"
            ),
            "url": technique.get(
                "url"
            ),
            "found": True
        }

    except Exception as e:

        print(
            "MITRE LOOKUP ERROR:",
            repr(e)
        )

        return {
            "technique_id": technique_id,
            "name": None,
            "tactic": None,
            "description": None,
            "url": None,
            "found": False
        }