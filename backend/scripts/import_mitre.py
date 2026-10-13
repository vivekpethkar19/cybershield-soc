import os
import requests

from supabase import create_client
from dotenv import load_dotenv


# =========================================================
# CONFIGURATION
# =========================================================

load_dotenv()

SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_SERVICE_ROLE_KEY = os.getenv(
    "SUPABASE_SERVICE_ROLE_KEY"
)

MITRE_URL = (
    "https://raw.githubusercontent.com/"
    "mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)


if not SUPABASE_URL:
    raise ValueError(
        "SUPABASE_URL is not configured"
    )

if not SUPABASE_SERVICE_ROLE_KEY:
    raise ValueError(
        "SUPABASE_SERVICE_ROLE_KEY is not configured"
    )


# =========================================================
# CREATE SUPABASE CLIENT
# =========================================================

supabase = create_client(
    SUPABASE_URL,
    SUPABASE_SERVICE_ROLE_KEY
)


# =========================================================
# DOWNLOAD MITRE ATT&CK DATA
# =========================================================

def download_mitre_data():

    print(
        "Downloading MITRE ATT&CK Enterprise data..."
    )

    response = requests.get(
        MITRE_URL,
        timeout=60
    )

    response.raise_for_status()

    print(
        "MITRE ATT&CK data downloaded successfully."
    )

    return response.json()


# =========================================================
# EXTRACT ATT&CK TECHNIQUES
# =========================================================

def extract_techniques(data):

    techniques = []

    objects = data.get(
        "objects",
        []
    )

    for obj in objects:

        if obj.get("type") != "attack-pattern":
            continue

        if obj.get("revoked", False):
            continue

        if obj.get("x_mitre_deprecated", False):
            continue

        external_id = None

        for reference in obj.get(
            "external_references",
            []
        ):

            if (
                reference.get("source_name")
                == "mitre-attack"
                and reference.get("external_id")
            ):

                external_id = reference.get(
                    "external_id"
                )

                break

        if not external_id:
            continue

        name = obj.get("name")

        if not name:
            continue

        description = obj.get(
            "description"
        )

        tactics = obj.get(
            "kill_chain_phases",
            []
        )

        tactic_names = []

        for tactic in tactics:

            phase_name = tactic.get(
                "phase_name"
            )

            if phase_name:
                tactic_names.append(
                    phase_name
                )

        tactic = ", ".join(
            sorted(
                set(tactic_names)
            )
        )

        url = (
            "https://attack.mitre.org/techniques/"
            f"{external_id.replace('.', '/')}/"
        )

        techniques.append({
            "id": external_id,
            "name": name,
            "tactic": tactic or None,
            "description": description,
            "url": url
        })

    return techniques


# =========================================================
# VERIFY DATABASE CONNECTION
# =========================================================

def verify_database_connection():

    print(
        "Verifying Supabase database connection..."
    )

    response = (
        supabase
        .table("mitre_techniques")
        .select("id")
        .limit(1)
        .execute()
    )

    print(
        "Supabase database connection verified."
    )

    return response


# =========================================================
# CLEAR EXISTING RECORDS
# =========================================================

def clear_existing_techniques():

    print(
        "Removing existing MITRE technique records..."
    )

    response = (
        supabase
        .table("mitre_techniques")
        .delete()
        .neq("id", "")
        .execute()
    )

    print(
        "Existing MITRE technique records removed."
    )

    return response


# =========================================================
# INSERT TECHNIQUES
# =========================================================

def import_techniques(techniques):

    total = len(techniques)

    print(
        f"Preparing to import {total} techniques..."
    )

    batch_size = 100

    imported = 0

    for start in range(
        0,
        total,
        batch_size
    ):

        batch = techniques[
            start:start + batch_size
        ]

        try:

            response = (
                supabase
                .table("mitre_techniques")
                .insert(batch)
                .execute()
            )

        except Exception as e:

            print(
                "\nERROR DURING INSERT"
            )

            print(
                repr(e)
            )

            raise

        if not response.data:

            raise RuntimeError(
                f"Insert returned no data "
                f"for batch starting at {start}."
            )

        inserted_count = len(
            response.data
        )

        imported += inserted_count

        print(
            f"Imported "
            f"{imported}/{total}"
        )

    return imported


# =========================================================
# VERIFY IMPORT
# =========================================================

def verify_import():

    print(
        "\nVerifying imported MITRE data..."
    )

    # -----------------------------------------------------
    # Count records
    # -----------------------------------------------------

    count_response = (
        supabase
        .table("mitre_techniques")
        .select(
            "id",
            count="exact"
        )
        .execute()
    )

    count = count_response.count

    print(
        f"Database technique count: {count}"
    )

    if count != 697:

        raise RuntimeError(
            "MITRE import verification failed. "
            f"Expected 697 records but found {count}."
        )

    # -----------------------------------------------------
    # Verify T1110
    # -----------------------------------------------------

    t1110_response = (
        supabase
        .table("mitre_techniques")
        .select(
            "id,name,tactic,description,url"
        )
        .eq(
            "id",
            "T1110"
        )
        .limit(1)
        .execute()
    )

    if not t1110_response.data:

        raise RuntimeError(
            "MITRE verification failed: T1110 "
            "was not found."
        )

    print(
        "T1110 verified:"
    )

    print(
        t1110_response.data[0]
    )

    # -----------------------------------------------------
    # Verify T1059
    # -----------------------------------------------------

    t1059_response = (
        supabase
        .table("mitre_techniques")
        .select(
            "id,name,tactic,description,url"
        )
        .eq(
            "id",
            "T1059"
        )
        .limit(1)
        .execute()
    )

    if not t1059_response.data:

        raise RuntimeError(
            "MITRE verification failed: T1059 "
            "was not found."
        )

    print(
        "T1059 verified:"
    )

    print(
        t1059_response.data[0]
    )

    print(
        "\nMITRE database verification successful."
    )


# =========================================================
# MAIN
# =========================================================

def main():

    print(
        "=========================================="
    )

    print(
        " CyberShield SOC - MITRE ATT&CK Importer"
    )

    print(
        "=========================================="
    )

    verify_database_connection()

    data = download_mitre_data()

    techniques = extract_techniques(
        data
    )

    if not techniques:

        raise RuntimeError(
            "No MITRE ATT&CK techniques were found."
        )

    print(
        f"Preparing to import "
        f"{len(techniques)} techniques..."
    )

    clear_existing_techniques()

    imported = import_techniques(
        techniques
    )

    print(
        "\n=========================================="
    )

    print(
        "MITRE ATT&CK import completed."
    )

    print(
        f"Techniques inserted: {imported}"
    )

    print(
        "=========================================="
    )

    verify_import()


if __name__ == "__main__":
    main()