from typing import Any


def detect_threat(
    event: dict[str, Any]
) -> list[dict[str, Any]]:
    """
    Analyze a security event using deterministic
    threat detection rules.

    IMPORTANT:
    This module detects threats only.

    Risk scoring is handled exclusively by:
        app.risk.engine.calculate_risk()

    Returns:
        A list of threat detections.
    """

    detections: list[dict[str, Any]] = []

    event_type = str(
        event.get(
            "event_type",
            ""
        )
    ).upper()

    severity = str(
        event.get(
            "severity",
            ""
        )
    ).lower()

    evidence = (
        event.get("evidence")
        or {}
    )

    # =========================================================
    # RULE 1: MULTIPLE FAILED LOGIN ATTEMPTS
    # =========================================================

    if event_type == "LOGIN_FAILURE":

        attempts = evidence.get(
            "attempts",
            0
        )

        if (
            isinstance(attempts, int)
            and attempts >= 5
        ):

            detections.append({

                "rule_id": "AUTH-001",

                "rule_name": (
                    "Multiple Failed Login Attempts"
                ),

                "description": (
                    "Multiple failed authentication "
                    "attempts were detected within "
                    "a short time window."
                ),

                "category": (
                    "Authentication Attack"
                ),

                "severity": "high",

                "evidence": {
                    "attempts": attempts,
                    "window": evidence.get(
                        "window"
                    )
                }
            })

    # =========================================================
    # RULE 2: HIGH SEVERITY SECURITY EVENT
    # =========================================================

    if severity == "high":

        detections.append({

            "rule_id": "GEN-001",

            "rule_name": (
                "High Severity Security Event"
            ),

            "description": (
                "A security event was reported "
                "with high severity."
            ),

            "category": (
                "Security Event"
            ),

            "severity": "high",

            "evidence": {
                "event_type": event_type
            }
        })

    # =========================================================
    # RULE 3: CRITICAL SEVERITY SECURITY EVENT
    # =========================================================

    if severity == "critical":

        detections.append({

            "rule_id": "GEN-002",

            "rule_name": (
                "Critical Severity Security Event"
            ),

            "description": (
                "A critical security event requires "
                "immediate security investigation."
            ),

            "category": (
                "Security Event"
            ),

            "severity": "critical",

            "evidence": {
                "event_type": event_type
            }
        })

    # =========================================================
    # RULE 4: SUSPICIOUS COMMAND EXECUTION
    # =========================================================

    command = str(
        event.get("command")
        or ""
    ).lower()

    suspicious_commands = [

        "powershell",

        "cmd.exe",

        "whoami",

        "certutil",

        "bitsadmin",

        "wmic",

        "curl",

        "wget"

    ]

    matched_commands = [

        cmd

        for cmd in suspicious_commands

        if cmd in command

    ]

    if matched_commands:

        detections.append({

            "rule_id": "EXEC-001",

            "rule_name": (
                "Suspicious Command Execution"
            ),

            "description": (
                "A command associated with potentially "
                "suspicious system activity was detected."
            ),

            "category": "Execution",

            "severity": "medium",

            "evidence": {

                "command": event.get(
                    "command"
                ),

                "matched_patterns": (
                    matched_commands
                )

            }

        })

    return detections