from typing import Any


# =========================================================
# RISK ENGINE
# =========================================================

SEVERITY_BASE_SCORES = {
    "low": 20,
    "medium": 40,
    "high": 70,
    "critical": 90
}


ASSET_CRITICALITY_BONUS = {
    "low": 0,
    "medium": 5,
    "high": 10,
    "critical": 15
}


EXPOSURE_BONUS = {
    "none": 0,
    "low": 5,
    "medium": 10,
    "high": 15
}


def clamp_score(score: float) -> int:
    """
    Keep risk score between 0 and 100.
    """

    return max(
        0,
        min(
            100,
            round(score)
        )
    )


def classify_risk(score: int) -> str:
    """
    Convert numerical risk score into
    a human-readable risk level.
    """

    if score >= 75:
        return "critical"

    if score >= 50:
        return "high"

    if score >= 25:
        return "medium"

    return "low"


# =========================================================
# THREAT DETECTION RISK
# =========================================================

def calculate_risk(
    event: dict[str, Any],
    detection: dict[str, Any] | None = None
) -> dict[str, Any]:
    """
    Calculate an explainable risk score for security events.

    Factors:
    - Event severity
    - Detection risk
    - Asset criticality
    - Evidence strength

    This function preserves the existing Threat Detection
    risk calculation behavior.
    """

    event_severity = str(
        event.get(
            "severity",
            "low"
        )
    ).lower()

    base_score = SEVERITY_BASE_SCORES.get(
        event_severity,
        20
    )

    detection_score = 0

    if detection:
        detection_score = int(
            detection.get(
                "risk_score",
                0
            )
        )

    # -----------------------------------------------------
    # COMBINE EVENT + DETECTION SCORE
    # -----------------------------------------------------

    if detection_score > 0:
        score = (
            base_score * 0.4
            +
            detection_score * 0.6
        )
    else:
        score = base_score

    # -----------------------------------------------------
    # ASSET CRITICALITY
    # -----------------------------------------------------

    asset_criticality = str(
        event.get(
            "asset_criticality",
            "low"
        )
    ).lower()

    asset_bonus = ASSET_CRITICALITY_BONUS.get(
        asset_criticality,
        0
    )

    score += asset_bonus

    # -----------------------------------------------------
    # EVIDENCE STRENGTH
    # -----------------------------------------------------

    evidence = event.get(
        "evidence"
    ) or {}

    evidence_bonus = 0

    if isinstance(evidence, dict):

        if len(evidence) >= 3:
            evidence_bonus += 5

        if (
            "source_ip" in evidence
            or
            "process" in evidence
            or
            "command" in evidence
        ):
            evidence_bonus += 5

    score += evidence_bonus

    # -----------------------------------------------------
    # FINAL SCORE
    # -----------------------------------------------------

    final_score = clamp_score(
        score
    )

    risk_level = classify_risk(
        final_score
    )

    return {
        "risk_score": final_score,
        "risk_level": risk_level,
        "factors": {
            "event_severity": event_severity,
            "base_score": base_score,
            "detection_score": detection_score,
            "asset_criticality": asset_criticality,
            "asset_criticality_bonus": asset_bonus,
            "evidence_bonus": evidence_bonus
        }
    }


# =========================================================
# VULNERABILITY RISK
# =========================================================

def calculate_vulnerability_risk(
    findings: list[dict[str, Any]],
    asset_criticality: str = "low",
    exposure_level: str = "none"
) -> dict[str, Any]:
    """
    Calculate an explainable risk score for vulnerability findings.

    Factors:
    - Highest vulnerability severity
    - Number of findings
    - Asset criticality
    - Exposure level
    - Multiple high/critical findings

    This function is intentionally separate from calculate_risk()
    because vulnerability assessments have different inputs from
    security events.
    """

    if not findings:
        return {
            "risk_score": 0,
            "risk_level": "low",
            "factors": {
                "highest_severity": "none",
                "finding_count": 0,
                "asset_criticality": asset_criticality,
                "asset_criticality_bonus": 0,
                "exposure_level": exposure_level,
                "exposure_bonus": 0,
                "multiple_high_severity_bonus": 0
            }
        }

    normalized_criticality = str(
        asset_criticality or "low"
    ).lower()

    normalized_exposure = str(
        exposure_level or "none"
    ).lower()

    if normalized_criticality not in ASSET_CRITICALITY_BONUS:
        normalized_criticality = "low"

    if normalized_exposure not in EXPOSURE_BONUS:
        normalized_exposure = "none"

    severity_values = []

    for finding in findings:
        severity = str(
            finding.get(
                "severity",
                "low"
            )
        ).lower()

        severity_score = SEVERITY_BASE_SCORES.get(
            severity,
            20
        )

        severity_values.append(
            (
                severity_score,
                severity
            )
        )

    highest_score, highest_severity = max(
        severity_values,
        key=lambda item: item[0]
    )

    # -----------------------------------------------------
    # FINDING COUNT BONUS
    # -----------------------------------------------------

    finding_count = len(findings)

    finding_count_bonus = min(
        15,
        max(
            0,
            finding_count - 1
        ) * 5
    )

    # -----------------------------------------------------
    # MULTIPLE HIGH/CRITICAL BONUS
    # -----------------------------------------------------

    high_severity_count = sum(
        1
        for score, severity in severity_values
        if severity in ("high", "critical")
    )

    multiple_high_severity_bonus = 0

    if high_severity_count >= 2:
        multiple_high_severity_bonus = 10

    # -----------------------------------------------------
    # ASSET CRITICALITY
    # -----------------------------------------------------

    asset_bonus = ASSET_CRITICALITY_BONUS[
        normalized_criticality
    ]

    # -----------------------------------------------------
    # EXPOSURE
    # -----------------------------------------------------

    exposure_bonus = EXPOSURE_BONUS[
        normalized_exposure
    ]

    # -----------------------------------------------------
    # FINAL SCORE
    # -----------------------------------------------------

    score = (
        highest_score
        +
        finding_count_bonus
        +
        multiple_high_severity_bonus
        +
        asset_bonus
        +
        exposure_bonus
    )

    final_score = clamp_score(
        score
    )

    risk_level = classify_risk(
        final_score
    )

    return {
        "risk_score": final_score,
        "risk_level": risk_level,
        "factors": {
            "highest_severity": highest_severity,
            "finding_count": finding_count,
            "finding_count_bonus": finding_count_bonus,
            "high_severity_count": high_severity_count,
            "multiple_high_severity_bonus": (
                multiple_high_severity_bonus
            ),
            "asset_criticality": normalized_criticality,
            "asset_criticality_bonus": asset_bonus,
            "exposure_level": normalized_exposure,
            "exposure_bonus": exposure_bonus
        }
    }