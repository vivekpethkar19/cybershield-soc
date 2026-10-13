from app.risk.engine import (
    calculate_risk,
    calculate_vulnerability_risk,
)


def test_existing_threat_risk():

    event = {
        "event_type": "LOGIN_FAILURE",
        "severity": "high",
        "asset_criticality": "medium",
        "evidence": {
            "attempts": 8,
            "source_ip": "10.0.0.10",
            "window": "5 minutes",
        },
    }

    result = calculate_risk(event)

    print("\nThreat Risk:")
    print(result)

    assert result["risk_score"] > 0
    assert result["risk_level"] in (
        "low",
        "medium",
        "high",
        "critical",
    )


def test_vulnerability_risk():

    findings = [
        {
            "severity": "high",
            "title": "Unencrypted HTTP",
        },
        {
            "severity": "medium",
            "title": "Non-standard web port",
        },
    ]

    result = calculate_vulnerability_risk(
        findings=findings,
        asset_criticality="high",
        exposure_level="medium",
    )

    print("\nVulnerability Risk:")
    print(result)

    assert result["risk_score"] > 0
    assert result["risk_level"] in (
        "low",
        "medium",
        "high",
        "critical",
    )

    assert result["factors"]["highest_severity"] == "high"
    assert result["factors"]["finding_count"] == 2


def test_empty_vulnerability_findings():

    result = calculate_vulnerability_risk(
        findings=[]
    )

    print("\nEmpty Vulnerability Risk:")
    print(result)

    assert result["risk_score"] == 0
    assert result["factors"]["finding_count"] == 0


if __name__ == "__main__":

    test_existing_threat_risk()
    test_vulnerability_risk()
    test_empty_vulnerability_findings()

    print("\nRisk engine tests passed successfully.")

def test_clamp_score_limits_values_to_zero_and_one_hundred():
    """Verify scores remain within the 0–100 range."""

    from app.risk.engine import clamp_score

    assert clamp_score(-10) == 0
    assert clamp_score(0) == 0
    assert clamp_score(50) == 50
    assert clamp_score(100) == 100
    assert clamp_score(120) == 100


def test_classify_risk_threshold_boundaries():
    """Verify every risk classification boundary."""

    from app.risk.engine import classify_risk

    assert classify_risk(0) == "low"
    assert classify_risk(24) == "low"

    assert classify_risk(25) == "medium"
    assert classify_risk(49) == "medium"

    assert classify_risk(50) == "high"
    assert classify_risk(74) == "high"

    assert classify_risk(75) == "critical"
    assert classify_risk(100) == "critical"


def test_threat_risk_includes_explainable_factors():
    """Verify threat risk output includes its contributing factors."""

    event = {
        "event_type": "LOGIN_FAILURE",
        "severity": "high",
        "asset_criticality": "medium",
        "evidence": {
            "attempts": 8,
            "source_ip": "192.0.2.10",
            "window": "5 minutes",
        },
    }

    result = calculate_risk(event)

    assert 0 <= result["risk_score"] <= 100
    assert result["risk_score"] == 85
    assert result["risk_level"] == "critical"
    assert result["factors"]["base_score"] == 70
    assert result["factors"]["asset_criticality_bonus"] == 5
    assert result["factors"]["evidence_bonus"] == 10


def test_empty_vulnerability_findings_return_zero_risk():
    """Verify empty vulnerability results have zero risk."""

    result = calculate_vulnerability_risk(findings=[])

    assert result["risk_score"] == 0
    assert result["risk_level"] == "low"
    assert result["factors"]["finding_count"] == 0
