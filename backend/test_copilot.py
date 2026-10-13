from app.copilot import engine


def test_copilot_engine_functions_exist():
    """Verify all six public Copilot engine functions exist."""

    expected_functions = [
        "build_alert_explanation",
        "build_incident_explanation",
        "build_incident_summary",
        "build_remediation_recommendations",
        "build_investigation_assistance",
        "build_executive_security_summary",
    ]

    for function_name in expected_functions:
        function = getattr(engine, function_name, None)

        assert callable(function), (
            f"Copilot function is missing: {function_name}"
        )


def test_remediation_recommendations_function_exists():
    """Verify the public remediation function exists."""

    assert callable(engine.build_remediation_recommendations)

def test_build_alert_explanation_returns_expected_fields():
    """Verify alert explanations contain the expected output fields."""

    alert = {
        "id": "test-alert-001",
        "title": "Multiple Failed Login Attempts",
        "severity": "high",
        "risk_score": 75,
        "evidence": {
            "event_type": "LOGIN_FAILURE",
            "source_ip": "192.0.2.10",
            "username": "test-user",
            "asset": "test-server",
            "mitre_techniques": [
                {
                    "technique_id": "T1110",
                    "name": "Brute Force",
                    "tactic": "Credential Access",
                }
            ],
        },
    }

    result = engine.build_alert_explanation(alert)

    expected_fields = {
        "alert_id",
        "summary",
        "why_it_matters",
        "risk_explanation",
        "mitre_context",
        "recommended_actions",
        "evidence",
    }

    assert isinstance(result, dict)
    assert expected_fields.issubset(result.keys())
    assert result["alert_id"] == "test-alert-001"
    assert "high" in result["summary"].lower()
    assert result["risk_explanation"]["risk_score"] == 75
    assert result["evidence"]["source_ip"] == "192.0.2.10"
    assert any(
        item["technique_id"] == "T1110"
        for item in result["mitre_context"]
    )
    assert len(result["recommended_actions"]) > 0


def test_build_alert_explanation_handles_missing_optional_data():
    """Verify an alert with sparse data still produces an explanation."""

    alert = {}

    result = engine.build_alert_explanation(alert)

    assert isinstance(result, dict)
    assert result["alert_id"] is None
    assert result["risk_explanation"]["severity"] == "unknown"
    assert isinstance(result["recommended_actions"], list)

def test_remediation_recommendations_for_authentication_activity():
    """Verify authentication-related incidents receive recommendations."""

    incident = {
        "id": "test-incident-001",
        "title": "Suspicious Authentication Activity",
        "severity": "high",
        "risk_score": 75,
        "status": "open",
        "assigned_to": None,
    }

    linked_alerts = [
        {
            "id": "test-alert-001",
            "title": "Multiple Failed Login Attempts",
            "severity": "high",
            "evidence": {
                "event_type": "LOGIN_FAILURE",
                "source_ip": "192.0.2.10",
                "username": "test-user",
                "asset": "test-server",
            },
        }
    ]

    result = engine.build_remediation_recommendations(
        incident, linked_alerts
    )

    assert isinstance(result, dict)
    assert "recommendations" in result
    assert isinstance(result["recommendations"], list)
    assert len(result["recommendations"]) > 0

    titles = [
        recommendation.get("title", "").lower()
        for recommendation in result["recommendations"]
    ]

    assert any("authentication" in title for title in titles)


def test_remediation_recommendations_with_no_linked_alerts():
    """Verify recommendations can be generated without linked alerts."""

    incident = {
        "id": "test-incident-002",
        "title": "Unassigned Security Incident",
        "severity": "medium",
        "risk_score": 40,
        "status": "open",
        "assigned_to": None,
    }

    result = engine.build_remediation_recommendations(incident, [])

    assert isinstance(result, dict)
    assert "recommendations" in result
    assert isinstance(result["recommendations"], list)

def test_build_incident_explanation_returns_expected_fields():
    """Verify the incident explanation output structure."""

    incident = {
        "id": "test-incident-003",
        "title": "Suspicious Login Activity",
        "description": "Repeated failed login attempts detected.",
        "severity": "high",
        "risk_score": 75,
        "status": "investigating",
        "assigned_to": None,
    }

    linked_alerts = [
        {
            "id": "test-alert-003",
            "title": "Multiple Failed Login Attempts",
            "severity": "high",
            "risk_score": 75,
            "evidence": {
                "mitre_techniques": [
                    {
                        "technique_id": "T1110",
                        "name": "Brute Force",
                        "tactic": "Credential Access",
                    }
                ]
            },
        }
    ]

    result = engine.build_incident_explanation(incident, linked_alerts)

    assert isinstance(result, dict)
    assert result
    assert any(
        "incident" in key.lower() or "summary" in key.lower()
        for key in result
    )


def test_build_incident_summary_returns_dictionary():
    """Verify incident summaries are returned as dictionaries."""

    incident = {
        "id": "test-incident-004",
        "title": "Security Investigation",
        "description": "Suspicious activity requires review.",
        "severity": "medium",
        "risk_score": 45,
        "status": "investigating",
        "assigned_to": None,
    }

    result = engine.build_incident_summary(incident, [])

    assert isinstance(result, dict)
    assert result

def test_build_investigation_assistance_returns_dictionary():
    """Verify investigation assistance produces a result."""

    incident = {
        "id": "test-incident-005",
        "title": "Suspicious Authentication Activity",
        "description": "Repeated failed logins from one source.",
        "severity": "high",
        "risk_score": 75,
        "status": "investigating",
        "assigned_to": None,
    }

    linked_alerts = [
        {
            "id": "test-alert-005",
            "title": "Multiple Failed Login Attempts",
            "severity": "high",
            "evidence": {
                "event_type": "LOGIN_FAILURE",
                "source_ip": "192.0.2.10",
                "username": "test-user",
            },
        }
    ]

    result = engine.build_investigation_assistance(incident, linked_alerts)

    assert isinstance(result, dict)
    assert result


def test_build_executive_security_summary_returns_dictionary():
    """Verify executive security summaries produce a result."""

    result = engine.build_executive_security_summary(
        {
            "total_alerts": 10,
            "active_alerts": 4,
            "total_incidents": 5,
            "active_incidents": 3,
            "risk_distribution": {
                "critical": 1,
                "high": 2,
                "medium": 4,
                "low": 3,
            },
        }
    )

    assert isinstance(result, dict)
    assert result

def test_incident_explanation_uses_risk_engine_thresholds():
    """Risk wording should agree with the risk engine thresholds."""

    incident = {
        "id": "risk-boundary-001",
        "title": "Risk Boundary Test",
        "severity": "medium",
        "risk_score": 50,
        "status": "investigating",
    }

    result = engine.build_incident_explanation(incident, [])

    # The risk engine classifies scores >= 50 as high.
    assert "high risk score" in result["why_it_matters"].lower()


def test_incident_explanation_handles_missing_risk_score():
    """An incident without a risk score should still be explainable."""

    incident = {
        "id": "missing-score-001",
        "title": "Missing Score Test",
        "severity": "medium",
        "status": "open",
    }

    result = engine.build_incident_explanation(incident, [])

    assert isinstance(result, dict)
    assert result["incident_context"]["risk_score"] is None
    assert result["summary"]


def test_executive_summary_handles_malformed_risk_score():
    """Malformed risk scores should not crash the executive summary."""

    incident = {
        "id": "invalid-score-001",
        "title": "Malformed Score Test",
        "severity": "high",
        "risk_score": "unknown",
        "status": "investigating",
    }

    result = engine.build_executive_security_summary(incident, [])

    assert isinstance(result, dict)
    assert result["incident_overview"]["risk_score"] == "unknown"
    assert result["executive_summary"]

def test_remediation_prioritizes_authentication_and_command_evidence():
    """Both authentication and command evidence should be recognized."""

    incident = {
        "id": "remediation-001",
        "severity": "critical",
        "risk_score": 90,
        "status": "investigating",
        "assigned_to": "analyst-001",
    }

    linked_alerts = [
        {
            "id": "alert-auth-001",
            "evidence": {
                "event_type": "LOGIN_FAILURE",
                "source_ip": "192.0.2.10",
            },
        },
        {
            "id": "alert-command-001",
            "evidence": {
                "event_type": "COMMAND_EXECUTION",
                "command": "example-command",
                "asset": "test-server",
            },
        },
    ]

    result = engine.build_remediation_recommendations(
        incident, linked_alerts
    )

    titles = {
        item["title"]
        for item in result["recommendations"]
    }

    assert "Investigate authentication activity" in titles
    assert "Review command execution" in titles
    assert "Investigate affected assets" in titles
    assert result["recommendation_count"] == len(result["recommendations"])


def test_remediation_does_not_invent_observed_evidence():
    """Missing alert evidence should remain missing from evidence context."""

    incident = {
        "id": "remediation-002",
        "severity": "medium",
        "risk_score": 40,
        "status": "open",
        "assigned_to": "analyst-002",
    }

    result = engine.build_remediation_recommendations(incident, [])

    assert result["evidence_context"]["affected_assets"] == []
    assert result["evidence_context"]["source_ips"] == []
    assert result["evidence_context"]["usernames"] == []
    assert result["evidence_context"]["commands"] == []

def test_incident_summary_deduplicates_event_ids_and_mitre_techniques():
    """Repeated events and techniques should appear only once."""

    incident = {
        "id": "summary-001",
        "title": "Correlated Security Incident",
        "description": "Related security events require investigation.",
        "severity": "high",
        "risk_score": 75,
        "status": "investigating",
    }

    technique = {
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
    }

    linked_alerts = [
        {
            "id": "alert-001",
            "title": "Failed Logins",
            "evidence": {
                "correlation": {
                    "event_ids": ["event-001", "event-002"],
                    "mitre_techniques": [technique],
                }
            },
        },
        {
            "id": "alert-002",
            "title": "Related Failed Logins",
            "evidence": {
                "correlation": {
                    "event_ids": ["event-002", "event-003"],
                    "mitre_techniques": [technique],
                }
            },
        },
    ]

    result = engine.build_incident_summary(incident, linked_alerts)

    assert result["related_event_ids"] == [
        "event-001", "event-002", "event-003"
    ]
    assert len(result["mitre_techniques"]) == 1
    assert result["statistics"]["linked_alert_count"] == 2
    assert result["statistics"]["related_event_count"] == 3
    assert result["statistics"]["mitre_technique_count"] == 1


def test_incident_summary_handles_no_linked_alerts():
    """An incident without linked alerts should still have valid statistics."""

    incident = {
        "id": "summary-002",
        "title": "Unlinked Security Incident",
        "severity": "medium",
        "risk_score": 40,
        "status": "open",
    }

    result = engine.build_incident_summary(incident, [])

    assert result["alerts"] == []
    assert result["related_event_ids"] == []
    assert result["mitre_techniques"] == []
    assert result["statistics"] == {
        "linked_alert_count": 0,
        "related_event_count": 0,
        "mitre_technique_count": 0,
    }
