from app.correlation.engine import correlate_events


def make_event(
    event_id,
    event_type,
    timestamp,
    source_ip="10.0.0.25",
    username="admin",
    asset="SERVER-01",
    command=None,
):
    return {
        "id": event_id,
        "event_type": event_type,
        "source": "windows-security",
        "timestamp": timestamp,
        "asset": asset,
        "username": username,
        "source_ip": source_ip,
        "process_name": None,
        "command": command,
        "evidence": {},
        "severity": "high",
    }


def test_authentication_attack_followed_by_command():
    events = [
        make_event(
            "event-001",
            "LOGIN_FAILURE",
            "2026-09-07T10:00:00+00:00",
        ),
        make_event(
            "event-002",
            "LOGIN_FAILURE",
            "2026-09-07T10:02:00+00:00",
        ),
        make_event(
            "event-003",
            "LOGIN_FAILURE",
            "2026-09-07T10:05:00+00:00",
        ),
        make_event(
            "event-004",
            "COMMAND_EXECUTION",
            "2026-09-07T10:08:00+00:00",
            command="powershell.exe -Command Get-Process",
        ),
    ]

    results = correlate_events(events)

    assert len(results) == 1

    correlation = results[0]

    assert correlation["correlation_rule_id"] == "CORR-001"
    assert correlation["severity"] == "high"
    assert correlation["status"] == "new"
    assert correlation["risk_score"] >= 70

    assert len(correlation["event_ids"]) == 4

    technique_ids = {
        technique["technique_id"]
        for technique in correlation["mitre_techniques"]
    }

    assert "T1110" in technique_ids
    assert "T1059" in technique_ids


def test_two_login_failures_should_not_correlate():
    events = [
        make_event(
            "event-001",
            "LOGIN_FAILURE",
            "2026-09-07T10:00:00+00:00",
        ),
        make_event(
            "event-002",
            "LOGIN_FAILURE",
            "2026-09-07T10:02:00+00:00",
        ),
        make_event(
            "event-003",
            "COMMAND_EXECUTION",
            "2026-09-07T10:05:00+00:00",
            command="powershell.exe -Command Get-Process",
        ),
    ]

    results = correlate_events(events)

    assert results == []


def test_events_outside_time_window_should_not_correlate():
    events = [
        make_event(
            "event-001",
            "LOGIN_FAILURE",
            "2026-09-07T10:00:00+00:00",
        ),
        make_event(
            "event-002",
            "LOGIN_FAILURE",
            "2026-09-07T10:02:00+00:00",
        ),
        make_event(
            "event-003",
            "LOGIN_FAILURE",
            "2026-09-07T10:05:00+00:00",
        ),
        make_event(
            "event-004",
            "COMMAND_EXECUTION",
            "2026-09-07T10:30:00+00:00",
            command="powershell.exe -Command Get-Process",
        ),
    ]

    results = correlate_events(events)

    assert results == []


def test_different_source_ip_should_not_correlate():
    events = [
        make_event(
            "event-001",
            "LOGIN_FAILURE",
            "2026-09-07T10:00:00+00:00",
            source_ip="10.0.0.25",
        ),
        make_event(
            "event-002",
            "LOGIN_FAILURE",
            "2026-09-07T10:02:00+00:00",
            source_ip="10.0.0.25",
        ),
        make_event(
            "event-003",
            "LOGIN_FAILURE",
            "2026-09-07T10:05:00+00:00",
            source_ip="10.0.0.25",
        ),
        make_event(
            "event-004",
            "COMMAND_EXECUTION",
            "2026-09-07T10:08:00+00:00",
            source_ip="10.0.0.99",
            command="powershell.exe -Command Get-Process",
        ),
    ]

    results = correlate_events(events)

    assert results == []