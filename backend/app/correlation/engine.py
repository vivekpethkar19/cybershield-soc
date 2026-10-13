from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any


CORRELATION_RULE_ID = "CORR-001"
CORRELATION_TITLE = "Authentication Attack Followed by Command Execution"

CORRELATION_WINDOW_MINUTES = 15
MIN_LOGIN_FAILURES = 3

SUSPICIOUS_COMMANDS = {
    "powershell",
    "powershell.exe",
    "cmd",
    "cmd.exe",
    "whoami",
    "certutil",
    "bitsadmin",
    "wmic",
    "curl",
    "wget",
}


def _parse_timestamp(value: Any) -> datetime | None:
    """
    Convert an ISO timestamp into a timezone-aware datetime.
    """
    if not value:
        return None

    if isinstance(value, datetime):
        timestamp = value
    else:
        try:
            timestamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except (TypeError, ValueError):
            return None

    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)

    return timestamp.astimezone(timezone.utc)


def _normalize_text(value: Any) -> str:
    if value is None:
        return ""

    return str(value).strip().lower()


def _normalize_ip(value: Any) -> str | None:
    if value is None:
        return None

    value = str(value).strip()

    if not value:
        return None

    return value


def _same_context(
    login_event: dict[str, Any],
    command_event: dict[str, Any],
) -> bool:
    """
    Determine whether two events belong to the same activity context.

    Source IP is the strongest correlation key.

    If both events contain an IP, they must match.

    If IP is unavailable, username and asset are used where available.
    """

    login_ip = _normalize_ip(login_event.get("source_ip"))
    command_ip = _normalize_ip(command_event.get("source_ip"))

    if login_ip and command_ip:
        if login_ip != command_ip:
            return False

        return True

    login_username = _normalize_text(login_event.get("username"))
    command_username = _normalize_text(command_event.get("username"))

    login_asset = _normalize_text(login_event.get("asset"))
    command_asset = _normalize_text(command_event.get("asset"))

    if login_username and command_username:
        if login_username != command_username:
            return False

    if login_asset and command_asset:
        if login_asset != command_asset:
            return False

    return bool(
        (login_username and command_username)
        or (login_asset and command_asset)
    )


def _is_login_failure(event: dict[str, Any]) -> bool:
    return _normalize_text(event.get("event_type")) == "login_failure"


def _is_command_execution(event: dict[str, Any]) -> bool:
    event_type = _normalize_text(event.get("event_type"))

    if event_type in {
        "command_execution",
        "command",
        "process_execution",
    }:
        return True

    return bool(event.get("command"))


def _is_suspicious_command(event: dict[str, Any]) -> bool:
    command = _normalize_text(event.get("command"))

    if not command:
        return False

    return any(
        suspicious in command
        for suspicious in SUSPICIOUS_COMMANDS
    )


def _get_event_time(event: dict[str, Any]) -> datetime | None:
    return _parse_timestamp(
        event.get("timestamp") or event.get("created_at")
    )


def _calculate_correlation_risk(login_failure_count: int) -> int:
    """
    Calculate a bounded correlation risk score.

    Base score:
        70

    Additional failed authentication activity:
        +5 for 5 or more failures

    Final score is capped at 95.
    """

    score = 70

    if login_failure_count >= 5:
        score += 5

    return min(score, 95)


def _calculate_confidence(login_failure_count: int) -> int:
    """
    Confidence increases with stronger authentication evidence.
    """

    confidence = 75

    if login_failure_count >= 5:
        confidence += 10

    return min(confidence, 95)


def correlate_authentication_and_command(
    events: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """
    Detect authentication attack activity followed by suspicious
    command execution.

    Required sequence:

        >= 3 LOGIN_FAILURE events
        +
        suspicious command execution
        +
        matching source IP or contextual identity
        +
        command occurs within 15 minutes of authentication activity
    """

    normalized_events = []

    for event in events:
        if not isinstance(event, dict):
            continue

        event_time = _get_event_time(event)

        if event_time is None:
            continue

        normalized_event = dict(event)
        normalized_event["_event_time"] = event_time

        normalized_events.append(normalized_event)

    normalized_events.sort(
        key=lambda item: item["_event_time"]
    )

    correlations = []

    command_events = [
        event
        for event in normalized_events
        if _is_command_execution(event)
        and _is_suspicious_command(event)
    ]

    for command_event in command_events:
        command_time = command_event["_event_time"]

        window_start = (
            command_time
            - timedelta(minutes=CORRELATION_WINDOW_MINUTES)
        )

        login_failures = []

        for event in normalized_events:
            if not _is_login_failure(event):
                continue

            event_time = event["_event_time"]

            if event_time < window_start:
                continue

            if event_time > command_time:
                continue

            if not _same_context(event, command_event):
                continue

            login_failures.append(event)

        if len(login_failures) < MIN_LOGIN_FAILURES:
            continue

        correlated_events = login_failures + [command_event]

        event_ids = [
            str(event["id"])
            for event in correlated_events
            if event.get("id")
        ]

        source_ip = (
            _normalize_ip(command_event.get("source_ip"))
            or _normalize_ip(login_failures[-1].get("source_ip"))
        )

        username = (
            command_event.get("username")
            or login_failures[-1].get("username")
        )

        asset = (
            command_event.get("asset")
            or login_failures[-1].get("asset")
        )

        risk_score = _calculate_correlation_risk(
            len(login_failures)
        )

        confidence = _calculate_confidence(
            len(login_failures)
        )

        mitre_techniques = [
            {
                "technique_id": "T1110",
                "name": "Brute Force",
                "tactic": "credential-access",
            },
            {
                "technique_id": "T1059",
                "name": "Command and Scripting Interpreter",
                "tactic": "execution",
            },
        ]

        evidence = {
            "login_failure_count": len(login_failures),
            "command": command_event.get("command"),
            "command_event_type": command_event.get("event_type"),
            "source_ip": source_ip,
            "username": username,
            "asset": asset,
            "time_window_minutes": CORRELATION_WINDOW_MINUTES,
            "first_event_time": login_failures[0]["_event_time"].isoformat(),
            "command_event_time": command_time.isoformat(),
            "event_types": [
                event.get("event_type")
                for event in correlated_events
            ],
        }

        correlations.append(
            {
                "correlation_rule_id": CORRELATION_RULE_ID,
                "title": CORRELATION_TITLE,
                "description": (
                    "Multiple failed authentication attempts were "
                    "followed by suspicious command execution within "
                    "the same activity window."
                ),
                "severity": "high",
                "confidence": confidence,
                "risk_score": risk_score,
                "status": "new",
                "asset": asset,
                "username": username,
                "source_ip": source_ip,
                "event_ids": event_ids,
                "evidence": evidence,
                "mitre_techniques": mitre_techniques,
            }
        )

    return correlations


def correlate_events(
    events: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """
    Main correlation-engine entry point.
    """

    if not isinstance(events, list):
        return []

    return correlate_authentication_and_command(events)