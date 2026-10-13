from typing import Any
from datetime import date, datetime, timedelta, timezone


def count_rows(
    client,
    table_name: str,
    filters: dict[str, Any] | None = None,
) -> int:
    query = client.table(table_name).select(
        "id",
        count="exact",
        head=True,
    )

    if filters:
        for column, value in filters.items():
            query = query.eq(column, value)

    response = query.execute()

    return response.count or 0


def get_dashboard_statistics(client) -> dict[str, Any]:
    total_security_events = count_rows(
        client,
        "security_events",
    )

    total_alerts = count_rows(
        client,
        "alerts",
    )

    active_alerts = (
        count_rows(client, "alerts", {"status": "new"})
        + count_rows(client, "alerts", {"status": "acknowledged"})
        + count_rows(client, "alerts", {"status": "investigating"})
    )

    total_incidents = count_rows(
        client,
        "incidents",
    )

    active_incidents = (
        count_rows(client, "incidents", {"status": "open"})
        + count_rows(client, "incidents", {"status": "investigating"})
        + count_rows(client, "incidents", {"status": "contained"})
        + count_rows(client, "incidents", {"status": "remediating"})
    )

    total_vulnerabilities = count_rows(
        client,
        "vulnerability_findings",
    )

    open_vulnerabilities = count_rows(
        client,
        "vulnerability_findings",
        {"status": "open"},
    )

    total_phishing_scans = count_rows(
        client,
        "phishing_scans",
    )

    high_risk_alerts = (
        count_rows(client, "alerts", {"severity": "high"})
        + count_rows(client, "alerts", {"severity": "critical"})
    )

    high_risk_incidents = (
        count_rows(client, "incidents", {"severity": "high"})
        + count_rows(client, "incidents", {"severity": "critical"})
    )

    high_risk_vulnerabilities = (
        count_rows(client, "vulnerability_findings", {"severity": "high"})
        + count_rows(client, "vulnerability_findings", {"severity": "critical"})
    )

    high_risk_items = (
        high_risk_alerts
        + high_risk_incidents
        + high_risk_vulnerabilities
    )

    critical_alerts = count_rows(
        client,
        "alerts",
        {"severity": "critical"},
    )

    critical_incidents = count_rows(
        client,
        "incidents",
        {"severity": "critical"},
    )

    critical_vulnerabilities = count_rows(
        client,
        "vulnerability_findings",
        {"severity": "critical"},
    )

    critical_risk_items = (
        critical_alerts
        + critical_incidents
        + critical_vulnerabilities
    )

    return {
        "total_security_events": total_security_events,
        "total_alerts": total_alerts,
        "active_alerts": active_alerts,
        "total_incidents": total_incidents,
        "active_incidents": active_incidents,
        "total_vulnerabilities": total_vulnerabilities,
        "open_vulnerabilities": open_vulnerabilities,
        "total_phishing_scans": total_phishing_scans,
        "high_risk_items": high_risk_items,
        "critical_risk_items": critical_risk_items,
        "breakdown": {
            "high_risk_alerts": high_risk_alerts,
            "high_risk_incidents": high_risk_incidents,
            "high_risk_vulnerabilities": high_risk_vulnerabilities,
            "critical_alerts": critical_alerts,
            "critical_incidents": critical_incidents,
            "critical_vulnerabilities": critical_vulnerabilities,
        },
    }
def get_alert_statistics(client) -> dict[str, Any]:
    total_alerts = count_rows(
        client,
        "alerts",
    )

    severity_counts = {
        "low": count_rows(
            client,
            "alerts",
            {"severity": "low"},
        ),
        "medium": count_rows(
            client,
            "alerts",
            {"severity": "medium"},
        ),
        "high": count_rows(
            client,
            "alerts",
            {"severity": "high"},
        ),
        "critical": count_rows(
            client,
            "alerts",
            {"severity": "critical"},
        ),
    }

    status_counts = {
        "new": count_rows(
            client,
            "alerts",
            {"status": "new"},
        ),
        "acknowledged": count_rows(
            client,
            "alerts",
            {"status": "acknowledged"},
        ),
        "investigating": count_rows(
            client,
            "alerts",
            {"status": "investigating"},
        ),
        "resolved": count_rows(
            client,
            "alerts",
            {"status": "resolved"},
        ),
    }

    mitre_mapped_response = (
        client
        .table("alerts")
        .select(
            "id",
            count="exact",
            head=True,
        )
        .not_.is_("mitre_technique_id", "null")
        .execute()
    )

    mitre_mapped_alerts = mitre_mapped_response.count or 0

    risk_response = (
        client
        .table("alerts")
        .select("risk_score")
        .execute()
    )

    risk_scores = []

    for alert in risk_response.data or []:
        risk_score = alert.get("risk_score")

        if risk_score is None:
            continue

        try:
            risk_scores.append(float(risk_score))
        except (TypeError, ValueError):
            continue

    average_risk_score = (
        round(sum(risk_scores) / len(risk_scores), 2)
        if risk_scores
        else 0
    )

    high_risk_alerts = (
        severity_counts["high"]
        + severity_counts["critical"]
    )

    return {
        "total_alerts": total_alerts,
        "severity": severity_counts,
        "status": status_counts,
        "high_risk_alerts": high_risk_alerts,
        "mitre_mapped_alerts": mitre_mapped_alerts,
        "average_risk_score": average_risk_score,
    }
def get_incident_statistics(client) -> dict[str, Any]:
    total_incidents = count_rows(
        client,
        "incidents",
    )

    severity_counts = {
        "low": count_rows(
            client,
            "incidents",
            {"severity": "low"},
        ),
        "medium": count_rows(
            client,
            "incidents",
            {"severity": "medium"},
        ),
        "high": count_rows(
            client,
            "incidents",
            {"severity": "high"},
        ),
        "critical": count_rows(
            client,
            "incidents",
            {"severity": "critical"},
        ),
    }

    status_counts = {
        "open": count_rows(
            client,
            "incidents",
            {"status": "open"},
        ),
        "investigating": count_rows(
            client,
            "incidents",
            {"status": "investigating"},
        ),
        "contained": count_rows(
            client,
            "incidents",
            {"status": "contained"},
        ),
        "remediating": count_rows(
            client,
            "incidents",
            {"status": "remediating"},
        ),
        "resolved": count_rows(
            client,
            "incidents",
            {"status": "resolved"},
        ),
    }

    active_incidents = (
        status_counts["open"]
        + status_counts["investigating"]
        + status_counts["contained"]
        + status_counts["remediating"]
    )

    assigned_response = (
        client
        .table("incidents")
        .select("id", count="exact", head=True)
        .not_.is_("assigned_to", "null")
        .execute()
    )

    assigned_incidents = assigned_response.count or 0

    unassigned_incidents = max(
        total_incidents - assigned_incidents,
        0,
    )

    risk_response = (
        client
        .table("incidents")
        .select("risk_score")
        .execute()
    )

    risk_scores = []

    for incident in risk_response.data or []:
        risk_score = incident.get("risk_score")

        if risk_score is None:
            continue

        try:
            risk_scores.append(float(risk_score))
        except (TypeError, ValueError):
            continue

    average_risk_score = (
        round(sum(risk_scores) / len(risk_scores), 2)
        if risk_scores
        else 0
    )

    high_risk_incidents = (
        severity_counts["high"]
        + severity_counts["critical"]
    )

    return {
        "total_incidents": total_incidents,
        "severity": severity_counts,
        "status": status_counts,
        "active_incidents": active_incidents,
        "resolved_incidents": status_counts["resolved"],
        "assigned_incidents": assigned_incidents,
        "unassigned_incidents": unassigned_incidents,
        "high_risk_incidents": high_risk_incidents,
        "average_risk_score": average_risk_score,
    }
def get_detection_statistics(client) -> dict[str, Any]:
    total_events = count_rows(
        client,
        "security_events",
    )

    event_type_response = (
        client
        .table("security_events")
        .select("event_type")
        .execute()
    )

    event_type_counts: dict[str, int] = {}

    for event in event_type_response.data or []:
        event_type = event.get("event_type")

        if not event_type:
            continue

        event_type_counts[event_type] = (
            event_type_counts.get(event_type, 0) + 1
        )

    severity_counts = {
        "low": count_rows(
            client,
            "security_events",
            {"severity": "low"},
        ),
        "medium": count_rows(
            client,
            "security_events",
            {"severity": "medium"},
        ),
        "high": count_rows(
            client,
            "security_events",
            {"severity": "high"},
        ),
        "critical": count_rows(
            client,
            "security_events",
            {"severity": "critical"},
        ),
    }

    detection_response = (
        client
        .table("alerts")
        .select("risk_score, severity, source")
        .execute()
    )

    detected_threats = len(detection_response.data or [])

    high_risk_detections = 0
    critical_detections = 0
    risk_scores = []
    detection_source_counts: dict[str, int] = {}

    for detection in detection_response.data or []:
        severity = str(
            detection.get("severity") or ""
        ).lower()

        if severity == "high":
            high_risk_detections += 1

        if severity == "critical":
            high_risk_detections += 1
            critical_detections += 1

        risk_score = detection.get("risk_score")

        if risk_score is not None:
            try:
                risk_scores.append(float(risk_score))
            except (TypeError, ValueError):
                pass

        source = detection.get("source")

        if source:
            detection_source_counts[source] = (
                detection_source_counts.get(source, 0) + 1
            )

    average_detection_risk_score = (
        round(
            sum(risk_scores) / len(risk_scores),
            2,
        )
        if risk_scores
        else 0
    )

    detection_rate = (
        round(
            (detected_threats / total_events) * 100,
            2,
        )
        if total_events
        else 0
    )

    return {
        "total_events": total_events,
        "event_types": event_type_counts,
        "event_severity": severity_counts,
        "detected_threats": detected_threats,
        "detection_rate_percent": detection_rate,
        "high_risk_detections": high_risk_detections,
        "critical_detections": critical_detections,
        "average_detection_risk_score": average_detection_risk_score,
        "detection_sources": detection_source_counts,
    }
def get_vulnerability_statistics(client) -> dict[str, Any]:
    total_findings = count_rows(
        client,
        "vulnerability_findings",
    )

    status_counts = {
        "open": count_rows(
            client,
            "vulnerability_findings",
            {"status": "open"},
        ),
        "accepted": count_rows(
            client,
            "vulnerability_findings",
            {"status": "accepted"},
        ),
        "remediated": count_rows(
            client,
            "vulnerability_findings",
            {"status": "remediated"},
        ),
    }

    severity_counts = {
        "low": count_rows(
            client,
            "vulnerability_findings",
            {"severity": "low"},
        ),
        "medium": count_rows(
            client,
            "vulnerability_findings",
            {"severity": "medium"},
        ),
        "high": count_rows(
            client,
            "vulnerability_findings",
            {"severity": "high"},
        ),
        "critical": count_rows(
            client,
            "vulnerability_findings",
            {"severity": "critical"},
        ),
    }

    high_risk_findings = (
        severity_counts["high"]
        + severity_counts["critical"]
    )

    average_severity_score = 0

    if total_findings > 0:
        weighted_score = (
            severity_counts["low"] * 20
            + severity_counts["medium"] * 40
            + severity_counts["high"] * 70
            + severity_counts["critical"] * 90
        )

        average_severity_score = round(
            weighted_score / total_findings,
            2,
        )

    return {
        "total_findings": total_findings,
        "status": status_counts,
        "severity": severity_counts,
        "high_risk_findings": high_risk_findings,
        "average_severity_score": average_severity_score,
    }
def get_phishing_statistics(client) -> dict[str, Any]:
    total_scans = count_rows(client, "phishing_scans")

    severity_counts = {
        "low": count_rows(
            client,
            "phishing_scans",
            {"severity": "low"}
        ),
        "medium": count_rows(
            client,
            "phishing_scans",
            {"severity": "medium"}
        ),
        "high": count_rows(
            client,
            "phishing_scans",
            {"severity": "high"}
        ),
        "critical": count_rows(
            client,
            "phishing_scans",
            {"severity": "critical"}
        ),
    }

    input_type_counts = {
        "url": count_rows(
            client,
            "phishing_scans",
            {"input_type": "url"}
        ),
        "email": count_rows(
            client,
            "phishing_scans",
            {"input_type": "email"}
        ),
    }

    risk_response = (
        client
        .table("phishing_scans")
        .select("risk_score")
        .execute()
    )

    risk_scores = []

    for scan in risk_response.data or []:
        risk_score = scan.get("risk_score")

        if risk_score is None:
            continue

        try:
            risk_scores.append(float(risk_score))
        except (TypeError, ValueError):
            continue

    average_risk_score = (
        round(sum(risk_scores) / len(risk_scores), 2)
        if risk_scores
        else 0
    )

    high_risk_scans = (
        severity_counts["high"]
        + severity_counts["critical"]
    )

    return {
        "total_scans": total_scans,
        "severity": severity_counts,
        "input_types": input_type_counts,
        "high_risk_scans": high_risk_scans,
        "average_risk_score": average_risk_score,
    }
def get_risk_distribution(client) -> dict[str, Any]:
    severity_levels = ["low", "medium", "high", "critical"]

    def get_severity_counts(table_name: str) -> dict[str, int]:
        return {
            severity: count_rows(
                client,
                table_name,
                {"severity": severity}
            )
            for severity in severity_levels
        }

    alerts = get_severity_counts("alerts")
    incidents = get_severity_counts("incidents")
    vulnerabilities = get_severity_counts("vulnerability_findings")
    phishing = get_severity_counts("phishing_scans")

    overall = {
        severity: (
            alerts[severity]
            + incidents[severity]
            + vulnerabilities[severity]
            + phishing[severity]
        )
        for severity in severity_levels
    }

    return {
        "overall": overall,
        "by_module": {
            "alerts": alerts,
            "incidents": incidents,
            "vulnerabilities": vulnerabilities,
            "phishing": phishing,
        },
    }
def get_time_based_trends(
    client,
    days: int = 7
) -> dict[str, Any]:
    if not 1 <= days <= 90:
        raise ValueError("Days must be between 1 and 90")

    today = datetime.now(timezone.utc).date()
    start_date = today - timedelta(days=days - 1)
    start_timestamp = datetime.combine(
        start_date,
        datetime.min.time(),
        tzinfo=timezone.utc,
    )

    tables = {
        "security_events": "security_events",
        "alerts": "alerts",
        "incidents": "incidents",
        "vulnerabilities": "vulnerability_findings",
        "phishing_scans": "phishing_scans",
    }

    daily_counts = {}

    for offset in range(days):
        current_date = start_date + timedelta(days=offset)
        daily_counts[current_date.isoformat()] = {
            name: 0 for name in tables
        }

    end_timestamp = datetime.combine(
        today + timedelta(days=1),
        datetime.min.time(),
        tzinfo=timezone.utc,
    )

    for module_name, table_name in tables.items():
        response = (
            client
            .table(table_name)
            .select("created_at")
            .gte("created_at", start_timestamp.isoformat())
            .lt("created_at", end_timestamp.isoformat())
            .execute()
        )

        for record in response.data or []:
            created_at = record.get("created_at")

            if not created_at:
                continue

            try:
                record_date = datetime.fromisoformat(
                    created_at.replace("Z", "+00:00")
                ).date()
            except (ValueError, TypeError, AttributeError):
                continue

            date_key = record_date.isoformat()

            if date_key in daily_counts:
                daily_counts[date_key][module_name] += 1

    trends = []

    for date_key, counts in daily_counts.items():
        trends.append({
            "date": date_key,
            **counts,
            "total": sum(counts.values()),
        })

    totals = {
        module_name: sum(
            day[module_name] for day in trends
        )
        for module_name in tables
    }

    return {
        "period_days": days,
        "start_date": start_date.isoformat(),
        "end_date": today.isoformat(),
        "totals": totals,
        "daily_trends": trends,
    }
def get_soc_dashboard_statistics(
    client,
    trend_days: int = 7,
) -> dict[str, Any]:
    if not 1 <= trend_days <= 90:
        raise ValueError("Trend days must be between 1 and 90")

    return {
        "overview": get_dashboard_statistics(client),
        "alerts": get_alert_statistics(client),
        "incidents": get_incident_statistics(client),
        "detection": get_detection_statistics(client),
        "vulnerabilities": get_vulnerability_statistics(client),
        "phishing": get_phishing_statistics(client),
        "risk_distribution": get_risk_distribution(client),
        "trends": get_time_based_trends(
            client,
            days=trend_days,
        ),
    }