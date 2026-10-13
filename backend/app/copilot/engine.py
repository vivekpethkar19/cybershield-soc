import math
from typing import Any


def _parse_risk_score(value: Any) -> float | None:
    """Return a finite numeric risk score, or None if invalid."""
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None

    return score if math.isfinite(score) else None


def build_alert_explanation(alert: dict[str, Any]) -> dict[str, Any]:
    evidence = alert.get("evidence") or {}
    event = evidence.get("event") or {}

    detection = evidence.get("detection") or {}
    correlation = evidence.get("correlation") or {}
    mitre = evidence.get("mitre") or {}

    title = alert.get("title") or "Security Alert"
    severity = str(alert.get("severity") or "unknown").lower()
    risk_score = alert.get("risk_score")

    event_type = (
        evidence.get("event_type")
        or event.get("event_type")
        or correlation.get("evidence", {}).get("command_event_type")
    )

    source_ip = (
        evidence.get("source_ip")
        or event.get("source_ip")
        or correlation.get("source_ip")
        or correlation.get("evidence", {}).get("source_ip")
    )

    asset = (
        evidence.get("asset")
        or event.get("asset")
        or correlation.get("asset")
        or correlation.get("evidence", {}).get("asset")
    )

    username = (
        evidence.get("username")
        or event.get("username")
        or correlation.get("username")
        or correlation.get("evidence", {}).get("username")
    )

    command = (
        evidence.get("command")
        or event.get("command")
        or correlation.get("evidence", {}).get("command")
    )

    mitre_techniques = (
        evidence.get("mitre_techniques")
        or correlation.get("mitre_techniques")
        or ([mitre] if mitre else [])
    )

    recommendations = []

    if severity in {"high", "critical"}:
        recommendations.append(
            "Investigate the affected asset and validate whether the activity was authorized."
        )

    if source_ip:
        recommendations.append(
            "Review activity associated with the source IP and check for related events."
        )

    if username:
        recommendations.append(
            "Review authentication activity for the affected user account."
        )

    if command:
        recommendations.append(
            "Validate the command execution and determine whether it was expected administrative activity."
        )

    recommendations.append(
        "Review the correlated events and preserve relevant evidence before remediation."
    )

    mitre_context = []

    for technique in mitre_techniques:
        if not isinstance(technique, dict):
            continue

        technique_id = technique.get("technique_id")
        name = technique.get("name")
        tactic = technique.get("tactic")

        if technique_id and name:
            mitre_context.append(
                {
                    "technique_id": technique_id,
                    "name": name,
                    "tactic": tactic,
                }
            )

    summary = (
        f"The alert '{title}' was generated with {severity} severity"
        f" and a risk score of {risk_score}."
    )

    if correlation:
        summary += (
            " The alert is associated with a correlated sequence of security events."
        )

    why_it_matters = (
        "The activity should be investigated because the detection contains "
        "security-relevant evidence that may indicate suspicious behavior."
    )

    if correlation:
        why_it_matters = (
            "Multiple related security events occurred within the same activity "
            "window, increasing the importance of investigating the sequence as "
            "a combined security event rather than treating each event separately."
        )

    return {
        "alert_id": alert.get("id"),
        "summary": summary,
        "why_it_matters": why_it_matters,
        "risk_explanation": {
            "severity": severity,
            "risk_score": risk_score,
            "asset": asset,
            "source_ip": source_ip,
            "username": username,
            "event_type": event_type,
        },
        "mitre_context": mitre_context,
        "recommended_actions": recommendations,
        "evidence": {
            "command": command,
            "source_ip": source_ip,
            "asset": asset,
            "username": username,
        },
    }


def build_incident_explanation(
    incident: dict[str, Any],
    linked_alerts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    linked_alerts = linked_alerts or []

    title = incident.get("title") or "Security Incident"
    description = incident.get("description") or ""
    severity = str(incident.get("severity") or "unknown").lower()
    risk_score = incident.get("risk_score")
    status = str(incident.get("status") or "unknown").lower()
    assigned_to = incident.get("assigned_to")

    alert_count = len(linked_alerts)

    mitre_techniques = []
    evidence_items = []

    for alert in linked_alerts:
        evidence = alert.get("evidence") or {}

        alert_mitre = evidence.get("mitre_techniques") or []

        if not alert_mitre:
            alert_mitre = evidence.get("mitre") or []

        if isinstance(alert_mitre, dict):
            alert_mitre = [alert_mitre]

        for technique in alert_mitre:
            if not isinstance(technique, dict):
                continue

            technique_id = technique.get("technique_id")
            name = technique.get("name")
            tactic = technique.get("tactic")

            if not technique_id or not name:
                continue

            technique_item = {
                "technique_id": technique_id,
                "name": name,
                "tactic": tactic,
            }

            if technique_item not in mitre_techniques:
                mitre_techniques.append(technique_item)

        evidence_items.append(
            {
                "alert_id": alert.get("id"),
                "title": alert.get("title"),
                "severity": alert.get("severity"),
                "risk_score": alert.get("risk_score"),
                "status": alert.get("status"),
            }
        )

    recommended_actions = [
        "Review the incident timeline and validate the related security events.",
        "Confirm whether the observed activity was authorized.",
        "Review the affected assets and user accounts for additional suspicious activity.",
    ]

    if linked_alerts:
        recommended_actions.append(
            "Investigate the linked alerts and preserve relevant evidence before remediation."
        )

    if assigned_to:
        recommended_actions.append(
            "Coordinate investigation and remediation with the assigned analyst."
        )
    else:
        recommended_actions.append(
            "Assign the incident to an appropriate security analyst for investigation."
        )

    summary = (
        f"The incident '{title}' is currently {status} with "
        f"{severity} severity and a risk score of {risk_score}."
    )

    if alert_count:
        summary += (
            f" It is associated with {alert_count} linked alert"
            f"{'s' if alert_count != 1 else ''}."
        )

    why_it_matters = (
        "The incident represents a security event that requires investigation "
        "and appropriate response based on the available evidence."
    )

    numeric_risk_score = _parse_risk_score(risk_score)

    if numeric_risk_score is not None:
        if numeric_risk_score >= 75:
            why_it_matters = (
                "The incident has a critical risk score, so the related activity "
                "should be investigated and validated before remediation is completed."
            )
        elif numeric_risk_score >= 50:
            why_it_matters = (
                "The incident has a high risk score, so the related activity "
                "should be investigated and validated before remediation is completed."
            )
        elif numeric_risk_score >= 25:
            why_it_matters = (
                "The incident has a medium risk score and should be reviewed "
                "according to the organization's response procedures."
            )

    return {
        "incident_id": incident.get("id"),
        "summary": summary,
        "why_it_matters": why_it_matters,
        "incident_context": {
            "severity": severity,
            "risk_score": risk_score,
            "status": status,
            "assigned_to": assigned_to,
            "linked_alert_count": alert_count,
            "description": description,
        },
        "mitre_context": mitre_techniques,
        "recommended_actions": recommended_actions,
        "linked_alerts": evidence_items,
    }


def build_incident_summary(
    incident: dict[str, Any],
    linked_alerts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    linked_alerts = linked_alerts or []

    title = incident.get("title") or "Security Incident"
    description = incident.get("description") or "No incident description available."

    severity = str(
        incident.get("severity") or "unknown"
    ).lower()

    status = str(
        incident.get("status") or "unknown"
    ).lower()

    risk_score = incident.get("risk_score")
    assigned_to = incident.get("assigned_to")

    alert_summaries = []
    mitre_techniques = []
    event_ids = []

    for alert in linked_alerts:
        evidence = alert.get("evidence") or {}

        alert_summaries.append(
            {
                "alert_id": alert.get("id"),
                "title": alert.get("title"),
                "severity": alert.get("severity"),
                "risk_score": alert.get("risk_score"),
                "status": alert.get("status"),
            }
        )

        correlation = evidence.get("correlation") or {}

        correlation_event_ids = (
            correlation.get("event_ids")
            or evidence.get("event_ids")
            or []
        )

        for event_id in correlation_event_ids:
            if event_id not in event_ids:
                event_ids.append(event_id)

        techniques = (
            evidence.get("mitre_techniques")
            or correlation.get("mitre_techniques")
            or []
        )

        if isinstance(techniques, dict):
            techniques = [techniques]

        if not techniques:
            mitre = evidence.get("mitre")

            if mitre:
                techniques = (
                    mitre
                    if isinstance(mitre, list)
                    else [mitre]
                )

        for technique in techniques:
            if not isinstance(technique, dict):
                continue

            technique_id = technique.get("technique_id")
            name = technique.get("name")
            tactic = technique.get("tactic")

            if not technique_id or not name:
                continue

            item = {
                "technique_id": technique_id,
                "name": name,
                "tactic": tactic,
            }

            if item not in mitre_techniques:
                mitre_techniques.append(item)

    summary_text = (
        f"{title} is a {severity}-severity security incident "
        f"with a risk score of {risk_score}. "
        f"The current status is {status}. "
        f"{description}"
    )

    if linked_alerts:
        summary_text += (
            f" The incident is linked to {len(linked_alerts)} alert"
            f"{'s' if len(linked_alerts) != 1 else ''}."
        )

    if event_ids:
        summary_text += (
            f" {len(event_ids)} related security event"
            f"{'s were' if len(event_ids) != 1 else ' was'} identified."
        )

    if mitre_techniques:
        technique_names = ", ".join(
            technique["name"]
            for technique in mitre_techniques
        )

        summary_text += (
            f" Associated MITRE ATT&CK techniques include: "
            f"{technique_names}."
        )

    return {
        "incident_id": incident.get("id"),
        "summary": summary_text,
        "overview": {
            "title": title,
            "description": description,
            "severity": severity,
            "risk_score": risk_score,
            "status": status,
            "assigned_to": assigned_to,
        },
        "alerts": alert_summaries,
        "related_event_ids": event_ids,
        "mitre_techniques": mitre_techniques,
        "statistics": {
            "linked_alert_count": len(linked_alerts),
            "related_event_count": len(event_ids),
            "mitre_technique_count": len(mitre_techniques),
        },
    }


def build_remediation_recommendations(
    incident: dict[str, Any],
    linked_alerts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    linked_alerts = linked_alerts or []

    severity = str(
        incident.get("severity") or "unknown"
    ).lower()

    risk_score = incident.get("risk_score")
    status = str(
        incident.get("status") or "unknown"
    ).lower()

    assigned_to = incident.get("assigned_to")

    recommendations = []

    all_mitre_techniques = []
    has_authentication_activity = False
    has_command_execution = False
    commands = []
    affected_assets = []
    source_ips = []
    usernames = []

    for alert in linked_alerts:
        evidence = alert.get("evidence") or {}

        correlation = evidence.get("correlation") or {}

        event_type = str(
            evidence.get("event_type")
            or correlation.get("evidence", {}).get("command_event_type")
            or ""
        ).upper()

        if "LOGIN" in event_type or "AUTH" in event_type:
            has_authentication_activity = True

        if "COMMAND" in event_type or "PROCESS" in event_type:
            has_command_execution = True

        command = (
            evidence.get("command")
            or correlation.get("evidence", {}).get("command")
        )

        if command and command not in commands:
            commands.append(command)

        asset = (
            evidence.get("asset")
            or correlation.get("asset")
            or correlation.get("evidence", {}).get("asset")
        )

        if asset and asset not in affected_assets:
            affected_assets.append(asset)

        source_ip = (
            evidence.get("source_ip")
            or correlation.get("source_ip")
            or correlation.get("evidence", {}).get("source_ip")
        )

        if source_ip and source_ip not in source_ips:
            source_ips.append(source_ip)

        username = (
            evidence.get("username")
            or correlation.get("username")
            or correlation.get("evidence", {}).get("username")
        )

        if username and username not in usernames:
            usernames.append(username)

        techniques = (
            evidence.get("mitre_techniques")
            or correlation.get("mitre_techniques")
            or []
        )

        if isinstance(techniques, dict):
            techniques = [techniques]

        if not techniques:
            mitre = evidence.get("mitre")

            if mitre:
                techniques = (
                    mitre
                    if isinstance(mitre, list)
                    else [mitre]
                )

        for technique in techniques:
            if not isinstance(technique, dict):
                continue

            technique_id = technique.get("technique_id")
            name = technique.get("name")

            if not technique_id or not name:
                continue

            item = {
                "technique_id": technique_id,
                "name": name,
                "tactic": technique.get("tactic"),
            }

            if item not in all_mitre_techniques:
                all_mitre_techniques.append(item)

    def add_recommendation(
        title: str,
        priority: str,
        reason: str,
        action: str,
        technique_id: str | None = None,
    ):
        recommendation = {
            "title": title,
            "priority": priority,
            "reason": reason,
            "action": action,
        }

        if technique_id:
            recommendation["mitre_technique_id"] = technique_id

        recommendations.append(recommendation)

    if has_authentication_activity:
        add_recommendation(
            title="Investigate authentication activity",
            priority="high",
            reason=(
                "The incident contains authentication-related security activity."
            ),
            action=(
                "Review failed authentication attempts, affected accounts, "
                "source IP activity, and whether the login behavior was authorized."
            ),
            technique_id="T1110",
        )

    if has_command_execution or commands:
        add_recommendation(
            title="Review command execution",
            priority="high",
            reason=(
                "The incident contains command or process execution evidence."
            ),
            action=(
                "Validate the executed command, determine whether it was "
                "authorized administrative activity, and review related process events."
            ),
            technique_id="T1059",
        )

    if affected_assets:
        add_recommendation(
            title="Investigate affected assets",
            priority="high" if severity in {"high", "critical"} else "medium",
            reason=(
                "The incident contains an identified affected asset."
            ),
            action=(
                "Review the affected asset for related security events, "
                "configuration changes, and additional suspicious activity."
            ),
        )

    if source_ips:
        add_recommendation(
            title="Review source IP activity",
            priority="medium",
            reason=(
                "The incident contains source IP evidence that can be correlated "
                "with other security events."
            ),
            action=(
                "Search for related activity from the source IP within the "
                "relevant investigation window."
            ),
        )

    if usernames:
        add_recommendation(
            title="Review affected user accounts",
            priority="medium",
            reason=(
                "The incident contains user-account evidence."
            ),
            action=(
                "Review authentication history and account activity for the "
                "affected user or users."
            ),
        )

    add_recommendation(
        title="Preserve investigation evidence",
        priority="medium",
        reason=(
            "Evidence preservation helps maintain a reliable incident timeline."
        ),
        action=(
            "Preserve relevant alerts, security events, timestamps, and "
            "other investigation evidence before making changes."
        ),
    )

    if not assigned_to:
        add_recommendation(
            title="Assign the incident",
            priority="high",
            reason=(
                "The incident does not currently have an assigned analyst."
            ),
            action=(
                "Assign the incident to an appropriate security analyst "
                "for investigation and response."
            ),
        )

    if status in {"resolved", "remediating"}:
        add_recommendation(
            title="Validate resolution",
            priority="medium",
            reason=(
                f"The incident is currently marked as {status}."
            ),
            action=(
                "Verify that the underlying activity has stopped and that "
                "the resolution status is supported by the available evidence."
            ),
        )

    return {
        "incident_id": incident.get("id"),
        "risk_context": {
            "severity": severity,
            "risk_score": risk_score,
            "status": status,
        },
        "evidence_context": {
            "affected_assets": affected_assets,
            "source_ips": source_ips,
            "usernames": usernames,
            "commands": commands,
        },
        "mitre_context": all_mitre_techniques,
        "recommendations": recommendations,
        "recommendation_count": len(recommendations),
    }


def build_investigation_assistance(
    incident: dict[str, Any],
    linked_alerts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    linked_alerts = linked_alerts or []

    severity = str(
        incident.get("severity") or "unknown"
    ).lower()

    risk_score = incident.get("risk_score")
    status = str(
        incident.get("status") or "unknown"
    ).lower()

    affected_assets = []
    source_ips = []
    usernames = []
    commands = []
    event_ids = []
    mitre_techniques = []

    for alert in linked_alerts:
        evidence = alert.get("evidence") or {}
        correlation = evidence.get("correlation") or {}

        asset = (
            evidence.get("asset")
            or correlation.get("asset")
            or correlation.get("evidence", {}).get("asset")
        )

        if asset and asset not in affected_assets:
            affected_assets.append(asset)

        source_ip = (
            evidence.get("source_ip")
            or correlation.get("source_ip")
            or correlation.get("evidence", {}).get("source_ip")
        )

        if source_ip and source_ip not in source_ips:
            source_ips.append(source_ip)

        username = (
            evidence.get("username")
            or correlation.get("username")
            or correlation.get("evidence", {}).get("username")
        )

        if username and username not in usernames:
            usernames.append(username)

        command = (
            evidence.get("command")
            or correlation.get("evidence", {}).get("command")
        )

        if command and command not in commands:
            commands.append(command)

        related_event_ids = (
            correlation.get("event_ids")
            or evidence.get("event_ids")
            or []
        )

        for event_id in related_event_ids:
            if event_id not in event_ids:
                event_ids.append(event_id)

        techniques = (
            evidence.get("mitre_techniques")
            or correlation.get("mitre_techniques")
            or []
        )

        if isinstance(techniques, dict):
            techniques = [techniques]

        if not techniques:
            mitre = evidence.get("mitre")

            if mitre:
                techniques = (
                    mitre
                    if isinstance(mitre, list)
                    else [mitre]
                )

        for technique in techniques:
            if not isinstance(technique, dict):
                continue

            technique_id = technique.get("technique_id")
            name = technique.get("name")

            if not technique_id or not name:
                continue

            item = {
                "technique_id": technique_id,
                "name": name,
                "tactic": technique.get("tactic"),
            }

            if item not in mitre_techniques:
                mitre_techniques.append(item)

    investigation_steps = []

    if affected_assets:
        investigation_steps.append(
            {
                "step": 1,
                "title": "Review affected asset",
                "priority": "high",
                "action": (
                    "Review the identified asset for related security events, "
                    "recent configuration changes, process activity, and other "
                    "indicators associated with the incident."
                ),
                "evidence": affected_assets,
            }
        )

    if source_ips:
        investigation_steps.append(
            {
                "step": len(investigation_steps) + 1,
                "title": "Investigate source IP activity",
                "priority": "high",
                "action": (
                    "Search for related authentication and security events "
                    "associated with the identified source IP."
                ),
                "evidence": source_ips,
            }
        )

    if usernames:
        investigation_steps.append(
            {
                "step": len(investigation_steps) + 1,
                "title": "Review affected user account",
                "priority": "high",
                "action": (
                    "Review authentication history and account activity "
                    "for the identified user."
                ),
                "evidence": usernames,
            }
        )

    if commands:
        investigation_steps.append(
            {
                "step": len(investigation_steps) + 1,
                "title": "Validate command execution",
                "priority": "high",
                "action": (
                    "Determine whether the observed command execution was "
                    "authorized administrative activity and review related "
                    "process events."
                ),
                "evidence": commands,
            }
        )

    if event_ids:
        investigation_steps.append(
            {
                "step": len(investigation_steps) + 1,
                "title": "Review correlated security events",
                "priority": "medium",
                "action": (
                    "Review the related event records and reconstruct the "
                    "timeline of activity."
                ),
                "evidence": event_ids,
            }
        )

    if mitre_techniques:
        investigation_steps.append(
            {
                "step": len(investigation_steps) + 1,
                "title": "Review MITRE ATT&CK context",
                "priority": "medium",
                "action": (
                    "Use the mapped MITRE ATT&CK techniques to guide "
                    "additional investigation for related behavior."
                ),
                "evidence": [
                    technique["technique_id"]
                    for technique in mitre_techniques
                ],
            }
        )

    investigation_questions = [
        "Was the observed activity authorized?",
        "Are there additional related events outside the current incident window?",
        "Are other assets or accounts associated with the same activity?",
    ]

    if source_ips:
        investigation_questions.append(
            "Does the source IP appear in other authentication or security events?"
        )

    if commands:
        investigation_questions.append(
            "Was the observed command execution expected for the affected asset?"
        )

    if usernames:
        investigation_questions.append(
            "Does the affected user account show additional suspicious activity?"
        )

    key_findings = []

    if affected_assets:
        key_findings.append(
            f"Affected asset: {', '.join(affected_assets)}"
        )

    if source_ips:
        key_findings.append(
            f"Source IP: {', '.join(source_ips)}"
        )

    if usernames:
        key_findings.append(
            f"Affected user: {', '.join(usernames)}"
        )

    if commands:
        key_findings.append(
            f"Observed command: {', '.join(commands)}"
        )

    return {
        "incident_id": incident.get("id"),
        "investigation_overview": {
            "severity": severity,
            "risk_score": risk_score,
            "status": status,
            "linked_alert_count": len(linked_alerts),
        },
        "key_findings": key_findings,
        "investigation_questions": investigation_questions,
        "investigation_steps": investigation_steps,
        "mitre_context": mitre_techniques,
        "related_event_ids": event_ids,
        "evidence": {
            "affected_assets": affected_assets,
            "source_ips": source_ips,
            "usernames": usernames,
            "commands": commands,
        },
    }


def build_executive_security_summary(
    incident: dict[str, Any],
    linked_alerts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    linked_alerts = linked_alerts or []

    title = incident.get("title") or "Security Incident"
    description = incident.get("description") or "No incident description available."

    severity = str(
        incident.get("severity") or "unknown"
    ).lower()

    status = str(
        incident.get("status") or "unknown"
    ).lower()

    risk_score = incident.get("risk_score")
    assigned_to = incident.get("assigned_to")

    affected_assets = []
    source_ips = []
    usernames = []
    commands = []
    mitre_techniques = []

    for alert in linked_alerts:
        evidence = alert.get("evidence") or {}
        correlation = evidence.get("correlation") or {}

        asset = (
            evidence.get("asset")
            or correlation.get("asset")
            or correlation.get("evidence", {}).get("asset")
        )

        if asset and asset not in affected_assets:
            affected_assets.append(asset)

        source_ip = (
            evidence.get("source_ip")
            or correlation.get("source_ip")
            or correlation.get("evidence", {}).get("source_ip")
        )

        if source_ip and source_ip not in source_ips:
            source_ips.append(source_ip)

        username = (
            evidence.get("username")
            or correlation.get("username")
            or correlation.get("evidence", {}).get("username")
        )

        if username and username not in usernames:
            usernames.append(username)

        command = (
            evidence.get("command")
            or correlation.get("evidence", {}).get("command")
        )

        if command and command not in commands:
            commands.append(command)

        techniques = (
            evidence.get("mitre_techniques")
            or correlation.get("mitre_techniques")
            or []
        )

        if isinstance(techniques, dict):
            techniques = [techniques]

        if not techniques:
            mitre = evidence.get("mitre")

            if mitre:
                techniques = (
                    mitre
                    if isinstance(mitre, list)
                    else [mitre]
                )

        for technique in techniques:
            if not isinstance(technique, dict):
                continue

            technique_id = technique.get("technique_id")
            name = technique.get("name")

            if not technique_id or not name:
                continue

            item = {
                "technique_id": technique_id,
                "name": name,
                "tactic": technique.get("tactic"),
            }

            if item not in mitre_techniques:
                mitre_techniques.append(item)

    key_observations = []

    if affected_assets:
        key_observations.append(
            f"Affected asset(s): {', '.join(affected_assets)}"
        )

    if source_ips:
        key_observations.append(
            f"Source IP(s): {', '.join(source_ips)}"
        )

    if usernames:
        key_observations.append(
            f"User account(s): {', '.join(usernames)}"
        )

    if commands:
        key_observations.append(
            f"Observed command execution: {', '.join(commands)}"
        )

    if not key_observations:
        key_observations.append(
            "No additional technical evidence was available in the linked alerts."
        )

    response_actions = [
        "Review the linked alerts and related security events.",
        "Validate whether the observed activity was authorized.",
        "Preserve relevant investigation evidence.",
    ]

    if assigned_to:
        response_actions.append(
            "Continue coordination with the assigned security analyst."
        )
    else:
        response_actions.append(
            "Assign the incident to an appropriate security analyst."
        )

    if status == "resolved":
        response_actions.append(
            "Validate that the resolution is supported by the available evidence."
        )

    numeric_risk_score = _parse_risk_score(risk_score)

    if numeric_risk_score is not None:
        if numeric_risk_score >= 75:
            risk_context = (
                "The incident has a critical-range risk score and requires "
                "appropriate security review based on the available evidence."
            )
        elif numeric_risk_score >= 50:
            risk_context = (
                "The incident has a high-range risk score and should receive "
                "appropriate investigation and response."
            )
        elif numeric_risk_score >= 25:
            risk_context = (
                "The incident has a medium-range risk score and should be "
                "reviewed according to the organization's response procedures."
            )
        else:
            risk_context = (
                "The incident has a low-range risk score based on the current "
                "risk calculation."
            )
    else:
        risk_context = (
            "No valid numeric risk score was available for this incident."
        )

    if severity in {"high", "critical"}:
        security_impact = (
            "The available evidence indicates security-relevant activity "
            "that warrants investigation and appropriate response."
        )
    else:
        security_impact = (
            "The available evidence indicates a security event that should "
            "be reviewed according to established SOC procedures."
        )

    executive_summary = (
        f"{title} is a {severity}-severity security incident currently "
        f"marked as {status}. "
        f"The recorded risk score is {risk_score}. "
        f"{description}"
    )

    if linked_alerts:
        executive_summary += (
            f" The incident is associated with {len(linked_alerts)} "
            f"linked alert{'s' if len(linked_alerts) != 1 else ''}."
        )

    return {
        "incident_id": incident.get("id"),
        "executive_summary": executive_summary,
        "incident_overview": {
            "title": title,
            "severity": severity,
            "status": status,
            "risk_score": risk_score,
            "assigned_to": assigned_to,
        },
        "security_impact": security_impact,
        "risk_context": risk_context,
        "key_observations": key_observations,
        "response_actions": response_actions,
        "mitre_context": mitre_techniques,
        "evidence_summary": {
            "linked_alert_count": len(linked_alerts),
            "affected_assets": affected_assets,
            "source_ips": source_ips,
            "usernames": usernames,
            "commands": commands,
        },
    }