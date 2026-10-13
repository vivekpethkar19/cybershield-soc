import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient


ROOT_DIR = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT_DIR / "backend"

sys.path.insert(0, str(BACKEND_DIR))

from app.main import app


client = TestClient(app)
def test_health_endpoint():
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "healthy"}
def test_protected_endpoint_requires_authentication():
    response = client.get("/events")

    assert response.status_code == 401
def test_invalid_token_is_rejected():
    response = client.get(
        "/events",
        headers={"Authorization": "Bearer invalid-token"}
    )

    assert response.status_code == 401
def test_unsupported_http_method_is_rejected():
    response = client.delete("/health")

    assert response.status_code == 405
def test_invalid_event_severity_is_rejected():
    response = client.post(
        "/events",
        json={
            "event_type": "LOGIN_FAILURE",
            "severity": "banana",
            "source": "regression-test",
            "description": "Invalid severity regression test",
        },
    )

    assert response.status_code in (401, 403, 422)
def test_root_endpoint():
    response = client.get("/")

    assert response.status_code == 200
    assert response.json()["status"] == "online"
def test_authenticated_malformed_event_uuid_is_rejected():
    import os

    token = os.getenv("CYBERSHIELD_TEST_TOKEN")
    assert token, "CYBERSHIELD_TEST_TOKEN is not set"

    response = client.get(
        "/events/not-a-valid-uuid",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 422
def test_authenticated_invalid_event_severity_is_rejected():
    import os

    token = os.getenv("CYBERSHIELD_TEST_TOKEN")
    assert token, "CYBERSHIELD_TEST_TOKEN is not set"

    response = client.post(
        "/events",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "event_type": "LOGIN_FAILURE",
            "severity": "banana",
            "source": "security-regression-test",
            "description": "Invalid severity regression test",
        },
    )

    assert response.status_code in (400, 422)
def test_detection_endpoint_requires_authentication():
    response = client.post(
        "/detection/analyze",
        json={
            "event_id": "00000000-0000-0000-0000-000000000000"
        },
    )

    assert response.status_code == 401
def test_alert_status_update_requires_authentication():
    response = client.patch(
        "/alerts/00000000-0000-0000-0000-000000000000/status",
        json={"status": "acknowledged"},
    )

    assert response.status_code == 401


def test_incident_creation_requires_authentication():
    response = client.post(
        "/incidents",
        json={
            "title": "Unauthorized Regression Test",
            "description": "Authentication regression test",
            "severity": "medium",
            "risk_score": 40,
        },
    )

    assert response.status_code == 401


def test_phishing_scan_requires_authentication():
    response = client.post(
        "/phishing/analyze",
        json={
            "input_type": "url",
            "input_value": "https://example.com",
        },
    )

    assert response.status_code == 401


def test_vulnerability_assessment_requires_authentication():
    response = client.post(
        "/vulnerability/assess",
        json={
            "target": "https://example.com",
        },
    )

    assert response.status_code == 401
def test_viewer_cannot_create_security_event():
    import os

    token = os.getenv("CYBERSHIELD_VIEWER_TOKEN")
    assert token, "CYBERSHIELD_VIEWER_TOKEN is not set"

    response = client.post(
        "/events",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "event_type": "LOGIN_FAILURE",
            "severity": "high",
            "source": "rbac-regression-test",
            "description": "Viewer authorization regression test",
        },
    )

    assert response.status_code == 403


def test_viewer_cannot_analyze_threat():
    import os

    token = os.getenv("CYBERSHIELD_VIEWER_TOKEN")
    assert token, "CYBERSHIELD_VIEWER_TOKEN is not set"

    response = client.post(
        "/detection/analyze",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "event_id": "00000000-0000-0000-0000-000000000000"
        },
    )

    assert response.status_code == 403


def test_viewer_cannot_update_alert_status():
    import os

    token = os.getenv("CYBERSHIELD_VIEWER_TOKEN")
    assert token, "CYBERSHIELD_VIEWER_TOKEN is not set"

    response = client.patch(
        "/alerts/00000000-0000-0000-0000-000000000000/status",
        headers={"Authorization": f"Bearer {token}"},
        json={"status": "acknowledged"},
    )

    assert response.status_code == 403


def test_viewer_cannot_create_incident():
    import os

    token = os.getenv("CYBERSHIELD_VIEWER_TOKEN")
    assert token, "CYBERSHIELD_VIEWER_TOKEN is not set"

    response = client.post(
        "/incidents",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "title": "RBAC Regression Incident",
            "description": "Viewer authorization regression test",
            "severity": "medium",
            "risk_score": 40,
        },
    )

    assert response.status_code == 403
def test_analyst_can_create_security_event():
    import os

    token = os.getenv("CYBERSHIELD_TEST_TOKEN")
    assert token, "CYBERSHIELD_TEST_TOKEN is not set"

    response = client.post(
        "/events",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "event_type": "LOGIN_FAILURE",
            "severity": "medium",
            "source": "automated-regression-test",
            "description": "Analyst authorization regression test",
            "timestamp": "2026-09-27T10:00:00Z",
        },
    )

    assert response.status_code == 200


def test_analyst_can_create_incident():
    import os

    token = os.getenv("CYBERSHIELD_TEST_TOKEN")
    assert token, "CYBERSHIELD_TEST_TOKEN is not set"

    response = client.post(
        "/incidents",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "title": "Automated RBAC Regression Incident",
            "description": "Analyst authorization regression test",
            "severity": "medium",
            "risk_score": 40,
        },
    )

    assert response.status_code == 200
def test_viewer_cannot_access_admin_endpoint():
    import os

    token = os.getenv("CYBERSHIELD_VIEWER_TOKEN")
    assert token, "CYBERSHIELD_VIEWER_TOKEN is not set"

    response = client.get(
        "/auth/test/admin",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 403


def test_analyst_cannot_access_admin_endpoint():
    import os

    token = os.getenv("CYBERSHIELD_TEST_TOKEN")
    assert token, "CYBERSHIELD_TEST_TOKEN is not set"

    response = client.get(
        "/auth/test/admin",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 403
def test_viewer_cannot_insert_event_directly_into_database():
    import os
    import httpx

    token = os.getenv("CYBERSHIELD_VIEWER_TOKEN")
    assert token, "CYBERSHIELD_VIEWER_TOKEN is not set"

    from dotenv import load_dotenv
    load_dotenv("backend/.env")

    supabase_url = os.getenv("SUPABASE_URL")
    supabase_key = os.getenv("SUPABASE_ANON_KEY")

    assert supabase_url, "SUPABASE_URL is not set"
    assert supabase_key, "SUPABASE_ANON_KEY is not set"

    response = httpx.post(
        f"{supabase_url}/rest/v1/security_events",
        headers={
            "apikey": supabase_key,
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Prefer": "return=minimal",
        },
        json={
            "event_type": "LOGIN_FAILURE",
            "severity": "medium",
            "source": "rls-regression-test",
            "timestamp": "2026-09-27T10:00:00Z",
        },
        timeout=10.0,
    )

    assert response.status_code in (401, 403), (
        f"Expected RLS/auth rejection, got {response.status_code}: "
        f"{response.text}"
    )
