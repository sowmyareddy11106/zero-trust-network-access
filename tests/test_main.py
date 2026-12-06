
from fastapi.testclient import TestClient
from app.main import app
from app.services.session import create_session, revoke_session

client = TestClient(app)


def test_home():
    response = client.get("/")

    assert response.status_code == 200
    assert response.json() == {
        "message": "Zero Trust Network Access System"
    }


def test_dashboard_page():
    response = client.get("/dashboard-ui")

    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]


def test_dashboard():
    response = client.get("/dashboard")

    assert response.status_code == 200

def test_login_success():
    response = client.post(
        "/login",
        json={
            "username": "admin",
            "password": "admin123",
            "device_id": "device001"
        }
    )

    assert response.status_code == 200
    assert response.json()["authenticated"] is True


def test_login_failure():
    response = client.post(
        "/login",
        json={
            "username": "admin",
            "password": "wrongpassword",
            "device_id": "device001"
        }
    )

    assert response.status_code == 200
    assert response.json()["authenticated"] is False

def test_device_verification_trusted():
    response = client.post(
        "/verify-device",
        json={
            "device_id": "device001",
            "antivirus_enabled": True,
            "disk_encrypted": True,
            "screen_lock_enabled": True
        }
    )

    assert response.status_code == 200
    assert response.json()["status"] == "trusted"


def test_device_verification_untrusted():
    response = client.post(
        "/verify-device",
        json={
            "device_id": "device002",
            "antivirus_enabled": False,
            "disk_encrypted": False,
            "screen_lock_enabled": True
        }
    )

    assert response.status_code == 200
    assert response.json()["status"] == "untrusted"

def test_high_risk_assessment():
    response = client.post(
        "/assess-risk",
        json={
            "device_trusted": False,
            "failed_attempts": 5,
            "suspicious_activity": True,
            "unusual_location": True
        }
    )

    assert response.status_code == 200
    assert response.json()["risk_level"].lower() == "high"


def test_low_risk_assessment():
    response = client.post(
        "/assess-risk",
        json={
            "device_trusted": True,
            "failed_attempts": 0,
            "suspicious_activity": False,
            "unusual_location": False
        }
    )

    assert response.status_code == 200
    assert response.json()["risk_level"].lower() == "low"

def test_access_granted():
    response = client.post(
        "/authorize",
        json={
            "authenticated": True,
            "device_trusted": True,
            "risk_score": 10
        }
    )

    assert response.status_code == 200
    assert response.json()["access"] == "GRANTED"


def test_access_denied():
    response = client.post(
        "/authorize",
        json={
            "authenticated": False,
            "device_trusted": False,
            "risk_score": 100
        }
    )

    assert response.status_code == 200
    assert response.json()["access"] == "DENIED"

def test_recent_events():
    response = client.get("/recent-events")

    assert response.status_code == 200
    assert isinstance(response.json(), list)

def get_test_session(username):
    session = create_session(
        username,
        device_id="device-001"
    )
    return session["session_token"]


def test_admin_can_access_protected_dashboard():
    token = get_test_session("sowmyareddy")

    response = client.post(
        "/protected/admin-dashboard",
        headers={"X-Session-Token": token},
        json={
            "device_id": "device-001",
            "antivirus_enabled": True,
            "disk_encrypted": True,
            "screen_lock_enabled": True,
            "failed_attempts": 0,
            "suspicious_activity": False,
            "unusual_location": False
        }
    )

    assert response.status_code == 200
    assert response.json()["authorization"]["access"] == "GRANTED"


def test_normal_user_cannot_access_admin_dashboard():
    token = get_test_session("testuser")

    response = client.post(
        "/protected/admin-dashboard",
        headers={"X-Session-Token": token},
        json={
            "device_id": "device-001",
            "antivirus_enabled": True,
            "disk_encrypted": True,
            "screen_lock_enabled": True,
            "failed_attempts": 0,
            "suspicious_activity": False,
            "unusual_location": False
        }
    )

    assert response.status_code == 403
    assert response.json()["detail"] == "Administrator role required"


def test_normal_user_can_access_protected_profile():
    token = get_test_session("testuser")

    response = client.post(
        "/protected/profile",
        headers={"X-Session-Token": token},
        json={
            "device_id": "device-001",
            "antivirus_enabled": True,
            "disk_encrypted": True,
            "screen_lock_enabled": True,
            "failed_attempts": 0,
            "suspicious_activity": False,
            "unusual_location": False
        }
    )

    assert response.status_code == 200
    assert response.json()["authorization"]["access"] == "GRANTED"


def test_invalid_session_is_rejected():
    response = client.post(
        "/protected/profile",
        headers={"X-Session-Token": "invalid-test-token"},
        json={
            "device_id": "device-001",
            "antivirus_enabled": True,
            "disk_encrypted": True,
            "screen_lock_enabled": True
        }
    )

    assert response.status_code == 401


def test_revoked_session_is_rejected():
    token = get_test_session("testuser")

    revoke_session(token)

    response = client.post(
        "/protected/profile",
        headers={"X-Session-Token": token},
        json={
            "device_id": "device-001",
            "antivirus_enabled": True,
            "disk_encrypted": True,
            "screen_lock_enabled": True
        }
    )

    assert response.status_code == 401

def test_device_posture_change_revokes_session():
    token = get_test_session("testuser")

    # First request: trusted device establishes baseline
    first_response = client.post(
        "/protected/profile",
        headers={"X-Session-Token": token},
        json={
            "device_id": "device-001",
            "antivirus_enabled": True,
            "disk_encrypted": True,
            "screen_lock_enabled": True
        }
    )

    assert first_response.status_code == 200