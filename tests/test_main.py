
from fastapi.testclient import TestClient
from app.main import app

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
            "password": "admin123"
        }
    )

    assert response.status_code == 200
    assert response.json()["authenticated"] is True


def test_login_failure():
    response = client.post(
        "/login",
        json={
            "username": "admin",
            "password": "wrongpassword"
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
