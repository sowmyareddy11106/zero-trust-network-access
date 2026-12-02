from app.services.audit import log_security_event
from app.services.dashboard import get_dashboard_data, get_recent_events
from app.services.authorization import authorize_access
from fastapi.responses import FileResponse
from fastapi import FastAPI
from pydantic import BaseModel

from app.services.auth import authenticate_user
from app.services.device import verify_device
from app.services.risk import calculate_risk

app = FastAPI(title="Zero Trust Network Access")


class LoginRequest(BaseModel):
    username: str
    password: str


class DeviceRequest(BaseModel):
    device_id: str
    antivirus_enabled: bool
    disk_encrypted: bool
    screen_lock_enabled: bool


class RiskRequest(BaseModel):
    device_trusted: bool
    failed_attempts: int
    suspicious_activity: bool
    unusual_location: bool

class AuthorizationRequest(BaseModel):
    authenticated: bool
    device_trusted: bool
    risk_score: int


@app.get("/")
def home():
    return {
        "message": "Zero Trust Network Access System"
    }


@app.post("/login")     
def login(user: LoginRequest):
    result = authenticate_user(
        user.username,
        user.password
    )

    log_security_event(
        "LOGIN",
        {"username": user.username},
        "SUCCESS" if result else "FAILED"
    )

    if result:
        return {
            "message": "Login successful",
            "authenticated": True
        }

    return {
        "message": "Invalid credentials",
        "authenticated": False
    }


@app.post("/verify-device")
def device_verification(device: DeviceRequest):

    result = verify_device(
        device.device_id,
        device.antivirus_enabled,
        device.disk_encrypted,
        device.screen_lock_enabled
    )

    log_security_event(
        "DEVICE_VERIFICATION",
        {
            "device_id": device.device_id,
            "security_issues": result["security_issues"]
        },
        result["status"].upper()
    )

    return result

@app.post("/assess-risk")
def risk_assessment(request: RiskRequest):

    result = calculate_risk(
        request.device_trusted,
        request.failed_attempts,
        request.suspicious_activity,
        request.unusual_location
    )

    log_security_event(
        "RISK_ASSESSMENT",
        {
            "risk_score": result["risk_score"],
            "risk_level": result["risk_level"],
            "risk_factors": result["risk_factors"]
        },
        result["risk_level"].upper()
    )

    return result

@app.post("/authorize")
def access_authorization(request: AuthorizationRequest):

    result = authorize_access(
        request.authenticated,
        request.device_trusted,
        request.risk_score
    )

    log_security_event(
        "ACCESS_AUTHORIZATION",
        {
            "authenticated": request.authenticated,
            "device_trusted": request.device_trusted,
            "risk_score": request.risk_score
        },
        result["access"]
    )

    return result
@app.get("/dashboard")
def security_dashboard():
    return get_dashboard_data()

@app.get("/dashboard-ui")
def dashboard_page():
    return FileResponse("app/static/dashboard.html")

@app.get("/recent-events")
def recent_security_events():
    return get_recent_events()