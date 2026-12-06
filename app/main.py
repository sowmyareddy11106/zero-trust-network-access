import json
from app.services.audit import log_security_event
from app.services.dashboard import get_dashboard_data, get_recent_events
from app.services.authorization import authorize_access
from app.database import get_active_policies, get_user_by_username
from fastapi.responses import FileResponse
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

from app.services.auth import authenticate_user
from app.services.session import (
    create_session,
    validate_session,
    update_session_posture,
    revoke_session
)
from app.services.device import verify_device
from app.services.risk import calculate_risk

app = FastAPI(title="Zero Trust Network Access")


class LoginRequest(BaseModel):
    username: str
    password: str
    device_id: str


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
    user_role: str = "user"
    resource: str = "profile"
    action: str = "read"


class ProtectedResourceRequest(BaseModel):
    device_id: str
    antivirus_enabled: bool
    disk_encrypted: bool
    screen_lock_enabled: bool
    failed_attempts: int = 0
    suspicious_activity: bool = False
    unusual_location: bool = False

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
        session = create_session(
            user.username,
            device_id=user.device_id
        )

        return {
            "message": "Login successful",
            "authenticated": True,
            "session_token": session["session_token"],
            "expires_at": session["expires_at"]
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

    policies = get_active_policies()

    result = authorize_access(
        request.authenticated,
        request.device_trusted,
        request.risk_score,
        user_role=request.user_role,
        resource=request.resource,
        action=request.action,
        policies=policies
    )

    log_security_event(
        "ACCESS_AUTHORIZATION",
        {
            "authenticated": request.authenticated,
            "device_trusted": request.device_trusted,
            "risk_score": request.risk_score,
            "user_role": request.user_role,
            "resource": request.resource,
            "action": request.action
        },
        result["access"]
    )

    return result

@app.post("/protected/profile")
def protected_profile(
    request: ProtectedResourceRequest,
    session_token: str = Header(None, alias="X-Session-Token")
):
    # 1. Validate session
    session = validate_session(session_token) if session_token else None

    if session is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired session"
        )
    # Verify that the request comes from the registered device
    if session["device_id"] != request.device_id:
        from app.services.session import revoke_session

        revoke_session(session_token)

        raise HTTPException(
            status_code=403,
            detail="Session device mismatch"
        )
    # 2. Verify user account
    user = get_user_by_username(session["username"])

    if user is None or not user["is_active"]:
        raise HTTPException(
            status_code=403,
            detail="User account is inactive or unavailable"
        )

    # 3. Verify device posture
    device_result = verify_device(
        request.device_id,
        request.antivirus_enabled,
        request.disk_encrypted,
        request.screen_lock_enabled
    )

    device_trusted = device_result["status"] == "trusted"
    current_posture = {
        "antivirus_enabled": request.antivirus_enabled,
        "disk_encrypted": request.disk_encrypted,
        "screen_lock_enabled": request.screen_lock_enabled
    }

    current_posture_json = json.dumps(
        current_posture,
        sort_keys=True
    )

    if session["device_posture"] is None:
        update_session_posture(
            session_token,
            current_posture_json
        )
    elif session["device_posture"] != current_posture_json:
        revoke_session(session_token)

        log_security_event(
            "DEVICE_POSTURE_CHANGED",
            {
                "username": user["username"],
                "device_id": request.device_id
            },
            "REVOKED"
        )

        raise HTTPException(
            status_code=403,
            detail="Device posture changed. Session revoked. Please log in again."
        )
    
    # 4. Calculate risk
    risk_result = calculate_risk(
        device_trusted,
        request.failed_attempts,
        request.suspicious_activity,
        request.unusual_location
    )

    # 5. Ask the PDP for an authorization decision
    result = authorize_access(
        authenticated=True,
        device_trusted=device_trusted,
        risk_score=risk_result["risk_score"],
        user_role=user["role"],
        resource="profile",
        action="read",
        policies=get_active_policies()
    )

    # 6. Record the decision
    log_security_event(
        "PROTECTED_PROFILE_ACCESS",
        {
            "username": user["username"],
            "device_id": request.device_id,
            "risk_score": risk_result["risk_score"],
            "reason_code": result["reason_code"]
        },
        result["access"]
    )

    if result["access"] != "GRANTED":
        raise HTTPException(
            status_code=403,
            detail=result
        )

    return {
        "message": "Protected profile access granted",
        "username": user["username"],
        "authorization": result,
        "risk_assessment": risk_result
    }


@app.post("/protected/admin-dashboard")
def protected_admin_dashboard(
    request: ProtectedResourceRequest,
    session_token: str = Header(None, alias="X-Session-Token")
):
    # 1. Validate session
    session = validate_session(session_token) if session_token else None

    if session is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired session"
        )
    # Verify that the request comes from the registered device
    if session["device_id"] != request.device_id:
        from app.services.session import revoke_session

        revoke_session(session_token)

        raise HTTPException(
            status_code=403,
            detail="Session device mismatch"
        )

    # 2. Verify user account
    user = get_user_by_username(session["username"])

    if user is None or not user["is_active"]:
        raise HTTPException(
            status_code=403,
            detail="User account is inactive or unavailable"
        )

    # 3. Verify admin role
    if user["role"] != "admin":
        raise HTTPException(
            status_code=403,
            detail="Administrator role required"
        )

    # 4. Verify device posture
    device_result = verify_device(
        request.device_id,
        request.antivirus_enabled,
        request.disk_encrypted,
        request.screen_lock_enabled
    )

    device_trusted = device_result["status"] == "trusted"

    # 5. Calculate risk
    risk_result = calculate_risk(
        device_trusted,
        request.failed_attempts,
        request.suspicious_activity,
        request.unusual_location
    )

    # 6. Evaluate authorization policy
    result = authorize_access(
        authenticated=True,
        device_trusted=device_trusted,
        risk_score=risk_result["risk_score"],
        user_role=user["role"],
        resource="admin_dashboard",
        action="read",
        policies=get_active_policies()
    )

    # 7. Record decision
    log_security_event(
        "PROTECTED_ADMIN_DASHBOARD_ACCESS",
        {
            "username": user["username"],
            "device_id": request.device_id,
            "risk_score": risk_result["risk_score"],
            "reason_code": result["reason_code"]
        },
        result["access"]
    )

    if result["access"] != "GRANTED":
        raise HTTPException(
            status_code=403,
            detail=result
        )

    return {
        "message": "Protected admin dashboard access granted",
        "username": user["username"],
        "authorization": result,
        "risk_assessment": risk_result
    }

@app.get("/dashboard")
def security_dashboard():
    return get_dashboard_data()


@app.get("/dashboard-ui")
def dashboard_page():
    return FileResponse("app/static/dashboard.html")


@app.get("/recent-events")
def recent_security_events():
    return get_recent_events()