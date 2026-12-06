
def authorize_access(
    authenticated,
    device_trusted,
    risk_score,
    user_role="user",
    resource="general",
    action="read",
    policies=None
):
    # Default deny
    if not authenticated:
        return {
            "access": "DENIED",
            "reason": "User authentication failed",
            "reason_code": "AUTHENTICATION_FAILED"
        }

    if not device_trusted:
        return {
            "access": "DENIED",
            "reason": "Device is not trusted",
            "reason_code": "DEVICE_NOT_TRUSTED"
        }

    if risk_score > 50:
        return {
            "access": "DENIED",
            "reason": "High security risk detected",
            "reason_code": "HIGH_RISK"
        }

    if not policies:
        return {
            "access": "DENIED",
            "reason": "No active policy permits this request",
            "reason_code": "NO_POLICY"
        }

    role_levels = {
        "user": 1,
        "admin": 2
    }

    for policy in policies:

        if not policy["is_active"]:
            continue

        if policy["resource"] != resource:
            continue

        if policy["action"] != action:
            continue

        minimum_level = role_levels.get(policy["minimum_role"], 999)
        user_level = role_levels.get(user_role, 0)

        if user_level < minimum_level:
            continue

        if risk_score > policy["max_risk_score"]:
            continue

        return {
            "access": "GRANTED",
            "reason": "All security checks and policy requirements passed",
            "reason_code": "POLICY_ALLOWED"
        }

    return {
        "access": "DENIED",
        "reason": "No matching policy permits this request",
        "reason_code": "POLICY_DENIED"
    }
