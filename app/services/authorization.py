
def authorize_access(
    authenticated,
    device_trusted,
    risk_score
):
    if not authenticated:
        return {
            "access": "DENIED",
            "reason": "User authentication failed"
        }

    if not device_trusted:
        return {
            "access": "DENIED",
            "reason": "Device is not trusted"
        }

    if risk_score > 50:
        return {
            "access": "DENIED",
            "reason": "High security risk detected"
        }

    return {
        "access": "GRANTED",
        "reason": "All security checks passed"
    }
