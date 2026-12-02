
def calculate_risk(
    device_trusted,
    failed_attempts,
    suspicious_activity,
    unusual_location
):
    risk_score = 0
    risk_factors = []

    if not device_trusted:
        risk_score += 40
        risk_factors.append("Untrusted device")

    if failed_attempts >= 3:
        risk_score += 25
        risk_factors.append("Multiple failed login attempts")

    if suspicious_activity:
        risk_score += 25
        risk_factors.append("Suspicious activity detected")

    if unusual_location:
        risk_score += 10
        risk_factors.append("Unusual login location")

    if risk_score <= 20:
        risk_level = "Low"

    elif risk_score <= 50:
        risk_level = "Medium"

    else:
        risk_level = "High"

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "risk_factors": risk_factors
    }
