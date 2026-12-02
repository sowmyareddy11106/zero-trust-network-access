
def verify_device(
    device_id,
    antivirus_enabled,
    disk_encrypted,
    screen_lock_enabled
):
    issues = []

    if not antivirus_enabled:
        issues.append("Antivirus is disabled")

    if not disk_encrypted:
        issues.append("Disk encryption is disabled")

    if not screen_lock_enabled:
        issues.append("Screen lock is disabled")

    if issues:
        return {
            "device_id": device_id,
            "status": "untrusted",
            "access_allowed": False,
            "security_issues": issues
        }

    return {
        "device_id": device_id,
        "status": "trusted",
        "access_allowed": True,
        "security_issues": []
    }
