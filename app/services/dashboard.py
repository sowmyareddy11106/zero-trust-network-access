import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]
LOG_FILE = BASE_DIR / "logs" / "security_events.json"


def get_dashboard_data():

    if not LOG_FILE.exists():
        events = []
    else:
        with open(LOG_FILE, "r", encoding="utf-8") as file:
            try:
                events = json.load(file)
            except json.JSONDecodeError:
                events = []

    total_logins = 0
    successful_logins = 0
    failed_logins = 0
    trusted_devices = 0
    untrusted_devices = 0
    high_risk_events = 0
    low_risk_events = 0
    medium_risk_events = 0
    access_granted = 0
    access_denied = 0

    for event in events:

        event_type = event["event_type"]
        decision = event["decision"]

        if event_type == "LOGIN":
            total_logins += 1

            if decision == "SUCCESS":
                successful_logins += 1
            else:
                failed_logins += 1

        elif event_type == "DEVICE_VERIFICATION":
            if decision == "TRUSTED":
                trusted_devices += 1
            else:
                untrusted_devices += 1

        elif event_type == "RISK_ASSESSMENT":
            if decision == "HIGH":
                high_risk_events += 1
            elif decision == "MEDIUM":
                medium_risk_events += 1
            elif decision == "LOW":
                low_risk_events += 1

        elif event_type == "ACCESS_AUTHORIZATION":
            if decision == "GRANTED":
                access_granted += 1
            else:
                access_denied += 1

    return {
        "total_events": len(events),
        "total_logins": total_logins,
        "successful_logins": successful_logins,
        "failed_logins": failed_logins,
        "trusted_devices": trusted_devices,
        "untrusted_devices": untrusted_devices,
        "high_risk_events": high_risk_events,
        "low_risk_events": low_risk_events,
        "medium_risk_events": medium_risk_events,
        "access_granted": access_granted,
        "access_denied": access_denied
    }
def get_recent_events():

    if not LOG_FILE.exists():
        return []

    with open(LOG_FILE, "r", encoding="utf-8") as file:
        try:
            events = json.load(file)
        except json.JSONDecodeError:
            return []

    return list(reversed(events[-10:]))