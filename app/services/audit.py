
import json
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]

LOG_DIR = BASE_DIR / "logs"
LOG_DIR.mkdir(exist_ok=True)

LOG_FILE = LOG_DIR / "security_events.json"


def log_security_event(event_type, details, decision):

    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "details": details,
        "decision": decision
    }

    if LOG_FILE.exists():
        with open(LOG_FILE, "r", encoding="utf-8") as file:
            try:
                events = json.load(file)
            except json.JSONDecodeError:
                events = []
    else:
        events = []

    events.append(event)

    with open(LOG_FILE, "w", encoding="utf-8") as file:
        json.dump(events, file, indent=4)

    return event
