import json
from datetime import datetime, timezone
from pathlib import Path

LOG_DIR = Path(__file__).resolve().parent.parent / "logs"
LOG_DIR.mkdir(exist_ok=True)
LOG_FILE = LOG_DIR / "watchtower_alerts.json1"

def log_alert(alert_type: str, details: dict):
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "type": alert_type,
        "details": details,
    }

    with LOG_FILE.open("a") as f:
        f.write(json.dumps(event) + "\n")
