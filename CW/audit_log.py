
import datetime
import json

AUDIT_LOG_FILE = "audit.jsonl"


def log_event(event_type, entity_id, outcome, **extra):
    """Append one structured event to the audit log."""

    event = {
        "timestamp": datetime.datetime.now(
            datetime.timezone.utc
        ).isoformat(),
        "event_type": event_type,
        "entity_id": entity_id,
        "outcome": outcome,
        **extra
    }

    with open(AUDIT_LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(event) + "\n")
