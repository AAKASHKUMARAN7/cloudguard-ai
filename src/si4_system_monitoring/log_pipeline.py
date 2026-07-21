import json
import os
from datetime import datetime, timezone
from pathlib import Path

EVENTS_LOG_PATH = Path("logs/security_events.json")
LOGSTASH_URL = os.getenv("LOGSTASH_URL", "http://localhost:5000")

# Every event from a single `python main.py` invocation carries this id, so the
# dashboard can report the current security posture instead of a lifetime sum
# of every scan ever run.
RUN_ID = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")

# The local file is rewritten on every event, so it cannot be allowed to grow
# without bound. Keeps roughly the last 100 scans' worth.
MAX_STORED_EVENTS = 5000


def _load_existing() -> list:
    if EVENTS_LOG_PATH.exists():
        try:
            with open(EVENTS_LOG_PATH, encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, list) else []
        except (json.JSONDecodeError, OSError):
            return []
    return []


def _save_local(event: dict):
    EVENTS_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    events = _load_existing()
    events.append(event)
    if len(events) > MAX_STORED_EVENTS:
        events = events[-MAX_STORED_EVENTS:]
    with open(EVENTS_LOG_PATH, "w", encoding="utf-8") as f:
        json.dump(events, f, indent=2)


def send_to_elk(event: dict) -> bool:
    """POST a single event to the Logstash HTTP input (port 5000).
    Falls back to local file if Logstash is not reachable."""
    try:
        import requests
        resp = requests.post(LOGSTASH_URL, json=event, timeout=2)
        return resp.status_code == 200
    except Exception:
        return False


def send_event(event: dict):
    event.setdefault("logged_at", datetime.now(timezone.utc).isoformat())
    event.setdefault("source", "cloudguard-ai")
    event.setdefault("run_id", RUN_ID)
    # Always keep a local copy — the HTML dashboard reads this file, so it must
    # stay populated whether or not the ELK stack happens to be running.
    _save_local(event)
    send_to_elk(event)


def send_all_findings(all_results: list):
    """Send every finding from every module to Elasticsearch via Logstash."""
    sent_count = 0
    for result in all_results:
        control = result.get("control", "UNKNOWN")
        status  = result.get("status", "UNKNOWN")

        # One summary event per module
        send_event({
            "control":  control,
            "type":     "MODULE_SUMMARY",
            "severity": "LOW" if status == "PASS" else "HIGH",
            "detail":   result.get("summary", ""),
            "status":   status,
        })
        sent_count += 1

        # One event per individual finding
        for finding in result.get("findings", []):
            send_event({
                "control":  control,
                "type":     finding.get("type", "FINDING"),
                "severity": finding.get("severity", "MEDIUM"),
                "detail":   finding.get("detail", ""),
                "status":   "FINDING",
            })
            sent_count += 1

    return sent_count


def flush_anomalies_to_log(anomalies: list):
    for a in anomalies:
        send_event({
            "control":    "SI-4",
            "type":       "ML_ANOMALY",
            "severity":   "HIGH",
            "detail":     f"Anomalous: {a.get('event_name')} from {a.get('source_ip')} at {a.get('event_time','')}",
            "event_name": a.get("event_name"),
            "source_ip":  a.get("source_ip"),
        })
