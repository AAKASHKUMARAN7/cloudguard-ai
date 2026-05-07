"""
CloudGuard AI — Lambda Anomaly Detector (SI-4 / SI-5)

Triggered automatically when CloudTrail delivers a new .json.gz log file to S3.
Uses only boto3 + stdlib (both pre-installed in the Lambda Python 3.11 runtime).
Heavy ML analysis (Isolation Forest) runs locally via  python main.py --aws
"""

import json
import gzip
import os
import urllib.request
from datetime import datetime, timezone

# Rule-based high-risk event map  (severity → immediate alert)
HIGH_RISK_EVENTS = {
    "DeleteTrail":        "CRITICAL",
    "StopLogging":        "CRITICAL",
    "DeleteDetector":     "CRITICAL",
    "DeleteSecret":       "CRITICAL",
    "CreateUser":         "HIGH",
    "AttachUserPolicy":   "HIGH",
    "PutUserPolicy":      "HIGH",
    "CreateAccessKey":    "HIGH",
    "GetSecretValue":     "HIGH",
    "UpdateTrail":        "HIGH",
    "RunInstances":       "MEDIUM",
}

# Inline threat-intel blocklist (mirrors src/si5_threat_intelligence/threat_feed.py)
BLOCKLIST_IPS = {
    "185.220.101.45",
    "45.33.32.156",
    "198.199.119.175",
    "203.0.113.99",
    "192.0.2.200",
}


def _analyze(records: list) -> list:
    findings = []
    for rec in records:
        event   = rec.get("eventName", "")
        ip      = rec.get("sourceIPAddress", "")
        ts      = rec.get("eventTime", "")
        utype   = rec.get("userIdentity", {}).get("type", "Unknown")
        uname   = rec.get("userIdentity", {}).get("userName", utype)

        if event in HIGH_RISK_EVENTS:
            findings.append({
                "severity": HIGH_RISK_EVENTS[event],
                "rule":     "HIGH_RISK_EVENT",
                "detail":   f"{event} by {uname} from {ip} at {ts[:19]}",
            })

        if utype == "Root" and event not in ("ConsoleLogin", "GetCallerIdentity"):
            findings.append({
                "severity": "CRITICAL",
                "rule":     "ROOT_ACCOUNT_ACTIVITY",
                "detail":   f"Root account executed '{event}' from {ip} at {ts[:19]}",
            })

        if ip in BLOCKLIST_IPS:
            findings.append({
                "severity": "CRITICAL",
                "rule":     "THREAT_INTEL_MATCH",
                "detail":   f"Known-malicious IP {ip} triggered '{event}' at {ts[:19]}",
            })

    return findings


def _slack_alert(findings: list, s3_key: str):
    url = os.environ.get("SLACK_WEBHOOK_URL", "")
    if not url:
        return

    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")

    blocks = [
        {"type": "header",
         "text": {"type": "plain_text", "text": "CloudGuard AI — Lambda Alert"}},
        {"type": "section",
         "fields": [
             {"type": "mrkdwn", "text": f"*File:* `{s3_key.split('/')[-1]}`"},
             {"type": "mrkdwn", "text": f"*UTC:* {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M')}"},
             {"type": "mrkdwn", "text": f"*Critical:* {crit}"},
             {"type": "mrkdwn", "text": f"*High:* {high}"},
         ]},
        {"type": "divider"},
    ]

    EMOJI = {"CRITICAL": ":rotating_light:", "HIGH": ":warning:", "MEDIUM": ":large_yellow_circle:"}
    for f in findings[:6]:
        e = EMOJI.get(f["severity"], ":grey_question:")
        blocks.append({
            "type": "section",
            "text": {"type": "mrkdwn",
                     "text": f"{e} *[{f['severity']}]* `{f['rule']}`\n{f['detail']}"},
        })

    req = urllib.request.Request(
        url,
        data=json.dumps({"blocks": blocks}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            print(f"[ALERT] Slack → HTTP {r.status}")
    except Exception as exc:
        print(f"[ALERT ERROR] {exc}")


def handler(event, context):
    """Lambda entry point — called by S3 ObjectCreated trigger."""
    import boto3
    s3 = boto3.client("s3")
    total_findings = []
    last_key = ""

    for rec in event.get("Records", []):
        bucket = rec["s3"]["bucket"]["name"]
        key    = rec["s3"]["object"]["key"]
        last_key = key
        print(f"[INFO] s3://{bucket}/{key}")

        try:
            obj  = s3.get_object(Bucket=bucket, Key=key)
            body = obj["Body"].read()
            if key.endswith(".gz"):
                body = gzip.decompress(body)
            data    = json.loads(body)
            records = data.get("Records", [])
            print(f"[INFO] {len(records)} CloudTrail events loaded")

            findings = _analyze(records)
            total_findings.extend(findings)
            for f in findings:
                print(f"[{f['severity']}] {f['rule']}: {f['detail']}")

        except Exception as exc:
            print(f"[ERROR] {key}: {exc}")

    if total_findings:
        _slack_alert(total_findings, last_key)

    return {
        "statusCode": 200,
        "body": json.dumps({
            "files_processed": len(event.get("Records", [])),
            "findings": len(total_findings),
            "critical": sum(1 for f in total_findings if f["severity"] == "CRITICAL"),
            "high":     sum(1 for f in total_findings if f["severity"] == "HIGH"),
        }),
    }
