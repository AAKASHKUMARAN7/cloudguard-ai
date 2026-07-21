import os
from datetime import datetime, timezone
from colorama import Fore, Style, init

init(autoreset=True)

SEVERITY_EMOJI = {
    "CRITICAL": ":rotating_light:",
    "HIGH": ":warning:",
    "MEDIUM": ":large_yellow_circle:",
    "LOW": ":large_blue_circle:",
}


def _build_slack_payload(title: str, findings: list, control: str) -> dict:
    blocks = [
        {
            "type": "header",
            "text": {"type": "plain_text", "text": f"CloudGuard AI — {title}"},
        },
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*Control:* {control}"},
                {"type": "mrkdwn", "text": f"*Time:* {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}"},
            ],
        },
        {"type": "divider"},
    ]

    for f in findings[:5]:  # Slack block limit
        emoji = SEVERITY_EMOJI.get(f["severity"], ":grey_question:")
        blocks.append({
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": f"{emoji} *[{f['severity']}]* {f['detail']}",
            },
        })

    if len(findings) > 5:
        blocks.append({
            "type": "section",
            "text": {"type": "mrkdwn", "text": f"_...and {len(findings) - 5} more finding(s)_"},
        })

    return {"blocks": blocks}


def send_slack_alert(title: str, findings: list, control: str = "SI-5") -> bool:
    webhook_url = os.getenv("SLACK_WEBHOOK_URL", "")

    if not webhook_url or webhook_url == "https://hooks.slack.com/services/YOUR/WEBHOOK/URL":
        print(f"  {Fore.YELLOW}[SKIP] Slack webhook not configured — "
              f"set SLACK_WEBHOOK_URL in .env{Style.RESET_ALL}")
        return False

    try:
        import requests
        payload = _build_slack_payload(title, findings, control)
        resp = requests.post(webhook_url, json=payload, timeout=5)
        if resp.status_code == 200:
            print(f"  {Fore.GREEN}[ALERT SENT] Slack notification delivered{Style.RESET_ALL}")
            return True
        else:
            print(f"  {Fore.RED}[ALERT FAILED] Slack returned {resp.status_code}{Style.RESET_ALL}")
            return False
    except Exception as e:
        print(f"  {Fore.RED}[ALERT ERROR] {e}{Style.RESET_ALL}")
        return False


def dispatch_alerts(all_results: list):
    """Send a Slack alert for every module that has FAIL status with findings."""
    critical_findings = []
    for result in all_results:
        if result.get("status") in ("FAIL", "WARNING"):
            critical_findings.extend(result.get("findings", []))

    if critical_findings:
        send_slack_alert(
            title="Security Findings Detected",
            findings=critical_findings,
            control="All SI Controls",
        )
