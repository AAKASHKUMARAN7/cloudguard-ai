import json
from pathlib import Path
from colorama import Fore, Style, init

init(autoreset=True)

# hardcoded blocklist for now — in production you'd pull this from a real CTI feed
# (AbuseIPDB, AlienVault OTX, etc.) and cache it locally
# TODO: add a fetch_live_feed() function that pulls from free OSINT APIs
THREAT_INTEL = {
    "malicious_ips": [
        "185.220.101.45",   # Tor exit node, seen in abuse reports
        "45.33.32.156",     # Shodan scanner IP
        "198.199.119.175",  # DigitalOcean IP flagged for abuse
        "203.0.113.99",     # RFC 5737 test range (demo placeholder)
        "192.0.2.200",      # RFC 5737 test range (demo placeholder)
    ],
    "malicious_hashes": [
        "d41d8cd98f00b204e9800998ecf8427e",  # Empty file hash (demo)
        "44d88612fea8a8f36de82e1278abb02f",  # EICAR test file MD5
        "cf8bd9dfddff007f75adf4c2be48005a",  # WannaCry sample hash (demo)
    ],
    "malicious_domains": [
        "malware-c2.example.com",
        "phishing-kit.xyz",
        "ransomware-drop.onion.to",
    ],
    "source": "CloudGuard AI Threat Intelligence Feed v1.0",
    "last_updated": "2026-05-06",
}


def load_feed() -> dict:
    return THREAT_INTEL


def check_ips_against_feed(source_ips: list, feed: dict) -> list:
    bad_ips = set(feed.get("malicious_ips", []))
    return [ip for ip in source_ips if ip in bad_ips]


def check_hashes_against_feed(hashes: list, feed: dict) -> list:
    bad_hashes = set(feed.get("malicious_hashes", []))
    return [h for h in hashes if h in bad_hashes]


def extract_ips_from_logs(records: list) -> list:
    return list({r.get("sourceIPAddress", "") for r in records if r.get("sourceIPAddress")})


def run(records: list = None) -> dict:
    from src.si4_system_monitoring.cloudtrail_collector import load_logs

    print(f"\n{Fore.CYAN}{'='*60}")
    print(f"  [SI-5] Security Alerts & Threat Intelligence")
    print(f"{'='*60}{Style.RESET_ALL}")

    if records is None:
        try:
            records = load_logs()
        except FileNotFoundError:
            records = []

    feed = load_feed()
    print(f"  Threat feed loaded: {len(feed['malicious_ips'])} known-bad IPs, "
          f"{len(feed['malicious_hashes'])} known-bad hashes")

    source_ips = extract_ips_from_logs(records)
    matched_ips = check_ips_against_feed(source_ips, feed)

    findings = []

    if matched_ips:
        for ip in matched_ips:
            msg = f"Malicious IP in CloudTrail logs: {ip}"
            print(f"  {Fore.RED}[THREAT] {msg}{Style.RESET_ALL}")
            findings.append({"severity": "CRITICAL", "type": "THREAT_IP_MATCH", "detail": msg})
    else:
        print(f"  {Fore.GREEN}[PASS] No known-bad IPs found in {len(source_ips)} unique source IPs{Style.RESET_ALL}")

    status = "FAIL" if matched_ips else "PASS"
    summary = (
        f"{len(matched_ips)} threat intelligence match(es) found in CloudTrail logs."
        if matched_ips
        else "No threat intelligence matches detected."
    )

    return {
        "control": "SI-5",
        "name": "Security Alerts, Advisories & Directives",
        "status": status,
        "findings": findings,
        "summary": summary,
        "raw": {"checked_ips": source_ips, "matched_ips": matched_ips},
    }
