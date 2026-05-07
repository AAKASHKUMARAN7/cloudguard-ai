import os
import boto3
from colorama import Fore, Style, init

init(autoreset=True)

SEVERITY_LABEL = {
    range(1, 4):  "LOW",
    range(4, 7):  "MEDIUM",
    range(7, 9):  "HIGH",
    range(9, 11): "CRITICAL",
}


def _label(score: float) -> str:
    s = int(score)
    for r, label in SEVERITY_LABEL.items():
        if s in r:
            return label
    return "UNKNOWN"


def get_findings(detector_id: str = None, region: str = None, min_severity: float = 4.0) -> list:
    if detector_id is None:
        detector_id = os.getenv("GUARDDUTY_DETECTOR_ID", "")
    if region is None:
        region = os.getenv("AWS_REGION", "us-east-1")

    if not detector_id:
        return []

    try:
        client = boto3.client("guardduty", region_name=region)

        id_resp = client.list_findings(
            DetectorId=detector_id,
            FindingCriteria={
                "Criterion": {
                    "severity":            {"Gte": min_severity},
                    "service.archived":    {"Eq": ["false"]},
                }
            },
            MaxResults=50,
        )

        finding_ids = id_resp.get("FindingIds", [])
        if not finding_ids:
            return []

        detail_resp = client.get_findings(
            DetectorId=detector_id,
            FindingIds=finding_ids,
        )

        results = []
        for f in detail_resp.get("Findings", []):
            results.append({
                "id":            f.get("Id"),
                "type":          f.get("Type"),
                "severity":      f.get("Severity", 0),
                "severity_label": _label(f.get("Severity", 0)),
                "title":         f.get("Title"),
                "description":   f.get("Description", "")[:150],
                "region":        f.get("Region"),
                "created_at":    f.get("CreatedAt", ""),
                "resource_type": f.get("Resource", {}).get("ResourceType"),
            })

        return sorted(results, key=lambda x: x["severity"], reverse=True)

    except Exception as exc:
        print(f"  {Fore.YELLOW}[WARN] GuardDuty unavailable: {exc}{Style.RESET_ALL}")
        return []


def run(detector_id: str = None) -> dict:
    print(f"\n{Fore.CYAN}  [GuardDuty] Pulling active findings...{Style.RESET_ALL}")

    findings_raw = get_findings(detector_id)
    findings = []

    if not findings_raw:
        print(f"  {Fore.GREEN}[PASS] No active GuardDuty findings (account is clean){Style.RESET_ALL}")
    else:
        for f in findings_raw:
            sev = f["severity_label"]
            color = Fore.RED if sev in ("CRITICAL", "HIGH") else Fore.YELLOW
            print(f"  {color}[{sev}] {f['type']}{Style.RESET_ALL}")
            print(f"         {f['title']}")
            findings.append({
                "severity": sev,
                "type":     "GUARDDUTY",
                "detail":   f"{f['type']} — {f['title']}",
            })

    return findings
