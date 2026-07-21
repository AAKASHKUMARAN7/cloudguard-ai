import os
import time
import requests
from colorama import Fore, Style, init

init(autoreset=True)

NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# How many CVEs to keep per product, after ranking by CVSS score.
MAX_CVES_PER_PRODUCT = 5

# Each entry carries a CPE 2.3 string so the NVD lookup is version-pinned.
# Plain keyword search matches the product *name* anywhere in the text, which
# drags in unrelated 1999-era CVEs; virtualMatchString matches the actual
# affected-version ranges instead.
DEFAULT_SOFTWARE_LIST = [
    {"name": "log4j",               "display": "Apache Log4j 2.14.1",
     "cpe": "cpe:2.3:a:apache:log4j:2.14.1"},
    {"name": "openssh",             "display": "OpenSSH 8.9",
     "cpe": "cpe:2.3:a:openbsd:openssh:8.9"},
    {"name": "apache http server",  "display": "Apache HTTP Server 2.4.50",
     "cpe": "cpe:2.3:a:apache:http_server:2.4.50"},
    {"name": "openssl",             "display": "OpenSSL 1.1.1",
     "cpe": "cpe:2.3:a:openssl:openssl:1.1.1"},
]

# Offline fallback — real CVE data for demo resilience
SIMULATED_CVES = {
    "log4j": [
        {
            "id": "CVE-2021-44228",
            "description": "Apache Log4j2 JNDI lookup allows remote code execution (Log4Shell). "
                           "Affects versions 2.0-beta9 to 2.14.1.",
            "cvss_score": 10.0,
            "severity": "CRITICAL",
            "published": "2021-12-10",
            "patched_version": "2.17.1",
        }
    ],
    "openssh": [
        {
            "id": "CVE-2023-38408",
            "description": "PKCS#11 feature in ssh-agent has an insufficiently trustworthy search path, "
                           "enabling RCE via a forwarded agent connection.",
            "cvss_score": 9.8,
            "severity": "CRITICAL",
            "published": "2023-07-20",
            "patched_version": "9.3p2",
        }
    ],
    "apache http server": [
        {
            "id": "CVE-2021-41773",
            "description": "Path traversal flaw in Apache HTTP Server 2.4.49 allows unauthenticated "
                           "directory traversal and remote code execution.",
            "cvss_score": 9.8,
            "severity": "CRITICAL",
            "published": "2021-10-05",
            "patched_version": "2.4.51",
        }
    ],
    "openssl": [
        {
            "id": "CVE-2022-0778",
            "description": "BN_mod_sqrt() in OpenSSL contains an infinite loop for non-prime moduli, "
                           "enabling a denial-of-service via crafted certificates.",
            "cvss_score": 7.5,
            "severity": "HIGH",
            "published": "2022-03-15",
            "patched_version": "1.1.1n",
        }
    ],
}


def _get_severity(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def _severity_color(severity: str) -> str:
    return {
        "CRITICAL": Fore.RED,
        "HIGH": Fore.LIGHTRED_EX,
        "MEDIUM": Fore.YELLOW,
        "LOW": Fore.GREEN,
    }.get(severity, Fore.WHITE)


def query_nvd_api(software: dict, api_key: str = None) -> list | None:
    """Look up CVEs for one product. Prefers CPE (version-aware) matching and
    falls back to keyword search when the entry has no CPE string."""
    headers = {"apiKey": api_key} if api_key else {}

    cpe = software.get("cpe") if isinstance(software, dict) else None
    if cpe:
        params = {"virtualMatchString": cpe, "resultsPerPage": 20}
    else:
        name = software.get("name", "") if isinstance(software, dict) else str(software)
        params = {"keywordSearch": name, "resultsPerPage": 5}

    try:
        resp = requests.get(NVD_BASE_URL, params=params, headers=headers, timeout=10)
        resp.raise_for_status()
        data = resp.json()

        cves = []
        for vuln in data.get("vulnerabilities", []):
            cve_data = vuln.get("cve", {})
            cve_id = cve_data.get("id", "Unknown")
            descriptions = cve_data.get("descriptions", [])
            description = next((d["value"] for d in descriptions if d["lang"] == "en"), "No description")

            metrics = cve_data.get("metrics", {})
            cvss_score = 0.0
            if "cvssMetricV31" in metrics:
                cvss_score = metrics["cvssMetricV31"][0]["cvssData"]["baseScore"]
            elif "cvssMetricV30" in metrics:
                cvss_score = metrics["cvssMetricV30"][0]["cvssData"]["baseScore"]
            elif "cvssMetricV2" in metrics:
                cvss_score = metrics["cvssMetricV2"][0]["cvssData"]["baseScore"]

            cves.append({
                "id": cve_id,
                "description": description[:200] + "..." if len(description) > 200 else description,
                "cvss_score": cvss_score,
                "severity": _get_severity(cvss_score),
                "published": cve_data.get("published", "Unknown")[:10],
            })

        # Most-severe first, so the report leads with what actually matters.
        cves.sort(key=lambda c: c["cvss_score"], reverse=True)
        return cves[:MAX_CVES_PER_PRODUCT]

    except (requests.Timeout, requests.ConnectionError, requests.RequestException):
        return None


def check_software_cves(software_list: list = None) -> dict:
    if software_list is None:
        software_list = DEFAULT_SOFTWARE_LIST

    api_key = os.getenv("NVD_API_KEY")
    results = {}

    for software in software_list:
        name = software["name"]
        display = software.get("display", name)

        cves = query_nvd_api(software, api_key)
        if cves is None:
            cves = SIMULATED_CVES.get(name.lower(), [])

        results[display] = {
            "cves": cves,
            "critical_count": sum(1 for c in cves if c["severity"] == "CRITICAL"),
            "high_count": sum(1 for c in cves if c["severity"] == "HIGH"),
            "total_count": len(cves),
        }
        time.sleep(0.6)

    return results


def run(software_list: list = None) -> dict:
    print(f"\n{Fore.CYAN}{'='*60}")
    print(f"  [SI-2] Flaw Remediation — CVE / Patch Compliance")
    print(f"{'='*60}{Style.RESET_ALL}")
    print(f"  Querying NVD database (fallback to offline data if needed)...")

    cve_results = check_software_cves(software_list)

    findings = []
    all_critical = 0
    all_high = 0

    for software, data in cve_results.items():
        crit = data["critical_count"]
        high = data["high_count"]
        total = data["total_count"]
        all_critical += crit
        all_high += high

        if total == 0:
            print(f"  {Fore.GREEN}[PASS] {software}: No CVEs found{Style.RESET_ALL}")
        else:
            color = Fore.RED if crit > 0 else Fore.YELLOW
            print(f"  {color}[!] {software}: {total} CVE(s) — {crit} CRITICAL, {high} HIGH{Style.RESET_ALL}")
            for cve in data["cves"][:2]:
                sc = _severity_color(cve["severity"])
                print(f"      {sc}{cve['id']} [{cve['severity']}] CVSS {cve['cvss_score']}{Style.RESET_ALL}")
                print(f"         {cve['description'][:90]}...")

            for cve in data["cves"]:
                findings.append({
                    "severity": cve["severity"],
                    "type": "CVE",
                    "detail": f"{cve['id']} in {software} — CVSS {cve['cvss_score']}",
                })

    if all_critical == 0 and all_high == 0:
        print(f"\n  {Fore.GREEN}[PASS] All software within acceptable risk tolerance{Style.RESET_ALL}")
        status = "PASS"
    elif all_critical > 0:
        print(f"\n  {Fore.RED}[FAIL] {all_critical} CRITICAL CVE(s) require immediate patching{Style.RESET_ALL}")
        status = "FAIL"
    else:
        print(f"\n  {Fore.YELLOW}[WARNING] {all_high} HIGH CVE(s) require remediation planning{Style.RESET_ALL}")
        status = "WARNING"

    return {
        "control": "SI-2",
        "name": "Flaw Remediation",
        "status": status,
        "findings": findings,
        "summary": f"{all_critical} CRITICAL, {all_high} HIGH CVEs found across monitored software.",
        "raw": cve_results,
    }
