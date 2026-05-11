"""
CloudGuard AI
Runs all 6 NIST SI security modules and generates a compliance report.

Usage:
  python main.py            # local mode (uses sample_data/)
  python main.py --aws      # AWS mode - loads real CloudTrail logs from S3
  python main.py --reset    # wipe the SI-7 integrity baseline
"""

import argparse
import sys
import os
from pathlib import Path
from datetime import datetime

# force UTF-8 output on Windows to avoid cp1252 encoding errors
if sys.stdout.encoding != "utf-8":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from colorama import Fore, Style, init

init(autoreset=True)

from src.si6_security_verification import health_checker
from src.si7_integrity_monitoring  import file_integrity
from src.si2_flaw_remediation      import cve_checker
from src.si3_malware_protection    import yara_scanner
from src.si4_system_monitoring     import ml_anomaly_detector, cloudtrail_collector
from src.si5_threat_intelligence   import threat_feed, alert_engine
from src.reporting                 import pdf_report


def _banner(aws_mode: bool):
    mode = "Phase 2 - AWS Live Mode" if aws_mode else "Phase 1 - Local Mode"
    mode_color = Fore.GREEN if aws_mode else Fore.WHITE
    print(f"""
{Fore.CYAN}  ============================================================
   CloudGuard AI - Intelligent Cloud Security Platform
  ============================================================{Style.RESET_ALL}
{Fore.WHITE}  NIST SP 800-53 Controls: SI-2 | SI-3 | SI-4 | SI-5 | SI-6 | SI-7{Style.RESET_ALL}
  Mode: {mode_color}{mode}{Style.RESET_ALL}
  Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
""")


def _section(label: str):
    print(f"\n{Fore.WHITE}{'-'*60}{Style.RESET_ALL}")


def _summarize(results: list):
    print(f"\n{Fore.CYAN}{'='*60}")
    print(f"  EXECUTION SUMMARY")
    print(f"{'='*60}{Style.RESET_ALL}")

    total  = len(results)
    passed = sum(1 for r in results if r.get("status") == "PASS")
    failed = sum(1 for r in results if r.get("status") == "FAIL")
    warned = sum(1 for r in results if r.get("status") == "WARNING")

    for r in results:
        status = r.get("status", "N/A")
        color = {
            "PASS": Fore.GREEN, "FAIL": Fore.RED,
            "WARNING": Fore.YELLOW, "ERROR": Fore.LIGHTBLACK_EX,
        }.get(status, Fore.WHITE)
        print(f"  {color}[{status:7}]{Style.RESET_ALL}  "
              f"{r.get('control','??')} - {r.get('name','')}")

    score = int((passed / total) * 100) if total else 0
    sc = Fore.GREEN if score >= 80 else (Fore.YELLOW if score >= 50 else Fore.RED)
    print(f"\n  Passed : {Fore.GREEN}{passed}{Style.RESET_ALL} / {total}")
    print(f"  Failed : {Fore.RED}{failed}{Style.RESET_ALL}")
    print(f"  Warning: {Fore.YELLOW}{warned}{Style.RESET_ALL}")
    print(f"  {sc}Compliance Score: {score}%{Style.RESET_ALL}")


def _load_cloudtrail(aws_mode: bool) -> list:
    """Returns CloudTrail records from S3 (AWS mode) or local file (Phase 1)."""
    if aws_mode:
        bucket = os.getenv("S3_BUCKET_NAME", "")
        if not bucket:
            print(f"  {Fore.RED}[ERROR] S3_BUCKET_NAME not set in .env - "
                  f"run deploy_phase2.ps1 first{Style.RESET_ALL}")
            return []
        try:
            records = cloudtrail_collector.load_from_s3(bucket)
            print(f"  {Fore.GREEN}[AWS] Loaded {len(records)} real CloudTrail "
                  f"events from S3{Style.RESET_ALL}")
            return records
        except Exception as exc:
            print(f"  {Fore.YELLOW}[WARN] S3 load failed ({exc}) - "
                  f"falling back to sample data{Style.RESET_ALL}")

    # Phase 1 / fallback
    try:
        return cloudtrail_collector.load_logs()
    except FileNotFoundError:
        return []


def main():
    parser = argparse.ArgumentParser(description="CloudGuard AI - NIST SI Security Scanner")
    parser.add_argument("--aws",   action="store_true",
                        help="AWS mode: load real CloudTrail from S3, pull GuardDuty findings")
    parser.add_argument("--reset", action="store_true",
                        help="Delete file-integrity baseline so next run re-baselines")
    args = parser.parse_args()

    # Handle --reset before doing anything else
    if args.reset:
        file_integrity.reset_baseline()
        print(f"{Fore.YELLOW}[RESET] Integrity baseline deleted. "
              f"Run again without --reset to create a new baseline.{Style.RESET_ALL}")
        sys.exit(0)

    _banner(args.aws)
    all_results = []

    # ── SI-6: Health check (always runs first) ────────────────────
    _section("SI-6")
    all_results.append(health_checker.run())

    # ── SI-7: File integrity monitoring ───────────────────────────
    _section("SI-7")
    all_results.append(file_integrity.run())

    # ── SI-2: CVE / patch compliance ──────────────────────────────
    _section("SI-2")
    all_results.append(cve_checker.run())

    # ── SI-3: YARA malware scanner ────────────────────────────────
    _section("SI-3")
    all_results.append(yara_scanner.run())

    # ── SI-4: ML anomaly detection ────────────────────────────────
    _section("SI-4")
    records = _load_cloudtrail(args.aws)
    r_si4   = ml_anomaly_detector.run(records)
    all_results.append(r_si4)

    from src.si4_system_monitoring.log_pipeline import flush_anomalies_to_log
    if r_si4.get("raw", {}).get("anomalies"):
        flush_anomalies_to_log(r_si4["raw"]["anomalies"])

    # ── SI-5: Threat intelligence + GuardDuty (AWS mode) ─────────
    _section("SI-5")
    r_si5 = threat_feed.run(records)

    if args.aws:
        from src.si4_system_monitoring.guardduty_collector import run as gd_run
        gd_findings = gd_run()
        r_si5["findings"].extend(gd_findings)
        if gd_findings:
            r_si5["status"] = "FAIL"
            r_si5["summary"] += f" + {len(gd_findings)} GuardDuty finding(s)."

    all_results.append(r_si5)

    # ── Slack alert dispatch ───────────────────────────────────────
    alert_engine.dispatch_alerts(all_results)

    # ── Push all findings to ELK / Logstash (Phase 3) ─────────────
    from src.si4_system_monitoring.log_pipeline import send_all_findings
    sent = send_all_findings(all_results)
    if sent:
        print(f"\n  {Fore.GREEN}[ELK] {sent} event(s) sent to Elasticsearch "
              f"(Grafana: http://localhost:3000){Style.RESET_ALL}")

    # ── Summary + PDF report ──────────────────────────────────────
    _summarize(all_results)
    report_path = pdf_report.run(all_results)

    print(f"\n{Fore.CYAN}{'='*60}")
    print(f"  CloudGuard AI scan complete.")
    print(f"  Report:   {report_path}")
    print(f"  Grafana:  http://localhost:3000  (admin / cloudguard)")
    print(f"  Kibana:   http://localhost:5601")
    print(f"{'='*60}{Style.RESET_ALL}\n")


if __name__ == "__main__":
    main()
