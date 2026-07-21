# CloudGuard AI

A cloud security monitoring tool I built to practice implementing NIST SP 800-53 SI controls. It monitors AWS infrastructure for anomalies, malware, CVEs, and file integrity issues — then visualizes everything on a dashboard.

Built this over a few weeks while studying for security certifications. The ML part (Isolation Forest for CloudTrail anomaly detection) was the most fun to figure out.

---

## What it does

Six security modules running as one scanner:

- **SI-2** — Checks your software stack against the NVD CVE database. Flags critical/high vulnerabilities in Log4j, OpenSSH, Apache, OpenSSL
- **SI-3** — YARA rule scanning for malware patterns (ransomware, PowerShell droppers, credential harvesters)
- **SI-4** — Isolation Forest ML model on CloudTrail logs to catch weird behavior like 3am root logins or API calls from Tor exit nodes
- **SI-5** — Threat intelligence feed — checks if any CloudTrail source IPs match a blocklist, sends Slack alerts
- **SI-6** — Health check: verifies all dependencies, Python version, env config
- **SI-7** — SHA-256 baseline for monitored files, detects modifications/additions/deletions

---

## Architecture

```
                    main.py (orchestrator)
                         |
        +----------------+------------------+
        |        |        |        |         |
      SI-2     SI-3     SI-4     SI-5      SI-6/7
      CVE      YARA     ML       Threat    Health/
     Checker   Scan    Anomaly   Intel    Integrity
                         |
                    CloudTrail
                    (local JSON or real S3)
                         |
              +----------+----------+
              |                     |
         PDF Report           ELK Pipeline
         (ReportLab)          Logstash → ES
                                   |
                          Grafana + HTML Dashboard
```

**AWS (Phase 2):**
```
CloudTrail → S3 → Lambda (anomaly alerts to Slack)
                       ↓
             python main.py --aws (pulls logs, runs ML)
```

---

## Setup

### Local (no AWS needed)

```bash
git clone https://github.com/AAKASHKUMARAN7/cloudguard-ai.git
cd cloudguard-ai
pip install -r requirements.txt

python main.py
```

> First run creates a SHA-256 baseline and then simulates a tamper to show SI-7 working. Run `python main.py --reset` to clear the baseline if you want a clean slate.

### HTML Dashboard

```bash
python -m src.dashboard.app
# opens http://localhost:8080
```

The dashboard auto-refreshes every 30 seconds. Has 4 tabs: Overview, Threats, Compliance, Findings. You can filter and export findings as CSV.

### ELK Stack + Grafana

You need Docker Desktop. First time pulling images takes a while (~1.5GB).

```bash
.\start_dashboard.ps1
```

This starts Elasticsearch + Logstash + Kibana + Grafana, waits for health, then runs the scanner to populate data.

```
Grafana:  http://localhost:3000  (admin / cloudguard)
Kibana:   http://localhost:5601
```

### AWS (Phase 2)

```bash
# deploy infrastructure
.\deploy_phase2.ps1

# run against real CloudTrail logs
python main.py --aws
```

Deploys: S3 bucket (encrypted, versioned), CloudTrail trail, Lambda function (triggered on new log files), IAM role with least-privilege policy.

> Note: GuardDuty needs to be enabled manually in the AWS Console — it kept throwing SubscriptionRequiredException via Terraform in ap-south-1 so I wired it up separately.

---

## Project layout

```
cloudguard-ai/
├── main.py                         # runs all 6 modules, generates report
├── requirements.txt
├── docker-compose.yml
├── start_dashboard.ps1             # one-click ELK + scan
├── deploy_phase2.ps1               # AWS infra deploy
│
├── src/
│   ├── si2_flaw_remediation/       # NVD CVE API
│   ├── si3_malware_protection/     # YARA rules + scanner
│   ├── si4_system_monitoring/      # Isolation Forest, CloudTrail, GuardDuty
│   ├── si5_threat_intelligence/    # blocklist matching + Slack
│   ├── si6_security_verification/  # health checks
│   ├── si7_integrity_monitoring/   # SHA-256 baseline
│   ├── dashboard/                  # HTML dashboard (Chart.js vendored in static/)
│   └── reporting/                  # PDF report
│
├── terraform/                      # S3, CloudTrail, Lambda, IAM
├── lambda_functions/               # rule-based detector (stdlib only)
├── docker/                         # Logstash pipeline, Grafana provisioning
├── sample_data/                    # test CloudTrail logs + sample malware files
└── tests/                          # pytest (66 tests)
```

---

## Configuration

Create a `.env` file (copy from `.env.example`):

```bash
AWS_REGION=ap-south-1
S3_BUCKET_NAME=your-bucket-name

# optional - higher NVD API rate limits
NVD_API_KEY=your-key

# optional - Slack alerts
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...

# optional - if you enabled GuardDuty manually
GUARDDUTY_DETECTOR_ID=your-detector-id
```

---

## CLI flags

```bash
python main.py              # local mode (uses sample_data/)
python main.py --aws        # pull real CloudTrail logs from S3
python main.py --reset      # delete integrity baseline
```

---

## Tests

```bash
pip install pytest
python -m pytest tests/ -v
```

Tests cover: SHA-256 hashing, baseline creation/tamper detection, CVE severity mapping, API fallback logic, ML feature extraction, anomaly scoring.

---

## Sample run output

```
  ============================================================
   CloudGuard AI - Intelligent Cloud Security Platform
  ============================================================
  NIST SP 800-53: SI-2 | SI-3 | SI-4 | SI-5 | SI-6 | SI-7
  Mode: Phase 1 - Local Mode

  [SI-6] All security components verified and operational.

  [SI-7] VIOLATION: security_policy.json — SHA-256 mismatch detected

  [SI-2] CVE-2021-44228 Apache Log4j 2.14.1 [CRITICAL] CVSS 10.0
         Log4Shell remote code execution via JNDI lookup

  [SI-3] ransomware_sample.txt matched rule 'Ransomware_Indicators' [CRITICAL]

  [SI-4] 5 anomalous events out of 35 CloudTrail records
         DeleteTrail | 185.220.101.45 | 03:17 AM [HIGH]
         GetSecretValue | 185.220.101.45 | 03:55 AM [HIGH]

  [SI-5] 3 threat intel matches — 185.220.101.45, 45.33.32.156, 198.199.119.175

  Compliance Score: 17% (1/6 controls passing)
  Report saved: reports/cloudguard_report_20260507_143022.pdf
```

---

## Notes

- The sample CloudTrail data has 30 normal events and 5 planted anomalies (off-hours, Tor exit node IPs, root account usage, destructive API calls)
- YARA fallback: if yara-python install fails (common on Windows without Visual C++), the scanner falls back to string pattern matching
- The CVE checker queries NVD by CPE (`virtualMatchString`), not keyword — keyword search matches the product name anywhere in the text and returns unrelated CVEs from the 1990s. Results are ranked by CVSS and capped at 5 per product. Rate-limited to 1 req/600ms; if the API is down it uses hardcoded fallback data (Log4Shell, etc.)
- Chart.js is vendored at `src/dashboard/static/` rather than loaded from a CDN, so the dashboard renders with no internet access
- ELK dashboard uses index pattern `cloudguard-events-*` with `@timestamp` as the time field

---

## Tech stack

Python 3.11 · scikit-learn · yara-python · boto3 · reportlab · requests · colorama · Elasticsearch 8.12 · Logstash · Kibana · Grafana · Terraform · AWS (CloudTrail, S3, Lambda, GuardDuty)
