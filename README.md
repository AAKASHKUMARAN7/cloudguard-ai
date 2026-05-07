# CloudGuard AI — Intelligent Cloud Security Integrity Platform

![Python](https://img.shields.io/badge/Python-3.11-3776AB?logo=python&logoColor=white)
![NIST](https://img.shields.io/badge/NIST-SP%20800--53-blue)
![AWS](https://img.shields.io/badge/AWS-CloudTrail%20%7C%20GuardDuty%20%7C%20Lambda-FF9900?logo=amazonaws)
![Terraform](https://img.shields.io/badge/IaC-Terraform-7B42BC?logo=terraform)
![ELK](https://img.shields.io/badge/ELK-Elasticsearch%208.12-005571?logo=elasticsearch)
![Tests](https://img.shields.io/badge/Tests-60%20passed-22c55e)

A production-grade cloud security monitoring platform implementing six NIST SP 800-53 System and Information Integrity (SI) controls. Combines machine learning anomaly detection, YARA malware scanning, real-time CVE monitoring, file integrity verification, and a professional dark-themed security dashboard.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    CloudGuard AI Platform                    │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐  │
│  │  SI-2    │  │  SI-3    │  │  SI-4    │  │  SI-5    │  │
│  │  CVE /   │  │  YARA    │  │  ML      │  │  Threat  │  │
│  │  Patch   │  │  Malware │  │  Anomaly │  │  Intel / │  │
│  │  NVD API │  │  Scanner │  │  (IsoF.) │  │  Slack   │  │
│  └────┬─────┘  └────┬─────┘  └────┬─────┘  └────┬─────┘  │
│       │              │              │              │         │
│  ┌──────────┐  ┌──────────┐        │              │         │
│  │  SI-6    │  │  SI-7    │        │              │         │
│  │  Health  │  │  SHA-256 │        │              │         │
│  │  Check   │  │  Integrity│       │              │         │
│  └────┬─────┘  └────┬─────┘        │              │         │
│       └──────────────┴──────────────┴──────────────┘         │
│                           │                                   │
│              ┌────────────▼────────────┐                     │
│              │     Orchestrator        │                     │
│              │     (main.py)           │                     │
│              └──────┬─────────────┬───┘                     │
│                     │             │                          │
│           ┌─────────▼──┐   ┌──────▼────────┐               │
│           │  PDF Report │   │  ELK Pipeline  │               │
│           │  (ReportLab)│   │  Logstash→ES   │               │
│           └─────────────┘   └──────┬────────┘               │
│                                    │                          │
│                    ┌───────────────▼──────────┐              │
│                    │     HTML Dashboard         │              │
│                    │  (4-tab dark cybersec UI)  │              │
│                    └───────────────────────────┘              │
└─────────────────────────────────────────────────────────────┘

AWS Infrastructure (Phase 2)
  CloudTrail → S3 → Lambda (rule-based detector + Slack alerts)
              ↓
           CloudGuard AI (boto3 fetch → ML analysis)
```

---

## NIST SP 800-53 Controls

| Control | Name | Implementation |
|---------|------|----------------|
| **SI-2** | Flaw Remediation | NVD/CVE API checks for Log4j, OpenSSH, Apache, OpenSSL |
| **SI-3** | Malware Protection | YARA rule engine (ransomware, PowerShell droppers, credential harvesting) |
| **SI-4** | System Monitoring | Isolation Forest ML anomaly detection on CloudTrail events |
| **SI-5** | Security Alerts | Threat intelligence IP blocklist + Slack Block Kit alerting |
| **SI-6** | Security Verification | Component health checks (Python version, packages, env) |
| **SI-7** | Software Integrity | SHA-256 file baseline with tamper detection |

---

## Quick Start

### Phase 1 — Local Demo (No AWS Required)

```bash
# 1. Clone and install dependencies
git clone https://github.com/YOUR_USERNAME/cloudguard-ai.git
cd cloudguard-ai
pip install -r requirements.txt

# 2. Run the security scanner
python main.py

# 3. Launch the HTML dashboard
python -m src.dashboard.app
# Opens http://localhost:8080 automatically
```

### Phase 2 — AWS Live Mode

**Prerequisites:** AWS CLI, Terraform, Docker Desktop

```bash
# Deploy AWS infrastructure
.\deploy_phase2.ps1

# Run with real CloudTrail data from S3
python main.py --aws
```

### Phase 3 — ELK Stack + Grafana

**Prerequisites:** Docker Desktop with ~1.5 GB free disk space

```bash
# Start ELK + Grafana and run scan
.\start_dashboard.ps1

# Access dashboards
#   Grafana:       http://localhost:3000  (admin / cloudguard)
#   Kibana:        http://localhost:5601
#   Elasticsearch: http://localhost:9200
```

---

## Installation

```bash
pip install -r requirements.txt
```

**Key dependencies:**
- `scikit-learn` — Isolation Forest ML model
- `yara-python` — YARA rule engine for malware detection
- `boto3` — AWS SDK (CloudTrail, S3, GuardDuty)
- `reportlab` — PDF report generation
- `requests` — NVD CVE API + Slack webhooks
- `colorama` — Terminal color output

---

## Configuration

Copy `.env.example` to `.env` and fill in your values:

```bash
# AWS (Phase 2 only)
AWS_REGION=ap-south-1
S3_BUCKET_NAME=your-cloudtrail-bucket

# Optional: NVD API key for higher rate limits
NVD_API_KEY=your-key-here

# Optional: Slack alerts
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...

# Optional: GuardDuty (enable manually in AWS Console first)
GUARDDUTY_DETECTOR_ID=your-detector-id
```

---

## Project Structure

```
cloudguard-ai/
├── main.py                          # Orchestrator — runs all 6 SI controls
├── requirements.txt
├── docker-compose.yml               # ELK Stack + Grafana (Phase 3)
├── start_dashboard.ps1              # One-click ELK + scan launcher
├── deploy_phase2.ps1                # AWS Terraform deployment
│
├── src/
│   ├── si2_flaw_remediation/
│   │   └── cve_checker.py           # NVD CVE API + offline fallback
│   ├── si3_malware_protection/
│   │   ├── yara_scanner.py          # YARA rule engine
│   │   └── rules/malware_rules.yar  # Detection rules
│   ├── si4_system_monitoring/
│   │   ├── ml_anomaly_detector.py   # Isolation Forest (scikit-learn)
│   │   ├── cloudtrail_collector.py  # Local + S3 log loading
│   │   ├── guardduty_collector.py   # AWS GuardDuty integration
│   │   └── log_pipeline.py          # Logstash/ELK event pipeline
│   ├── si5_threat_intelligence/
│   │   ├── threat_feed.py           # IP blocklist matching
│   │   └── alert_engine.py          # Slack Block Kit alerts
│   ├── si6_security_verification/
│   │   └── health_checker.py        # Component health checks
│   ├── si7_integrity_monitoring/
│   │   └── file_integrity.py        # SHA-256 baseline + tamper detection
│   ├── dashboard/
│   │   └── app.py                   # 4-tab HTML security dashboard
│   └── reporting/
│       └── pdf_report.py            # ReportLab PDF compliance report
│
├── terraform/
│   ├── main.tf                      # S3, CloudTrail, Lambda, IAM
│   ├── variables.tf
│   └── outputs.tf
│
├── lambda_functions/
│   └── anomaly_detector_lambda.py   # Rule-based Lambda (stdlib only)
│
├── docker/
│   ├── logstash/pipeline/           # Logstash HTTP input config
│   └── grafana/
│       ├── provisioning/            # Auto-provisioned datasource
│       └── dashboards/              # Grafana dashboard JSON
│
├── sample_data/
│   ├── sample_cloudtrail_logs.json  # 35 events (30 normal + 5 anomalous)
│   └── monitored_files/             # Files monitored by SI-7
│
├── tests/
│   ├── test_file_integrity.py       # SI-7 tests (18 tests)
│   ├── test_cve_checker.py          # SI-2 tests (20 tests)
│   └── test_anomaly_detector.py     # SI-4 tests (22 tests)
│
└── reports/                         # Auto-generated PDF reports
```

---

## Dashboard

The HTML dashboard (`python -m src.dashboard.app`) serves at `http://localhost:8080` with four tabs:

- **Overview** — KPI cards, event timeline, severity donut chart, live activity feed
- **Threats** — ML anomalies, malware detections, threat intelligence matches
- **Compliance** — SVG gauge, per-control pass/fail cards, events-per-control bar chart
- **Findings** — Searchable/filterable table with CSV export, pagination

Auto-refreshes every 30 seconds via AJAX (no page reload).

---

## Running Tests

```bash
pip install pytest
python -m pytest tests/ -v
# 60 passed
```

---

## CLI Reference

```bash
python main.py              # Phase 1: local sample data
python main.py --aws        # Phase 2: real AWS CloudTrail + GuardDuty
python main.py --reset      # Delete integrity baseline (re-baselines on next run)

python -m src.dashboard.app # Launch HTML dashboard (port 8080)
```

---

## AWS Infrastructure (Terraform)

Provisions in `ap-south-1` (Mumbai):

- **S3 bucket** — encrypted, versioned, CloudTrail write policy
- **CloudTrail** — multi-region trail logging to S3
- **Lambda function** — rule-based anomaly detector triggered on S3 ObjectCreated
- **IAM role** — least-privilege Lambda execution role

```bash
cd terraform
terraform init
terraform apply -auto-approve
```

---

## Sample Output

```
  ============================================================
   CloudGuard AI - Intelligent Cloud Security Platform
  ============================================================
  NIST SP 800-53 Controls: SI-2 | SI-3 | SI-4 | SI-5 | SI-6 | SI-7
  Mode: Phase 1 - Local Mode

  [SI-6] All security components verified and operational.

  [SI-7] VIOLATION: security_policy.json MODIFIED (SHA-256 mismatch)

  [SI-2] CVE-2021-44228 Apache Log4j 2.14.1 [CRITICAL] CVSS 10.0 — Log4Shell RCE

  [SI-3] ransomware_sample.txt matched rule 'Ransomware_Indicators' [CRITICAL]

  [SI-4] 5 anomalous event(s) out of 35 CloudTrail records
         DeleteTrail from 185.220.101.45 at 03:17 AM [HIGH]

  [SI-5] 3 threat intelligence match(es): 185.220.101.45, 45.33.32.156, 198.199.119.175

  Compliance Score: 17% (1/6 controls passing)
  Report: reports/cloudguard_report_20260507_143022.pdf
```

---

## License

MIT License — built as a portfolio/resume project demonstrating cloud security engineering.
