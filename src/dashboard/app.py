"""
CloudGuard AI - HTML dashboard
Reads from logs/security_events.json and serves a Chart.js dashboard.
Run:  python -m src.dashboard.app   (opens http://localhost:8080)
"""

import json
import os
from pathlib import Path
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

EVENTS_PATH = Path("logs/security_events.json")
STATIC_DIR = Path(__file__).parent / "static"
PORT = int(os.getenv("DASHBOARD_PORT", "8080"))

# There is no authentication in front of this dashboard and it shows live
# security findings, so it listens on loopback by default. Set
# DASHBOARD_HOST=0.0.0.0 to reach it from another device on a trusted network.
HOST = os.getenv("DASHBOARD_HOST", "127.0.0.1")

CONTROL_INFO = {
    "SI-2": {"name": "Flaw Remediation",      "desc": "CVE & patch compliance tracking"},
    "SI-3": {"name": "Malware Protection",    "desc": "YARA-based malware detection"},
    "SI-4": {"name": "System Monitoring",     "desc": "ML anomaly detection (Isolation Forest)"},
    "SI-5": {"name": "Threat Intelligence",   "desc": "Real-time threat feed & IP blocklist"},
    "SI-6": {"name": "Security Verification", "desc": "Component health & integrity checks"},
    "SI-7": {"name": "Integrity Monitoring",  "desc": "SHA-256 file integrity baseline"},
}


def _load_events() -> list:
    if not EVENTS_PATH.exists():
        return []
    try:
        with open(EVENTS_PATH, encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return []


def _split_latest_run(events: list) -> tuple[list, int]:
    """Return (events from the most recent scan, number of scans on file).

    Counts and findings describe current posture, so they must not accumulate
    across every scan ever run. Events written before run ids existed have no
    run_id and collapse into a single implicit run.
    """
    if not events:
        return [], 0

    run_order = []
    for e in events:
        rid = e.get("run_id")
        if rid not in run_order:
            run_order.append(rid)

    latest = run_order[-1]
    return [e for e in events if e.get("run_id") == latest], len(run_order)


def _build_data(events: list) -> dict:
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    by_control = {k: {"count": 0, "status": "UNKNOWN", **v} for k, v in CONTROL_INFO.items()}
    by_type: dict = {}
    timeline: dict = {}
    findings = []
    threats = []

    current, run_count = _split_latest_run(events)

    # Timeline spans every scan on file — that history is the point of the
    # chart. Everything else describes the latest scan only.
    for e in events:
        ts = e.get("logged_at", "")[:16].replace("T", " ")
        if ts:
            timeline[ts] = timeline.get(ts, 0) + 1

    for e in current:
        sev = e.get("severity", "LOW").upper()
        if sev in sev_counts:
            sev_counts[sev] += 1

        ctrl = e.get("control", "UNKNOWN")
        if ctrl in by_control:
            by_control[ctrl]["count"] += 1

        etype = e.get("type", "UNKNOWN")
        if etype == "MODULE_SUMMARY":
            if ctrl in by_control:
                by_control[ctrl]["status"] = e.get("status", "UNKNOWN")
        else:
            by_type[etype] = by_type.get(etype, 0) + 1
            findings.append(e)
            if sev in ("CRITICAL", "HIGH"):
                threats.append(e)

    passed = sum(1 for v in by_control.values() if v["status"] == "PASS")
    score  = int((passed / len(by_control)) * 100) if by_control else 0

    return {
        "total":           len(current),
        "total_all_time":  len(events),
        "runs":            run_count,
        "severity":        sev_counts,
        "compliance_score": score,
        "passed_controls": passed,
        "total_controls":  len(by_control),
        "by_control":      by_control,
        "timeline":        dict(sorted(timeline.items())[-40:]),
        "by_type":         dict(sorted(by_type.items(), key=lambda x: -x[1])),
        "threats":         list(reversed(threats[-60:])),
        "findings":        list(reversed(findings)),
        "last_updated":    datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    }


# ---------------------------------------------------------------------------
# Single-file dashboard HTML (served as static; JS fetches /api/data for data)
# ---------------------------------------------------------------------------
DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CloudGuard AI &mdash; Security Dashboard</title>
<script src="/static/chart.umd.min.js"></script>
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg:#f0f4f8;--surface:#ffffff;--surface2:#f8fafc;
  --border:#e2e8f0;--border2:#cbd5e1;
  --text:#1e293b;--muted:#64748b;
  --cyan:#2563eb;--cyan2:#3b82f6;
  --red:#dc2626;--orange:#ea580c;--yellow:#b45309;--green:#16a34a;--purple:#7c3aed;
  --mono:'Courier New','Consolas',monospace;
}
html{font-size:14px}
body{font-family:'Segoe UI',system-ui,sans-serif;background:var(--bg);color:var(--text);min-height:100vh;overflow-x:hidden}

@keyframes blink{0%,100%{opacity:1}50%{opacity:.3}}
@keyframes card-pulse{0%,100%{box-shadow:0 2px 8px rgba(220,38,38,.15)}50%{box-shadow:0 4px 16px rgba(220,38,38,.3)}}
@keyframes slide-up{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:translateY(0)}}
@keyframes scan{0%{top:0;opacity:.4}80%{opacity:.1}100%{top:100%;opacity:0}}
@keyframes threat-glow{0%,100%{border-color:rgba(220,38,38,.2)}50%{border-color:rgba(220,38,38,.5)}}

/* HEADER */
.hdr{background:linear-gradient(135deg,#1e40af,#1d4ed8);border-bottom:1px solid #1e3a8a;
  padding:14px 24px;display:flex;align-items:center;gap:16px;position:relative;overflow:hidden}
.hdr::after{content:'';position:absolute;bottom:0;left:0;right:0;height:2px;
  background:linear-gradient(90deg,transparent,rgba(255,255,255,.4),transparent)}
.hdr-scan{position:absolute;left:0;right:0;height:1px;pointer-events:none;
  background:linear-gradient(90deg,transparent,rgba(255,255,255,.3),transparent);
  animation:scan 4s ease-in-out infinite}
.logo{font-family:var(--mono);font-size:1.2rem;font-weight:700;color:#ffffff;
  letter-spacing:1px;flex-shrink:0}
.hdr-meta{flex:1;font-size:.75rem;color:rgba(255,255,255,.7);font-family:var(--mono)}
.hdr-meta em{color:#93c5fd;font-style:normal}
.hdr-right{display:flex;align-items:center;gap:12px;font-size:.73rem}
#last-upd{color:rgba(255,255,255,.6)}
.live-badge{background:rgba(255,255,255,.15);border:1px solid rgba(255,255,255,.4);color:#ffffff;
  padding:3px 10px;border-radius:99px;font-family:var(--mono);font-weight:700;letter-spacing:1px}
.live-dot{display:inline-block;width:6px;height:6px;background:#4ade80;border-radius:50%;
  margin-right:5px;animation:blink 1.5s ease-in-out infinite}

/* TAB NAV */
.tab-nav{background:var(--surface);border-bottom:2px solid var(--border);
  padding:0 24px;display:flex;position:sticky;top:0;z-index:100;
  box-shadow:0 1px 4px rgba(0,0,0,.08)}
.tab-btn{background:none;border:none;color:var(--muted);padding:13px 20px;
  font-size:.83rem;font-weight:600;cursor:pointer;
  border-bottom:3px solid transparent;transition:all .2s;letter-spacing:.4px}
.tab-btn:hover{color:var(--text)}
.tab-btn.active{color:var(--cyan);border-bottom-color:var(--cyan)}
.tab-badge{display:inline-block;background:rgba(220,38,38,.12);color:var(--red);
  border-radius:99px;padding:1px 7px;font-size:.68rem;font-weight:700;margin-left:5px;vertical-align:middle}

/* TAB PANES */
.tab-pane{display:none;padding:22px 24px;animation:slide-up .2s ease}
.tab-pane.active{display:block}

/* STAT CARDS */
.stat-grid{display:grid;grid-template-columns:repeat(7,1fr);gap:12px;margin-bottom:18px}
.sc{background:var(--surface);border-radius:10px;padding:16px 12px;
  border:1px solid var(--border);border-top:3px solid;text-align:center;
  transition:transform .2s,box-shadow .2s;cursor:default;
  box-shadow:0 1px 3px rgba(0,0,0,.07)}
.sc:hover{transform:translateY(-2px);box-shadow:0 6px 18px rgba(0,0,0,.12)}
.sc.blue{border-top-color:var(--cyan2)}
.sc.red{border-top-color:var(--red);animation:card-pulse 3s ease-in-out infinite}
.sc.orange{border-top-color:var(--orange)}
.sc.yellow{border-top-color:var(--yellow)}
.sc.green{border-top-color:var(--green)}
.sc.purple{border-top-color:var(--purple)}
.sc.cyan{border-top-color:var(--cyan)}
.sc-val{font-family:var(--mono);font-size:2rem;font-weight:700;line-height:1.1}
.sc.blue   .sc-val{color:var(--cyan2)}
.sc.red    .sc-val{color:var(--red)}
.sc.orange .sc-val{color:var(--orange)}
.sc.yellow .sc-val{color:var(--yellow)}
.sc.green  .sc-val{color:var(--green)}
.sc.purple .sc-val{color:var(--purple)}
.sc.cyan   .sc-val{color:var(--cyan)}
.sc-lbl{font-size:.68rem;color:var(--muted);margin-top:4px;font-weight:600;
  letter-spacing:.5px;text-transform:uppercase}

/* CHART CARDS */
.charts-row{display:grid;grid-template-columns:2fr 1fr;gap:14px;margin-bottom:18px}
.cc{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:16px;
  box-shadow:0 1px 3px rgba(0,0,0,.06)}
.cc h3{font-size:.72rem;color:var(--muted);font-weight:600;letter-spacing:.7px;
  text-transform:uppercase;margin-bottom:12px;display:flex;align-items:center;gap:8px}
.cc h3::before{content:'';display:inline-block;width:3px;height:11px;
  background:var(--cyan);border-radius:2px}

/* ACTIVITY FEED */
.act-sec h3{font-size:.72rem;color:var(--muted);font-weight:600;text-transform:uppercase;
  letter-spacing:.7px;margin-bottom:10px;display:flex;align-items:center;gap:8px}
.act-sec h3::before{content:'';display:inline-block;width:3px;height:11px;
  background:var(--cyan);border-radius:2px}
.act-feed{background:var(--surface);border:1px solid var(--border);border-radius:10px;overflow:hidden;
  box-shadow:0 1px 3px rgba(0,0,0,.06)}
.act-item{display:grid;grid-template-columns:78px 88px 1fr 60px;gap:10px;align-items:center;
  padding:9px 14px;border-bottom:1px solid var(--border);font-size:.78rem;transition:background .15s}
.act-item:last-child{border-bottom:none}
.act-item:hover{background:#eff6ff}
.act-time{color:var(--muted);font-family:var(--mono);font-size:.7rem}
.act-detail{color:var(--text);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.act-ctrl{font-family:var(--mono);font-size:.7rem;color:var(--cyan2);text-align:right}

/* BADGES */
.badge{display:inline-block;padding:2px 7px;border-radius:4px;font-size:.67rem;
  font-weight:700;font-family:var(--mono);letter-spacing:.4px}
.b-CRITICAL{background:#fee2e2;color:#b91c1c;border:1px solid #fca5a5}
.b-HIGH{background:#ffedd5;color:#c2410c;border:1px solid #fdba74}
.b-MEDIUM{background:#fef3c7;color:#92400e;border:1px solid #fcd34d}
.b-LOW{background:#dcfce7;color:#15803d;border:1px solid #86efac}
.b-PASS{background:#dcfce7;color:#15803d;border:1px solid #86efac}
.b-FAIL{background:#fee2e2;color:#b91c1c;border:1px solid #fca5a5}
.b-UNKNOWN{background:#f1f5f9;color:var(--muted);border:1px solid var(--border)}

/* THREATS TAB */
.threats-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin-bottom:18px}
.tp{background:var(--surface);border:1px solid var(--border);border-radius:10px;overflow:hidden;
  box-shadow:0 1px 3px rgba(0,0,0,.06)}
.tp.danger{animation:threat-glow 2.5s ease-in-out infinite}
.tp-hdr{padding:12px 14px;border-bottom:1px solid var(--border);background:#f8fafc;
  display:flex;align-items:center;justify-content:space-between}
.tp-title{font-size:.8rem;font-weight:700;color:var(--text)}
.tp-sub{font-size:.67rem;color:var(--muted);margin-top:2px}
.tp-count{font-family:var(--mono);font-size:1.5rem;font-weight:700}
.ti{padding:10px 14px;border-bottom:1px solid var(--border);font-size:.77rem}
.ti:last-child{border-bottom:none}
.ti-row{display:flex;justify-content:space-between;align-items:center;margin-bottom:3px}
.ti-name{font-weight:600;color:var(--text)}
.ti-detail{color:var(--muted);font-size:.7rem;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.ti-time{color:var(--muted);font-size:.64rem;font-family:var(--mono)}
.no-data{padding:22px 14px;text-align:center;color:var(--muted);font-size:.78rem}

/* COMPLIANCE TAB */
.comp-layout{display:grid;grid-template-columns:260px 1fr;gap:18px;margin-bottom:18px;align-items:start}
.gauge-panel{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:22px;text-align:center;box-shadow:0 1px 3px rgba(0,0,0,.06)}
.gauge-title{font-size:.78rem;font-weight:600;color:var(--text);margin-bottom:14px}
.gauge-wrap{position:relative;width:160px;height:160px;margin:0 auto 12px}
.g-svg{width:160px;height:160px;transform:rotate(-90deg)}
.g-bg{fill:none;stroke:var(--surface2);stroke-width:14}
.g-fill{fill:none;stroke:var(--cyan);stroke-width:14;stroke-linecap:round;
  stroke-dasharray:0 440;transition:stroke-dasharray 1.2s ease,stroke .5s}
.gauge-inner{position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);text-align:center}
.g-pct{font-family:var(--mono);font-size:2rem;font-weight:700;color:var(--cyan)}
.g-sub{font-size:.68rem;color:var(--muted)}
.gauge-detail{font-size:.75rem;color:var(--muted)}
.gauge-detail b{color:var(--green);font-family:var(--mono)}
.ctrl-cards{display:flex;flex-direction:column;gap:9px}
.ctrl-card{background:var(--surface);border:1px solid var(--border);border-left:4px solid var(--muted);
  border-radius:8px;padding:11px 14px;display:grid;grid-template-columns:72px 1fr auto;
  gap:10px;align-items:center;transition:transform .15s,box-shadow .15s;
  box-shadow:0 1px 3px rgba(0,0,0,.05)}
.ctrl-card:hover{transform:translateX(3px);box-shadow:0 2px 8px rgba(0,0,0,.1)}
.ctrl-card.PASS{border-left-color:var(--green)}
.ctrl-card.FAIL{border-left-color:var(--red)}
.ctrl-id{font-family:var(--mono);font-size:.9rem;font-weight:700;color:var(--cyan)}
.ctrl-name{font-size:.8rem;font-weight:600;color:var(--text)}
.ctrl-desc{font-size:.68rem;color:var(--muted);margin-top:2px}
.ctrl-cnt{font-size:.67rem;color:var(--muted);font-family:var(--mono)}

/* FINDINGS TABLE */
.f-toolbar{display:flex;gap:10px;align-items:center;margin-bottom:13px;flex-wrap:wrap}
.f-toolbar select,.f-toolbar input{background:var(--surface);border:1px solid var(--border2);
  color:var(--text);padding:7px 10px;border-radius:6px;font-size:.78rem;outline:none;
  transition:border-color .2s;box-shadow:0 1px 2px rgba(0,0,0,.05)}
.f-toolbar select:focus,.f-toolbar input:focus{border-color:var(--cyan);box-shadow:0 0 0 3px rgba(37,99,235,.1)}
.f-toolbar input{flex:1;min-width:180px}
.f-count{color:var(--muted);font-size:.75rem;margin-left:auto;white-space:nowrap}
.btn{background:#2563eb;border:1px solid #1d4ed8;color:#ffffff;
  padding:7px 14px;border-radius:6px;cursor:pointer;font-size:.78rem;font-weight:600;
  transition:all .2s;white-space:nowrap;box-shadow:0 1px 3px rgba(37,99,235,.3)}
.btn:hover{background:#1d4ed8}
.tbl-wrap{background:var(--surface);border:1px solid var(--border);border-radius:10px;
  overflow:hidden;margin-bottom:11px;box-shadow:0 1px 3px rgba(0,0,0,.06)}
table{width:100%;border-collapse:collapse;font-size:.79rem}
thead{background:#f1f5f9}
th{padding:10px 13px;text-align:left;font-weight:600;color:var(--muted);
  font-size:.7rem;letter-spacing:.4px;text-transform:uppercase}
td{padding:9px 13px;border-top:1px solid var(--border);vertical-align:middle}
tr:hover td{background:#eff6ff}
.td-det{max-width:360px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.pg{display:flex;align-items:center;gap:8px;justify-content:center;font-size:.78rem;color:var(--muted)}
.pg-btn{background:var(--surface);border:1px solid var(--border);color:var(--text);
  padding:5px 12px;border-radius:5px;cursor:pointer;font-size:.76rem;box-shadow:0 1px 2px rgba(0,0,0,.05)}
.pg-btn:hover:not(:disabled){border-color:var(--cyan);color:var(--cyan);background:#eff6ff}
.pg-btn:disabled{opacity:.3;cursor:default}
.pg-info{font-family:var(--mono)}

.empty{text-align:center;padding:40px 24px;color:var(--muted)}
.empty h4{font-size:.95rem;color:var(--text);margin-bottom:6px}
.empty code{background:var(--surface2);border:1px solid var(--border);border-radius:4px;
  padding:2px 7px;font-family:var(--mono);color:var(--cyan)}

::-webkit-scrollbar{width:6px;height:6px}
::-webkit-scrollbar-track{background:#f1f5f9}
::-webkit-scrollbar-thumb{background:#cbd5e1;border-radius:3px}
::-webkit-scrollbar-thumb:hover{background:#94a3b8}

@media(max-width:1100px){
  .stat-grid{grid-template-columns:repeat(4,1fr)}
  .threats-grid{grid-template-columns:1fr}
  .comp-layout{grid-template-columns:1fr}
}
@media(max-width:700px){
  .charts-row{grid-template-columns:1fr}
  .stat-grid{grid-template-columns:repeat(2,1fr)}
  .hdr{flex-wrap:wrap}
  .act-item{grid-template-columns:1fr auto}
}
</style>
</head>
<body>

<header class="hdr">
  <div class="hdr-scan"></div>
  <div class="logo">&gt;&gt; CloudGuard AI</div>
  <div class="hdr-meta">
    NIST SP 800-53 &nbsp;&bull;&nbsp;
    <em>SI-2</em> &middot; <em>SI-3</em> &middot; <em>SI-4</em> &middot;
    <em>SI-5</em> &middot; <em>SI-6</em> &middot; <em>SI-7</em>
    &nbsp;&bull;&nbsp; Intelligent Cloud Security Platform
  </div>
  <div class="hdr-right">
    <span id="last-upd">Loading&hellip;</span>
    <span class="live-badge"><span class="live-dot"></span>LIVE</span>
  </div>
</header>

<nav class="tab-nav">
  <button class="tab-btn active" data-tab="overview">Overview</button>
  <button class="tab-btn" data-tab="threats">Threats <span class="tab-badge" id="badge-threats">0</span></button>
  <button class="tab-btn" data-tab="compliance">Compliance</button>
  <button class="tab-btn" data-tab="findings">Findings <span class="tab-badge" id="badge-findings">0</span></button>
</nav>

<!-- ===== OVERVIEW ===== -->
<div id="tab-overview" class="tab-pane active">
  <div class="stat-grid">
    <div class="sc blue">  <div class="sc-val" id="s-total">0</div>    <div class="sc-lbl">Events (last scan)</div></div>
    <div class="sc red">   <div class="sc-val" id="s-crit">0</div>     <div class="sc-lbl">Critical</div></div>
    <div class="sc orange"><div class="sc-val" id="s-high">0</div>     <div class="sc-lbl">High</div></div>
    <div class="sc yellow"><div class="sc-val" id="s-med">0</div>      <div class="sc-lbl">Medium</div></div>
    <div class="sc green"> <div class="sc-val" id="s-low">0</div>      <div class="sc-lbl">Low</div></div>
    <div class="sc purple"><div class="sc-val" id="s-ctrl">0</div>     <div class="sc-lbl">Controls</div></div>
    <div class="sc cyan">  <div class="sc-val" id="s-score">0%</div>   <div class="sc-lbl">Compliance</div></div>
  </div>
  <div class="charts-row">
    <div class="cc"><h3>Security Events Timeline</h3><canvas id="c-timeline" height="110"></canvas></div>
    <div class="cc"><h3>Severity Distribution</h3><canvas id="c-severity" height="180"></canvas></div>
  </div>
  <div class="act-sec">
    <h3>Recent Activity</h3>
    <div class="act-feed" id="act-feed">
      <div class="empty"><h4>No events yet</h4><p>Run <code>python main.py</code> to scan</p></div>
    </div>
  </div>
</div>

<!-- ===== THREATS ===== -->
<div id="tab-threats" class="tab-pane">
  <div class="threats-grid">
    <div class="tp danger">
      <div class="tp-hdr">
        <div><div class="tp-title">ML Anomalies</div><div class="tp-sub">SI-4 &middot; Isolation Forest</div></div>
        <div class="tp-count" id="ml-count" style="color:var(--orange)">0</div>
      </div>
      <div id="ml-list"><div class="no-data">No anomalies detected</div></div>
    </div>
    <div class="tp danger">
      <div class="tp-hdr">
        <div><div class="tp-title">Malware Detections</div><div class="tp-sub">SI-3 &middot; YARA Rules</div></div>
        <div class="tp-count" id="mal-count" style="color:var(--red)">0</div>
      </div>
      <div id="mal-list"><div class="no-data">No malware detected</div></div>
    </div>
    <div class="tp danger">
      <div class="tp-hdr">
        <div><div class="tp-title">Threat Intelligence</div><div class="tp-sub">SI-5 &middot; IP Blocklist</div></div>
        <div class="tp-count" id="ti-count" style="color:var(--red)">0</div>
      </div>
      <div id="ti-list"><div class="no-data">No blocklist matches</div></div>
    </div>
  </div>
  <div class="cc"><h3>Finding Types Distribution</h3><canvas id="c-types" height="80"></canvas></div>
</div>

<!-- ===== COMPLIANCE ===== -->
<div id="tab-compliance" class="tab-pane">
  <div class="comp-layout">
    <div class="gauge-panel">
      <div class="gauge-title">Overall Compliance Score</div>
      <div class="gauge-wrap">
        <svg class="g-svg" viewBox="0 0 160 160">
          <circle class="g-bg"   cx="80" cy="80" r="70"/>
          <circle class="g-fill" cx="80" cy="80" r="70" id="g-fill"/>
        </svg>
        <div class="gauge-inner">
          <div class="g-pct" id="g-pct">0%</div>
          <div class="g-sub">Compliant</div>
        </div>
      </div>
      <div class="gauge-detail"><b id="g-passed">0</b> / <b id="g-total">6</b> controls passing</div>
    </div>
    <div class="ctrl-cards" id="ctrl-cards">
      <div class="empty"><p>Loading&hellip;</p></div>
    </div>
  </div>
  <div class="cc"><h3>Events per NIST Control</h3><canvas id="c-controls" height="80"></canvas></div>
</div>

<!-- ===== FINDINGS ===== -->
<div id="tab-findings" class="tab-pane">
  <div class="f-toolbar">
    <select id="f-sev">
      <option value="">All Severities</option>
      <option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option>
    </select>
    <select id="f-ctrl">
      <option value="">All Controls</option>
      <option>SI-2</option><option>SI-3</option><option>SI-4</option>
      <option>SI-5</option><option>SI-6</option><option>SI-7</option>
    </select>
    <select id="f-type"><option value="">All Types</option></select>
    <input id="f-search" type="text" placeholder="Search findings...">
    <span class="f-count" id="f-count">0 findings</span>
    <button class="btn" id="btn-csv">&#x2193; Export CSV</button>
  </div>
  <div class="tbl-wrap">
    <table>
      <thead><tr><th>Severity</th><th>Control</th><th>Type</th><th>Detail</th><th>Time (UTC)</th></tr></thead>
      <tbody id="f-tbody"></tbody>
    </table>
  </div>
  <div class="pg">
    <button class="pg-btn" id="pg-prev">&laquo; Prev</button>
    <span class="pg-info" id="pg-info">Page 1 / 1</span>
    <button class="pg-btn" id="pg-next">Next &raquo;</button>
  </div>
</div>

<script>
const SEV_COL = {CRITICAL:'#dc2626',HIGH:'#ea580c',MEDIUM:'#b45309',LOW:'#16a34a'};
const GRID = 'rgba(0,0,0,.07)', TICK = '#64748b';
let charts = {}, allFindings = [], page = 1;
const PG = 25;

function animNum(el, target, sfx) {
  sfx = sfx || '';
  const from = parseFloat(el.textContent) || 0;
  const dur = 600, t0 = performance.now();
  (function f(t) {
    const p = Math.min((t - t0) / dur, 1);
    el.textContent = Math.round(from + (target - from) * (1 - Math.pow(1 - p, 3))) + sfx;
    if (p < 1) requestAnimationFrame(f);
  })(t0);
}

/* Findings carry attacker-influenced text — scanned file names, CloudTrail
   event names and source IPs, CVE descriptions pulled from NVD. All of it is
   rendered via innerHTML below, so every interpolated value must be escaped
   or a crafted log line becomes stored XSS in the dashboard. */
function esc(v) {
  if (v === null || v === undefined) return '';
  return String(v)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function badge(sev) {
  const s = esc(sev || 'LOW');
  return '<span class="badge b-' + s + '">' + s + '</span>';
}

function fmt(ts) {
  // literal em dash, not the HTML entity — callers pass this through esc()
  return ts ? ts.slice(0, 19).replace('T', ' ') : '—';
}

function mkChart(id, cfg) {
  // If the vendored Chart.js is missing, degrade to a chartless dashboard
  // instead of throwing and killing the whole render pass.
  if (typeof Chart === 'undefined') return;
  if (charts[id]) { charts[id].destroy(); delete charts[id]; }
  const el = document.getElementById(id);
  if (el) charts[id] = new Chart(el, cfg);
}

const TTP = { backgroundColor:'#ffffff', borderColor:'#e2e8f0', borderWidth:1,
              titleColor:'#1e293b', bodyColor:'#64748b',
              boxShadow:'0 4px 12px rgba(0,0,0,.1)' };

async function refresh() {
  try {
    const r = await fetch('/api/data?t=' + Date.now());
    const d = await r.json();
    document.getElementById('last-upd').textContent =
      'Updated: ' + d.last_updated +
      (d.runs > 1 ? '  ·  latest of ' + d.runs + ' scans' : '');
    drawOverview(d);
    drawThreats(d);
    drawCompliance(d);
    loadFindings(d);
  } catch(e) { console.warn('fetch failed', e.message); }
}

/* ── Overview ─────────────────────────────────────────── */
function drawOverview(d) {
  const sv = d.severity;
  animNum(document.getElementById('s-total'), d.total);
  animNum(document.getElementById('s-crit'),  sv.CRITICAL);
  animNum(document.getElementById('s-high'),  sv.HIGH);
  animNum(document.getElementById('s-med'),   sv.MEDIUM);
  animNum(document.getElementById('s-low'),   sv.LOW);
  animNum(document.getElementById('s-ctrl'),  d.total_controls);
  animNum(document.getElementById('s-score'), d.compliance_score, '%');

  const tl = d.timeline || {};
  mkChart('c-timeline', {
    type: 'line',
    data: {
      labels: Object.keys(tl),
      datasets: [{ label:'Events', data: Object.values(tl),
        borderColor:'#00d4ff', backgroundColor:'rgba(0,212,255,.09)',
        fill:true, tension:.4, pointRadius:5,
        pointBackgroundColor:'#00d4ff', pointBorderColor:'#080c14', pointBorderWidth:2 }]
    },
    options: { responsive:true,
      plugins:{ legend:{display:false}, tooltip:TTP },
      scales:{ x:{ticks:{color:TICK},grid:{color:GRID}},
               y:{ticks:{color:TICK},grid:{color:GRID},beginAtZero:true} } }
  });

  mkChart('c-severity', {
    type: 'doughnut',
    data: {
      labels: Object.keys(sv),
      datasets: [{ data: Object.values(sv),
        backgroundColor: Object.keys(sv).map(k => SEV_COL[k] || '#64748b'),
        borderWidth:0, hoverOffset:6 }]
    },
    options: { cutout:'66%',
      plugins:{ legend:{position:'right', labels:{color:'#1e293b',padding:10,boxWidth:13}},
                tooltip:TTP } }
  });

  const feed = document.getElementById('act-feed');
  const items = (d.findings || []).slice(0, 15);
  if (!items.length) {
    feed.innerHTML = '<div class="empty"><h4>No events yet</h4><p>Run <code>python main.py</code></p></div>';
    return;
  }
  feed.innerHTML = items.map(function(e) {
    var detail = (e.detail || '').slice(0, 75);
    if ((e.detail || '').length > 75) detail += '…';
    return '<div class="act-item">' +
      '<div class="act-time">' + esc(fmt(e.logged_at).slice(11)) + '</div>' +
      badge(e.severity) +
      '<div class="act-detail">' + esc(detail) + '</div>' +
      '<div class="act-ctrl">' + esc(e.control || '') + '</div>' +
      '</div>';
  }).join('');
}

/* ── Threats ──────────────────────────────────────────── */
function drawThreats(d) {
  const f = d.findings || [];
  const ml  = f.filter(function(e){ return e.type === 'ML_ANOMALY'; });
  const mal = f.filter(function(e){ return e.type === 'MALWARE_DETECTION'; });
  const ti  = f.filter(function(e){ return e.type === 'THREAT_IP_MATCH'; });

  document.getElementById('ml-count').textContent  = ml.length;
  document.getElementById('mal-count').textContent = mal.length;
  document.getElementById('ti-count').textContent  = ti.length;
  document.getElementById('badge-threats').textContent = ml.length + mal.length + ti.length;

  fillThreat('ml-list',  ml,  function(e){ return e.event_name || e.type; },
                              function(e){ return e.source_ip  || e.detail || ''; });
  fillThreat('mal-list', mal, function(e){ return (e.detail||'').split(' matched')[0] || e.type; },
                              function(e){ return e.detail || ''; });
  fillThreat('ti-list',  ti,  function(e){ return e.detail ? e.detail.replace('Malicious IP in CloudTrail logs: ','') : e.type; },
                              function(e){ return e.detail || ''; });

  const bt = d.by_type || {};
  const keys = Object.keys(bt).slice(0, 10);
  const COLORS = ['rgba(0,212,255,.75)','rgba(239,68,68,.75)','rgba(249,115,22,.75)',
                  'rgba(168,85,247,.75)','rgba(234,179,8,.75)','rgba(34,197,94,.75)',
                  'rgba(14,165,233,.75)','rgba(239,68,68,.55)','rgba(168,85,247,.55)','rgba(234,179,8,.55)'];
  mkChart('c-types', {
    type: 'bar',
    data: {
      labels: keys,
      datasets: [{ label:'Count', data: keys.map(function(k){ return bt[k]; }),
        backgroundColor: keys.map(function(_,i){ return COLORS[i % COLORS.length]; }),
        borderRadius: 5 }]
    },
    options: { indexAxis:'y', responsive:true,
      plugins:{ legend:{display:false}, tooltip:TTP },
      scales:{ x:{ticks:{color:TICK},grid:{color:GRID},beginAtZero:true},
               y:{ticks:{color:TICK},grid:{color:GRID}} } }
  });
}

function fillThreat(id, items, getName, getSub) {
  const el = document.getElementById(id);
  if (!items.length) { el.innerHTML = '<div class="no-data">No detections</div>'; return; }
  el.innerHTML = items.slice(0, 7).map(function(e) {
    return '<div class="ti">' +
      '<div class="ti-row"><span class="ti-name">' + esc(getName(e)) + '</span>' + badge(e.severity) + '</div>' +
      '<div class="ti-detail">' + esc((getSub(e) || '').slice(0, 70)) + '</div>' +
      '<div class="ti-time">' + esc(fmt(e.logged_at)) + '</div>' +
      '</div>';
  }).join('');
}

/* ── Compliance ───────────────────────────────────────── */
function drawCompliance(d) {
  const score  = d.compliance_score || 0;
  const passed = d.passed_controls  || 0;
  const total  = d.total_controls   || 6;
  const CIRC   = 2 * Math.PI * 70;
  const fill = document.getElementById('g-fill');
  if (fill) {
    fill.style.strokeDasharray = (score / 100 * CIRC) + ' ' + CIRC;
    fill.style.stroke = score >= 80 ? '#22c55e' : score >= 50 ? '#eab308' : '#ef4444';
  }
  animNum(document.getElementById('g-pct'), score, '%');
  document.getElementById('g-passed').textContent = passed;
  document.getElementById('g-total').textContent  = total;

  const ctrl = d.by_control || {};
  document.getElementById('ctrl-cards').innerHTML = Object.entries(ctrl).map(function(kv) {
    var id = kv[0], c = kv[1];
    var st = esc(c.status);
    return '<div class="ctrl-card ' + st + '">' +
      '<div class="ctrl-id">' + esc(id) + '</div>' +
      '<div>' +
        '<div class="ctrl-name">' + esc(c.name || id) + '</div>' +
        '<div class="ctrl-desc">' + esc(c.desc || '') + '</div>' +
        '<div class="ctrl-cnt">' + esc(c.count || 0) + ' event(s)</div>' +
      '</div>' +
      '<span class="badge b-' + st + '">' + st + '</span>' +
      '</div>';
  }).join('');

  const labs  = Object.keys(ctrl);
  const vals  = labs.map(function(k){ return ctrl[k].count || 0; });
  const cols  = labs.map(function(k){
    return ctrl[k].status === 'PASS' ? 'rgba(34,197,94,.7)' : 'rgba(239,68,68,.7)';
  });
  mkChart('c-controls', {
    type: 'bar',
    data: {
      labels: labs,
      datasets: [{ label:'Events', data:vals, backgroundColor:cols, borderRadius:5 }]
    },
    options: { responsive:true,
      plugins:{ legend:{display:false}, tooltip:TTP },
      scales:{ x:{ticks:{color:TICK},grid:{color:GRID}},
               y:{ticks:{color:TICK},grid:{color:GRID},beginAtZero:true} } }
  });
}

/* ── Findings ─────────────────────────────────────────── */
function loadFindings(d) {
  allFindings = d.findings || [];
  document.getElementById('badge-findings').textContent = allFindings.length;

  const types = Array.from(new Set(allFindings.map(function(e){ return e.type; }).filter(Boolean))).sort();
  const tsel  = document.getElementById('f-type');
  const cur   = tsel.value;
  tsel.innerHTML = '<option value="">All Types</option>' +
    types.map(function(t){ return '<option' + (t === cur ? ' selected' : '') + '>' + esc(t) + '</option>'; }).join('');

  renderTable();
}

function filtered() {
  const sv = document.getElementById('f-sev').value;
  const ct = document.getElementById('f-ctrl').value;
  const tp = document.getElementById('f-type').value;
  const q  = document.getElementById('f-search').value.toLowerCase();
  return allFindings.filter(function(e) {
    if (sv && (e.severity || '') !== sv) return false;
    if (ct && (e.control  || '') !== ct) return false;
    if (tp && (e.type     || '') !== tp) return false;
    if (q  && !JSON.stringify(e).toLowerCase().includes(q)) return false;
    return true;
  });
}

function renderTable() {
  const rows   = filtered();
  const total  = rows.length;
  const maxPg  = Math.max(1, Math.ceil(total / PG));
  page = Math.min(page, maxPg);

  document.getElementById('f-count').textContent = total + ' finding' + (total !== 1 ? 's' : '');
  document.getElementById('pg-info').textContent = 'Page ' + page + ' / ' + maxPg;
  document.getElementById('pg-prev').disabled = page <= 1;
  document.getElementById('pg-next').disabled = page >= maxPg;

  const slice = rows.slice((page - 1) * PG, page * PG);
  const tbody = document.getElementById('f-tbody');
  if (!slice.length) {
    tbody.innerHTML = '<tr><td colspan="5"><div class="empty"><h4>No findings match</h4>' +
      '<p>Adjust filters or run <code>python main.py</code></p></div></td></tr>';
    return;
  }
  tbody.innerHTML = slice.map(function(e) {
    var det = esc(e.detail || '');
    return '<tr>' +
      '<td>' + badge(e.severity) + '</td>' +
      '<td style="font-family:var(--mono);color:var(--cyan2)">' + (e.control ? esc(e.control) : '&mdash;') + '</td>' +
      '<td style="font-size:.7rem;color:var(--muted)">' + (e.type ? esc(e.type) : '&mdash;') + '</td>' +
      '<td class="td-det" title="' + det + '">' + det + '</td>' +
      '<td style="font-family:var(--mono);font-size:.69rem;color:var(--muted);white-space:nowrap">' + esc(fmt(e.logged_at)) + '</td>' +
      '</tr>';
  }).join('');
}

document.getElementById('pg-prev').addEventListener('click', function(){ page--; renderTable(); });
document.getElementById('pg-next').addEventListener('click', function(){ page++; renderTable(); });
['f-sev','f-ctrl','f-type','f-search'].forEach(function(id) {
  document.getElementById(id).addEventListener('input', function(){ page = 1; renderTable(); });
});

/* ── CSV Export ──────────────────────────────────────── */
document.getElementById('btn-csv').addEventListener('click', function() {
  const rows = filtered();
  const lines = [['Severity','Control','Type','Detail','Time'].join(',')];
  rows.forEach(function(e) {
    lines.push([e.severity||'', e.control||'', e.type||'',
      '"' + (e.detail||'').replace(/"/g,'""') + '"',
      fmt(e.logged_at)].join(','));
  });
  const a = document.createElement('a');
  a.href = 'data:text/csv;charset=utf-8,' + encodeURIComponent(lines.join('\n'));
  a.download = 'cloudguard_findings_' + new Date().toISOString().slice(0,10) + '.csv';
  a.click();
});

/* ── Tab switching ───────────────────────────────────── */
document.querySelectorAll('.tab-btn').forEach(function(btn) {
  btn.addEventListener('click', function() {
    document.querySelectorAll('.tab-btn').forEach(function(b){ b.classList.remove('active'); });
    document.querySelectorAll('.tab-pane').forEach(function(p){ p.classList.remove('active'); });
    btn.classList.add('active');
    document.getElementById('tab-' + btn.dataset.tab).classList.add('active');
  });
});

/* ── Auto-refresh every 30 s ─────────────────────────── */
setInterval(refresh, 30000);
refresh();
</script>
</body>
</html>"""


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/api/data"):
            body = json.dumps(_build_data(_load_events()), ensure_ascii=False).encode()
            self._send(200, "application/json", body)
        elif self.path == "/api/events":
            body = json.dumps(_load_events(), ensure_ascii=False).encode()
            self._send(200, "application/json", body)
        elif self.path.startswith("/static/"):
            self._send_static(self.path[len("/static/"):])
        else:
            self._send(200, "text/html; charset=utf-8", DASHBOARD_HTML.encode())

    def _send_static(self, name):
        """Serve vendored assets (Chart.js) so the dashboard renders with no
        internet access — demos often run on locked-down networks."""
        safe = Path(name).name  # no traversal
        asset = STATIC_DIR / safe
        if not asset.is_file():
            self._send(404, "text/plain", b"not found")
            return
        ctype = "application/javascript" if safe.endswith(".js") else "application/octet-stream"
        self._send(200, ctype, asset.read_bytes())

    def _send(self, status, ctype, body):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


def run():
    EVENTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    # Threading matters here: the page auto-refreshes every 30s and also pulls
    # a 200KB JS bundle, so a single-threaded server makes concurrent requests
    # (a second tab, or a refresh mid-load) queue up and look like a hang.
    server = ThreadingHTTPServer((HOST, PORT), _Handler)
    print(f"\n  CloudGuard AI Dashboard  ->  http://localhost:{PORT}")
    print(f"  Auto-refreshes every 30 s  |  Press Ctrl+C to stop\n")
    import webbrowser
    webbrowser.open(f"http://localhost:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n  Dashboard stopped.")


if __name__ == "__main__":
    run()
