"""Tests for the dashboard data layer and GuardDuty severity mapping."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.dashboard.app import _build_data, _split_latest_run
from src.si4_system_monitoring.guardduty_collector import _label


def _event(run_id, control="SI-3", sev="HIGH", etype="MALWARE_DETECTION", **kw):
    e = {
        "run_id": run_id,
        "control": control,
        "severity": sev,
        "type": etype,
        "detail": "x",
        "logged_at": f"2026-07-21T06:{run_id:02d}:00+00:00",
    }
    e.update(kw)
    return e


class TestSplitLatestRun:
    def test_empty(self):
        assert _split_latest_run([]) == ([], 0)

    def test_single_run(self):
        evs = [_event(1), _event(1)]
        current, runs = _split_latest_run(evs)
        assert len(current) == 2 and runs == 1

    def test_returns_only_the_newest_run(self):
        evs = [_event(1), _event(1), _event(2), _event(3), _event(3), _event(3)]
        current, runs = _split_latest_run(evs)
        assert runs == 3
        assert len(current) == 3
        assert {e["run_id"] for e in current} == {3}

    def test_legacy_events_without_run_id_collapse_to_one_run(self):
        evs = [{"severity": "LOW"}, {"severity": "LOW"}]
        current, runs = _split_latest_run(evs)
        assert runs == 1 and len(current) == 2


class TestBuildData:
    def test_counts_describe_latest_run_not_lifetime(self):
        evs = [_event(1, sev="CRITICAL"), _event(1, sev="CRITICAL"),
               _event(2, sev="HIGH")]
        d = _build_data(evs)
        assert d["total"] == 1              # latest run only
        assert d["total_all_time"] == 3     # history still reported
        assert d["runs"] == 2
        assert d["severity"]["CRITICAL"] == 0
        assert d["severity"]["HIGH"] == 1

    def test_timeline_spans_every_run(self):
        evs = [_event(1), _event(2), _event(3)]
        d = _build_data(evs)
        assert len(d["timeline"]) == 3

    def test_compliance_score_uses_latest_module_summaries(self):
        evs = [
            _event(1, control="SI-6", etype="MODULE_SUMMARY", status="FAIL"),
            _event(2, control="SI-6", etype="MODULE_SUMMARY", status="PASS"),
        ]
        d = _build_data(evs)
        assert d["by_control"]["SI-6"]["status"] == "PASS"
        assert d["passed_controls"] == 1

    def test_module_summaries_are_not_listed_as_findings(self):
        evs = [_event(1, etype="MODULE_SUMMARY", status="FAIL"), _event(1)]
        d = _build_data(evs)
        assert len(d["findings"]) == 1

    def test_empty_events_do_not_crash(self):
        d = _build_data([])
        assert d["total"] == 0 and d["runs"] == 0 and d["compliance_score"] == 0

    def test_event_with_no_fields_is_tolerated(self):
        d = _build_data([{}])
        assert d["total"] == 1


class TestGuardDutySeverityLabel:
    def test_aws_documented_bands(self):
        assert _label(1.0) == "LOW"
        assert _label(3.9) == "LOW"
        assert _label(4.0) == "MEDIUM"
        assert _label(6.9) == "MEDIUM"
        assert _label(7.0) == "HIGH"
        assert _label(8.9) == "HIGH"

    def test_fractional_boundaries_are_not_truncated(self):
        # int() truncation used to push 6.9 into MEDIUM's integer range only
        # by luck; assert the float boundary explicitly
        assert _label(6.99) == "MEDIUM"
        assert _label(7.01) == "HIGH"

    def test_reserved_critical_tier_is_mapped(self):
        assert _label(9.0) == "CRITICAL"
        assert _label(10.0) == "CRITICAL"

    def test_out_of_range_and_junk(self):
        assert _label(0) == "UNKNOWN"
        assert _label(None) == "UNKNOWN"
        assert _label("abc") == "UNKNOWN"
