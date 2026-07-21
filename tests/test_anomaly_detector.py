"""Tests for SI-4 ML Anomaly Detection (Isolation Forest)."""

from pathlib import Path
import sys
import numpy as np

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.si4_system_monitoring.ml_anomaly_detector import (
    _ip_to_int,
    extract_features,
    detect_anomalies,
    run,
    EVENT_NAME_MAP,
    USER_TYPE_MAP,
)

# ── Sample CloudTrail records for testing ──────────────────
_NORMAL_RECORD = {
    "eventName": "DescribeInstances",
    "eventTime": "2026-05-06T10:30:00Z",
    "sourceIPAddress": "10.0.1.45",
    "userIdentity": {"type": "IAMUser", "userName": "alice"},
    "errorCode": None,
    "requestParameters": {"filters": []},
}

_ANOMALOUS_RECORD = {
    "eventName": "DeleteTrail",
    "eventTime": "2026-05-06T03:17:44Z",
    "sourceIPAddress": "185.220.101.45",
    "userIdentity": {"type": "Root"},
    "errorCode": None,
    "requestParameters": None,
}

def _make_records(n_normal=30, include_anomalies=True):
    records = [dict(_NORMAL_RECORD) for _ in range(n_normal)]
    if include_anomalies:
        records.extend([dict(_ANOMALOUS_RECORD) for _ in range(4)])
    return records


class TestIpToInt:
    def test_rfc1918_10_block_scores_low(self):
        assert _ip_to_int("10.0.1.45") == 1

    def test_rfc1918_192_168_block_scores_low(self):
        assert _ip_to_int("192.168.0.1") == 1

    def test_rfc1918_172_block_scores_low(self):
        assert _ip_to_int("172.16.0.1") == 1

    def test_public_172_block_is_not_treated_as_internal(self):
        # Only 172.16-172.31 is RFC-1918; 172.32+ is public routable space
        assert _ip_to_int("172.32.5.10") == 110
        assert _ip_to_int("172.15.5.10") == 110

    def test_malformed_ip_returns_sentinel(self):
        assert _ip_to_int("not-an-ip") == 200

    def test_external_ip_scores_high(self):
        score = _ip_to_int("185.220.101.45")
        assert score > 50

    def test_external_ip_uses_last_octet(self):
        score = _ip_to_int("8.8.8.8")
        assert score == 100 + 8

    def test_internal_scores_less_than_external(self):
        assert _ip_to_int("10.0.0.1") < _ip_to_int("1.2.3.4")


class TestExtractFeatures:
    def test_returns_numpy_array(self):
        records = [_NORMAL_RECORD]
        features = extract_features(records)
        assert isinstance(features, np.ndarray)

    def test_shape_is_n_records_by_6_features(self):
        records = [_NORMAL_RECORD, _ANOMALOUS_RECORD]
        features = extract_features(records)
        assert features.shape == (2, 6)

    def test_known_event_gets_mapped_id(self):
        records = [_NORMAL_RECORD]
        features = extract_features(records)
        assert features[0, 0] == EVENT_NAME_MAP["DescribeInstances"]

    def test_unknown_event_gets_id_99(self):
        record = dict(_NORMAL_RECORD, eventName="SomeFutureEvent")
        features = extract_features([record])
        assert features[0, 0] == 99

    def test_hour_is_extracted_correctly(self):
        record = dict(_NORMAL_RECORD, eventTime="2026-05-06T03:17:44Z")
        features = extract_features([record])
        assert features[0, 1] == 3  # 3 AM

    def test_error_code_encodes_as_1(self):
        record = dict(_NORMAL_RECORD, errorCode="AccessDenied")
        features = extract_features([record])
        assert features[0, 2] == 1

    def test_no_error_encodes_as_0(self):
        record = dict(_NORMAL_RECORD, errorCode=None)
        features = extract_features([record])
        assert features[0, 2] == 0

    def test_internal_ip_gets_low_score(self):
        record = dict(_NORMAL_RECORD, sourceIPAddress="10.0.0.1")
        features = extract_features([record])
        assert features[0, 3] == 1

    def test_empty_records_returns_empty_array(self):
        features = extract_features([])
        assert features.shape[0] == 0


class TestDetectAnomalies:
    def test_returns_list(self):
        records = _make_records()
        result = detect_anomalies(records)
        assert isinstance(result, list)

    def test_empty_records_returns_empty_list(self):
        assert detect_anomalies([]) == []

    def test_anomaly_contains_required_fields(self):
        records = _make_records(n_normal=30, include_anomalies=True)
        anomalies = detect_anomalies(records)
        assert len(anomalies) > 0
        a = anomalies[0]
        for field in ("event_name", "event_time", "source_ip", "anomaly_score"):
            assert field in a, f"Missing field: {field}"

    def test_anomaly_score_is_negative_for_outliers(self):
        records = _make_records(n_normal=30, include_anomalies=True)
        anomalies = detect_anomalies(records)
        for a in anomalies:
            assert a["anomaly_score"] < 0

    def test_sorted_ascending_by_score(self):
        records = _make_records(n_normal=30, include_anomalies=True)
        anomalies = detect_anomalies(records)
        scores = [a["anomaly_score"] for a in anomalies]
        assert scores == sorted(scores)

    def test_contamination_controls_anomaly_count(self):
        records = _make_records(n_normal=30, include_anomalies=True)
        n = len(records)
        anomalies = detect_anomalies(records, contamination=0.10)
        # With contamination=10%, at most 10% of records should be anomalies
        assert len(anomalies) <= int(n * 0.15) + 1  # small tolerance


class TestRunModule:
    def _records(self):
        return _make_records(n_normal=30, include_anomalies=True)

    def test_run_returns_required_keys(self):
        result = run(self._records())
        for key in ("control", "status", "findings", "summary"):
            assert key in result

    def test_run_control_id_is_si4(self):
        result = run(self._records())
        assert result["control"] == "SI-4"

    def test_run_status_valid(self):
        result = run(self._records())
        assert result["status"] in ("PASS", "FAIL", "ERROR")

    def test_run_fails_when_anomalies_detected(self):
        result = run(self._records())
        assert result["status"] == "FAIL"

    def test_run_passes_with_uniform_records(self):
        # All identical records → model sees no outliers
        records = [dict(_NORMAL_RECORD) for _ in range(35)]
        result = run(records)
        assert result["status"] == "PASS"

    def test_run_findings_contain_ml_anomaly_type(self):
        result = run(self._records())
        for f in result["findings"]:
            assert f["type"] == "ML_ANOMALY"

    def test_run_empty_records_returns_pass(self):
        result = run([])
        assert result["status"] == "PASS"
