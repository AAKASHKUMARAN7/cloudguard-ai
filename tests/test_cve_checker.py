"""Tests for SI-2 CVE / Flaw Remediation."""

from pathlib import Path
from unittest.mock import patch, MagicMock
import sys

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.si2_flaw_remediation.cve_checker import (
    _get_severity,
    check_software_cves,
    query_nvd_api,
    run,
    MAX_CVES_PER_PRODUCT,
    SIMULATED_CVES,
    DEFAULT_SOFTWARE_LIST,
)


class TestGetSeverity:
    def test_critical_at_9_and_above(self):
        assert _get_severity(9.0) == "CRITICAL"
        assert _get_severity(10.0) == "CRITICAL"
        assert _get_severity(9.8) == "CRITICAL"

    def test_high_between_7_and_9(self):
        assert _get_severity(7.0) == "HIGH"
        assert _get_severity(8.9) == "HIGH"

    def test_medium_between_4_and_7(self):
        assert _get_severity(4.0) == "MEDIUM"
        assert _get_severity(6.9) == "MEDIUM"

    def test_low_below_4(self):
        assert _get_severity(0.0) == "LOW"
        assert _get_severity(3.9) == "LOW"


class TestCheckSoftwareCVEs:
    def _minimal_software(self):
        return [{"name": "log4j", "display": "Apache Log4j 2.14.1"}]

    def test_returns_dict_keyed_by_display_name(self):
        with patch("src.si2_flaw_remediation.cve_checker.query_nvd_api", return_value=None):
            results = check_software_cves(self._minimal_software())
        assert "Apache Log4j 2.14.1" in results

    def test_uses_simulated_cves_when_api_returns_none(self):
        with patch("src.si2_flaw_remediation.cve_checker.query_nvd_api", return_value=None):
            results = check_software_cves(self._minimal_software())
        log4j = results["Apache Log4j 2.14.1"]
        assert log4j["total_count"] >= 1
        assert log4j["cves"][0]["id"] == "CVE-2021-44228"

    def test_counts_critical_correctly(self):
        with patch("src.si2_flaw_remediation.cve_checker.query_nvd_api", return_value=None):
            results = check_software_cves(self._minimal_software())
        log4j = results["Apache Log4j 2.14.1"]
        crit = sum(1 for c in log4j["cves"] if c["severity"] == "CRITICAL")
        assert log4j["critical_count"] == crit

    def test_uses_live_api_results_when_available(self):
        fake_cve = [{"id": "CVE-2999-0001", "description": "test",
                     "cvss_score": 9.8, "severity": "CRITICAL", "published": "2024-01-01"}]
        with patch("src.si2_flaw_remediation.cve_checker.query_nvd_api", return_value=fake_cve):
            results = check_software_cves(self._minimal_software())
        assert results["Apache Log4j 2.14.1"]["cves"][0]["id"] == "CVE-2999-0001"

    def test_empty_software_list_returns_empty_dict(self):
        results = check_software_cves([])
        assert results == {}


class TestNvdQueryBuilding:
    """The CPE path is what keeps results version-relevant — a plain keyword
    search matches the product name anywhere and returns unrelated CVEs."""

    def _fake_response(self):
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {"vulnerabilities": []}
        resp.raise_for_status.return_value = None
        return resp

    def test_uses_cpe_virtual_match_when_entry_has_cpe(self):
        sw = {"name": "log4j", "display": "Log4j", "cpe": "cpe:2.3:a:apache:log4j:2.14.1"}
        with patch("src.si2_flaw_remediation.cve_checker.requests.get",
                   return_value=self._fake_response()) as mock_get:
            query_nvd_api(sw)
        params = mock_get.call_args.kwargs["params"]
        assert params["virtualMatchString"] == "cpe:2.3:a:apache:log4j:2.14.1"
        assert "keywordSearch" not in params

    def test_falls_back_to_keyword_when_no_cpe(self):
        with patch("src.si2_flaw_remediation.cve_checker.requests.get",
                   return_value=self._fake_response()) as mock_get:
            query_nvd_api({"name": "log4j", "display": "Log4j"})
        params = mock_get.call_args.kwargs["params"]
        assert params["keywordSearch"] == "log4j"
        assert "virtualMatchString" not in params

    def test_results_are_ranked_by_cvss_desc_and_capped(self):
        vulns = [
            {"cve": {"id": f"CVE-2026-000{i}", "descriptions": [{"lang": "en", "value": "x"}],
                     "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": float(i)}}]},
                     "published": "2026-01-01"}}
            for i in range(1, 9)
        ]
        resp = self._fake_response()
        resp.json.return_value = {"vulnerabilities": vulns}
        with patch("src.si2_flaw_remediation.cve_checker.requests.get", return_value=resp):
            cves = query_nvd_api({"name": "x", "cpe": "cpe:2.3:a:x:x:1"})
        assert len(cves) == MAX_CVES_PER_PRODUCT
        scores = [c["cvss_score"] for c in cves]
        assert scores == sorted(scores, reverse=True)
        assert scores[0] == 8.0

    def test_every_default_entry_has_a_cpe(self):
        for sw in DEFAULT_SOFTWARE_LIST:
            assert sw.get("cpe", "").startswith("cpe:2.3:"), f"{sw['name']} has no CPE"


class TestSimulatedCVEs:
    def test_all_default_software_have_fallback_data(self):
        for sw in DEFAULT_SOFTWARE_LIST:
            key = sw["name"].lower()
            assert key in SIMULATED_CVES, f"Missing fallback CVEs for {key}"

    def test_each_cve_has_required_fields(self):
        for sw_name, cves in SIMULATED_CVES.items():
            for cve in cves:
                assert "id" in cve,          f"Missing 'id' in {sw_name}"
                assert "cvss_score" in cve,  f"Missing 'cvss_score' in {sw_name}"
                assert "severity" in cve,    f"Missing 'severity' in {sw_name}"
                assert "description" in cve, f"Missing 'description' in {sw_name}"

    def test_cvss_score_matches_severity(self):
        for sw_name, cves in SIMULATED_CVES.items():
            for cve in cves:
                computed = _get_severity(cve["cvss_score"])
                assert cve["severity"] == computed, (
                    f"{sw_name} {cve['id']}: severity {cve['severity']} "
                    f"does not match CVSS {cve['cvss_score']}"
                )


class TestRunModule:
    def test_run_returns_required_keys(self):
        tiny = [{"name": "log4j", "display": "Log4j"}]
        with patch("src.si2_flaw_remediation.cve_checker.query_nvd_api", return_value=None):
            result = run(tiny)
        for key in ("control", "status", "findings", "summary"):
            assert key in result

    def test_run_control_id_is_si2(self):
        tiny = [{"name": "log4j", "display": "Log4j"}]
        with patch("src.si2_flaw_remediation.cve_checker.query_nvd_api", return_value=None):
            result = run(tiny)
        assert result["control"] == "SI-2"

    def test_run_fails_when_critical_cve_found(self):
        tiny = [{"name": "log4j", "display": "Log4j"}]
        with patch("src.si2_flaw_remediation.cve_checker.query_nvd_api", return_value=None):
            result = run(tiny)
        assert result["status"] == "FAIL"

    def test_run_passes_when_no_cves_found(self):
        tiny = [{"name": "safeapp", "display": "Safe App"}]
        with patch("src.si2_flaw_remediation.cve_checker.query_nvd_api", return_value=[]):
            result = run(tiny)
        assert result["status"] == "PASS"

    def test_run_findings_contain_cve_type(self):
        tiny = [{"name": "log4j", "display": "Log4j"}]
        with patch("src.si2_flaw_remediation.cve_checker.query_nvd_api", return_value=None):
            result = run(tiny)
        assert all(f["type"] == "CVE" for f in result["findings"])
