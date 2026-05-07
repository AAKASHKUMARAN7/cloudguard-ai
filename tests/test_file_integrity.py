"""Tests for SI-7 File Integrity Monitoring."""

import hashlib
import json
import os
import tempfile
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.si7_integrity_monitoring.file_integrity import (
    compute_hash,
    create_baseline,
    check_integrity,
    reset_baseline,
    run,
    INTEGRITY_DB_PATH,
)


class TestComputeHash:
    def test_returns_64_char_hex(self, tmp_path):
        f = tmp_path / "file.txt"
        f.write_text("hello world")
        result = compute_hash(str(f))
        assert len(result) == 64
        assert all(c in "0123456789abcdef" for c in result)

    def test_same_content_same_hash(self, tmp_path):
        a = tmp_path / "a.txt"
        b = tmp_path / "b.txt"
        a.write_bytes(b"identical content")
        b.write_bytes(b"identical content")
        assert compute_hash(str(a)) == compute_hash(str(b))

    def test_different_content_different_hash(self, tmp_path):
        a = tmp_path / "a.txt"
        b = tmp_path / "b.txt"
        a.write_bytes(b"content A")
        b.write_bytes(b"content B")
        assert compute_hash(str(a)) != compute_hash(str(b))

    def test_matches_stdlib_sha256(self, tmp_path):
        f = tmp_path / "check.txt"
        data = b"cloudguard security test"
        f.write_bytes(data)
        expected = hashlib.sha256(data).hexdigest()
        assert compute_hash(str(f)) == expected


class TestCreateBaseline:
    def test_returns_dict_of_relative_paths(self, tmp_path, monkeypatch):
        (tmp_path / "a.txt").write_text("alpha")
        (tmp_path / "b.json").write_text('{"x":1}')
        monkeypatch.setattr("src.si7_integrity_monitoring.file_integrity.INTEGRITY_DB_PATH",
                            tmp_path / "db.json")
        baseline = create_baseline(str(tmp_path))
        keys = list(baseline.keys())
        assert any("a.txt" in k for k in keys)
        assert any("b.json" in k for k in keys)

    def test_each_entry_has_hash(self, tmp_path, monkeypatch):
        (tmp_path / "data.txt").write_text("payload")
        monkeypatch.setattr("src.si7_integrity_monitoring.file_integrity.INTEGRITY_DB_PATH",
                            tmp_path / "db.json")
        baseline = create_baseline(str(tmp_path))
        for key, val in baseline.items():
            assert "hash" in val
            assert len(val["hash"]) == 64

    def test_writes_json_db_to_disk(self, tmp_path, monkeypatch):
        (tmp_path / "f.txt").write_text("hello")
        db_path = tmp_path / "db.json"
        monkeypatch.setattr("src.si7_integrity_monitoring.file_integrity.INTEGRITY_DB_PATH", db_path)
        create_baseline(str(tmp_path))
        assert db_path.exists()
        with open(db_path) as fp:
            data = json.load(fp)
        assert "files" in data
        assert "file_count" in data


class TestCheckIntegrity:
    def _setup(self, tmp_path, monkeypatch):
        # Keep db.json outside the monitored dir to avoid it appearing as an added file
        monitored = tmp_path / "monitored"
        monitored.mkdir()
        db_path = tmp_path / "db.json"
        monkeypatch.setattr("src.si7_integrity_monitoring.file_integrity.INTEGRITY_DB_PATH", db_path)
        return monitored

    def test_clean_when_unchanged(self, tmp_path, monkeypatch):
        monitored = self._setup(tmp_path, monkeypatch)
        (monitored / "policy.json").write_text('{"mfa": true}')
        create_baseline(str(monitored))
        result = check_integrity(str(monitored))
        assert result["status"] == "CLEAN"

    def test_detects_modified_file(self, tmp_path, monkeypatch):
        monitored = self._setup(tmp_path, monkeypatch)
        f = monitored / "config.json"
        f.write_text('{"mfa": true}')
        create_baseline(str(monitored))
        f.write_text('{"mfa": false}')  # tamper
        result = check_integrity(str(monitored))
        assert result["status"] == "VIOLATION"
        assert len(result["modified"]) == 1

    def test_detects_added_file(self, tmp_path, monkeypatch):
        monitored = self._setup(tmp_path, monkeypatch)
        (monitored / "original.txt").write_text("original")
        create_baseline(str(monitored))
        (monitored / "injected.txt").write_text("evil payload")
        result = check_integrity(str(monitored))
        assert result["status"] == "VIOLATION"
        assert len(result["added"]) >= 1

    def test_detects_deleted_file(self, tmp_path, monkeypatch):
        monitored = self._setup(tmp_path, monkeypatch)
        f = monitored / "important.cfg"
        f.write_text("critical config")
        create_baseline(str(monitored))
        f.unlink()
        result = check_integrity(str(monitored))
        assert result["status"] == "VIOLATION"
        assert len(result["deleted"]) >= 1

    def test_no_baseline_returns_no_baseline_status(self, tmp_path, monkeypatch):
        monitored = tmp_path / "monitored"
        monitored.mkdir()
        db_path = tmp_path / "nonexistent_db.json"
        monkeypatch.setattr("src.si7_integrity_monitoring.file_integrity.INTEGRITY_DB_PATH", db_path)
        result = check_integrity(str(monitored))
        assert result["status"] == "NO_BASELINE"


class TestRunModule:
    def _prep(self, tmp_path, monkeypatch):
        # monitored/ holds files; db.json lives outside so _simulate_tamper can't corrupt it
        monitored = tmp_path / "monitored"
        monitored.mkdir()
        db_path = tmp_path / "db.json"
        monkeypatch.setattr("src.si7_integrity_monitoring.file_integrity.INTEGRITY_DB_PATH", db_path)
        return monitored

    def test_run_returns_required_keys(self, tmp_path, monkeypatch):
        monitored = self._prep(tmp_path, monkeypatch)
        (monitored / "policy.json").write_text('{"test": true}')
        result = run(str(monitored))
        assert "control" in result
        assert "status" in result
        assert "summary" in result
        assert "findings" in result

    def test_run_control_id_is_si7(self, tmp_path, monkeypatch):
        monitored = self._prep(tmp_path, monkeypatch)
        (monitored / "f.txt").write_text("data")
        result = run(str(monitored))
        assert result["control"] == "SI-7"

    def test_run_status_is_valid(self, tmp_path, monkeypatch):
        monitored = self._prep(tmp_path, monkeypatch)
        (monitored / "f.txt").write_text("data")
        result = run(str(monitored))
        assert result["status"] in ("PASS", "FAIL", "WARNING", "ERROR")
