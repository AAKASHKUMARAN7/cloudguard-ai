import hashlib
import json
import os
from pathlib import Path
from datetime import datetime
from colorama import Fore, Style, init

init(autoreset=True)

INTEGRITY_DB_PATH = Path(__file__).parent / "integrity_db.json"


def compute_hash(filepath: str) -> str:
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def create_baseline(directory: str) -> dict:
    baseline = {}
    directory = Path(directory).resolve()

    for filepath in directory.rglob("*"):
        if filepath.is_file():
            rel_path = str(filepath.relative_to(directory))
            try:
                baseline[rel_path] = {
                    "hash": compute_hash(str(filepath)),
                    "size": filepath.stat().st_size,
                    "recorded_at": datetime.now().isoformat(),
                }
            except (PermissionError, OSError):
                pass

    db = {
        "created_at": datetime.now().isoformat(),
        "monitored_directory": str(directory),
        "file_count": len(baseline),
        "files": baseline,
    }

    with open(INTEGRITY_DB_PATH, "w", encoding="utf-8") as f:
        json.dump(db, f, indent=2)

    return baseline


def check_integrity(directory: str) -> dict:
    if not INTEGRITY_DB_PATH.exists():
        return {"status": "NO_BASELINE", "modified": [], "added": [], "deleted": []}

    with open(INTEGRITY_DB_PATH, encoding="utf-8") as f:
        db = json.load(f)

    baseline = db["files"]
    directory = Path(directory).resolve()

    current_files = {}
    for filepath in directory.rglob("*"):
        if filepath.is_file():
            rel_path = str(filepath.relative_to(directory))
            try:
                current_files[rel_path] = compute_hash(str(filepath))
            except (PermissionError, OSError):
                pass

    modified, deleted, added = [], [], []

    for rel_path, info in baseline.items():
        if rel_path not in current_files:
            deleted.append(rel_path)
        elif current_files[rel_path] != info["hash"]:
            modified.append({
                "file": rel_path,
                "original_hash": info["hash"][:16] + "...",
                "current_hash": current_files[rel_path][:16] + "...",
            })

    for rel_path in current_files:
        if rel_path not in baseline:
            added.append(rel_path)

    status = "VIOLATION" if (modified or deleted or added) else "CLEAN"

    return {
        "status": status,
        "modified": modified,
        "added": added,
        "deleted": deleted,
        "files_checked": len(current_files),
        "checked_at": datetime.now().isoformat(),
    }


def _simulate_tamper(directory: str):
    directory = Path(directory)
    for f in directory.rglob("*"):
        if f.is_file():
            with open(f, "a") as fp:
                fp.write("\n# INJECTED BY ATTACKER — UNAUTHORIZED MODIFICATION")
            break


def reset_baseline():
    if INTEGRITY_DB_PATH.exists():
        INTEGRITY_DB_PATH.unlink()


def run(monitored_dir: str = None) -> dict:
    if monitored_dir is None:
        monitored_dir = os.getenv("MONITORED_DIRECTORY", "./sample_data/monitored_files")

    print(f"\n{Fore.CYAN}{'='*60}")
    print(f"  [SI-7] Software & Information Integrity Monitoring")
    print(f"{'='*60}{Style.RESET_ALL}")

    Path(monitored_dir).mkdir(parents=True, exist_ok=True)

    results = {
        "control": "SI-7",
        "name": "Software, Firmware, and Information Integrity",
        "findings": [],
    }

    if not INTEGRITY_DB_PATH.exists():
        print(f"  No baseline found. Creating integrity baseline...")
        baseline = create_baseline(monitored_dir)
        print(f"  {Fore.GREEN}[BASELINE] {len(baseline)} files hashed and stored{Style.RESET_ALL}")

        print(f"  {Fore.YELLOW}[DEMO] Simulating attacker file modification...{Style.RESET_ALL}")
        _simulate_tamper(monitored_dir)

        check_results = check_integrity(monitored_dir)
    else:
        print(f"  Baseline exists. Running integrity check...")
        check_results = check_integrity(monitored_dir)

    if check_results["status"] == "CLEAN":
        print(f"  {Fore.GREEN}[PASS] No integrity violations detected "
              f"({check_results.get('files_checked', 0)} files){Style.RESET_ALL}")
        results["status"] = "PASS"
        results["summary"] = f"All {check_results.get('files_checked', 0)} files intact."
    else:
        print(f"  {Fore.RED}[VIOLATION] Integrity violations detected!{Style.RESET_ALL}")
        for f in check_results["modified"]:
            msg = f"MODIFIED: {f['file']}"
            print(f"    {Fore.RED}[!] {msg}{Style.RESET_ALL}")
            results["findings"].append({"severity": "HIGH", "type": "MODIFIED", "detail": msg})
        for f in check_results["deleted"]:
            msg = f"DELETED: {f}"
            print(f"    {Fore.RED}[!] {msg}{Style.RESET_ALL}")
            results["findings"].append({"severity": "MEDIUM", "type": "DELETED", "detail": msg})
        for f in check_results["added"]:
            msg = f"UNEXPECTED FILE: {f}"
            print(f"    {Fore.YELLOW}[!] {msg}{Style.RESET_ALL}")
            results["findings"].append({"severity": "LOW", "type": "ADDED", "detail": msg})

        total = len(check_results["modified"]) + len(check_results["deleted"]) + len(check_results["added"])
        results["status"] = "FAIL"
        results["summary"] = f"{total} integrity violation(s) detected."

    results["raw"] = check_results
    return results
