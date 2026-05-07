import sys
import importlib
from pathlib import Path
from colorama import Fore, Style, init

init(autoreset=True)

REQUIRED_PACKAGES = [
    ("sklearn",    "scikit-learn"),
    ("numpy",      "numpy"),
    ("pandas",     "pandas"),
    ("requests",   "requests"),
    ("colorama",   "colorama"),
    ("reportlab",  "reportlab"),
    ("dotenv",     "python-dotenv"),
]

OPTIONAL_PACKAGES = [
    ("yara",  "yara-python"),
    ("boto3", "boto3"),
]

REQUIRED_FILES = [
    "sample_data/sample_cloudtrail_logs.json",
    "sample_data/sample_malware_files",
    "sample_data/monitored_files",
    "src/si3_malware_protection/rules/malware_rules.yar",
    ".env.example",
]


def _check_package(import_name: str) -> bool:
    try:
        importlib.import_module(import_name)
        return True
    except ImportError:
        return False


def _check_python_version() -> tuple[bool, str]:
    major, minor = sys.version_info[:2]
    ok = (major, minor) >= (3, 10)
    return ok, f"{major}.{minor}"


def run() -> dict:
    print(f"\n{Fore.CYAN}{'='*60}")
    print(f"  [SI-6] Security Function Verification — Health Check")
    print(f"{'='*60}{Style.RESET_ALL}")

    findings = []
    checks = {}

    # Python version
    py_ok, py_ver = _check_python_version()
    checks["python_version"] = py_ok
    color = Fore.GREEN if py_ok else Fore.YELLOW
    print(f"  {color}[{'OK' if py_ok else 'WARN'}] Python {py_ver} "
          f"({'compatible' if py_ok else 'recommend 3.10+'}){Style.RESET_ALL}")
    if not py_ok:
        findings.append({"severity": "LOW", "type": "CONFIG", "detail": f"Python {py_ver} — recommend 3.10+"})

    # Required packages
    print(f"\n  Required packages:")
    all_required_ok = True
    for import_name, pip_name in REQUIRED_PACKAGES:
        ok = _check_package(import_name)
        checks[pip_name] = ok
        color = Fore.GREEN if ok else Fore.RED
        status = "INSTALLED" if ok else "MISSING"
        print(f"    {color}[{status}] {pip_name}{Style.RESET_ALL}")
        if not ok:
            all_required_ok = False
            findings.append({
                "severity": "HIGH",
                "type": "MISSING_DEPENDENCY",
                "detail": f"Required package not installed: {pip_name} (pip install {pip_name})",
            })

    # Optional packages
    print(f"\n  Optional packages:")
    for import_name, pip_name in OPTIONAL_PACKAGES:
        ok = _check_package(import_name)
        checks[pip_name] = ok
        color = Fore.GREEN if ok else Fore.YELLOW
        status = "INSTALLED" if ok else "NOT INSTALLED"
        print(f"    {color}[{status}] {pip_name}{Style.RESET_ALL}")

    # Required files / directories
    print(f"\n  Project files:")
    for rel_path in REQUIRED_FILES:
        exists = Path(rel_path).exists()
        checks[rel_path] = exists
        color = Fore.GREEN if exists else Fore.RED
        status = "FOUND" if exists else "MISSING"
        print(f"    {color}[{status}] {rel_path}{Style.RESET_ALL}")
        if not exists:
            findings.append({
                "severity": "MEDIUM",
                "type": "MISSING_FILE",
                "detail": f"Expected file/dir not found: {rel_path}",
            })

    # .env presence
    env_exists = Path(".env").exists()
    color = Fore.GREEN if env_exists else Fore.YELLOW
    status = "CONFIGURED" if env_exists else "NOT FOUND (copy .env.example → .env)"
    print(f"\n  {color}[ENV] .env file: {status}{Style.RESET_ALL}")
    if not env_exists:
        findings.append({"severity": "LOW", "type": "CONFIG", "detail": "No .env file — copy .env.example to .env"})

    overall_ok = all_required_ok and len([f for f in findings if f["severity"] == "HIGH"]) == 0
    status = "PASS" if overall_ok else "FAIL"

    print(f"\n  Overall health: {Fore.GREEN if overall_ok else Fore.RED}[{status}]{Style.RESET_ALL}")

    return {
        "control": "SI-6",
        "name": "Security Function Verification",
        "status": status,
        "findings": findings,
        "summary": (
            "All security components verified and operational."
            if overall_ok
            else f"{len(findings)} health issue(s) detected. Run: pip install -r requirements.txt"
        ),
        "raw": checks,
    }
