import ipaddress
from datetime import datetime
from colorama import Fore, Style, init

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

init(autoreset=True)

# giving numeric IDs to event names so sklearn can work with them
# high-risk actions (DeleteTrail, CreateUser etc) get IDs in the 50s range
# so the model has a better chance of separating them from normal read ops
EVENT_NAME_MAP = {
    "DescribeInstances": 1, "ListBuckets": 2, "GetObject": 3,
    "PutObject": 4, "DescribeSecurityGroups": 5, "CreateSnapshot": 6,
    "DescribeVpcs": 7, "ListRoles": 8, "GetCallerIdentity": 9,
    "DescribeSubnets": 10, "ListPolicies": 11, "GetBucketPolicy": 12,
    "DeleteTrail": 50, "CreateUser": 51, "GetSecretValue": 52,
    "PutUserPolicy": 53, "RunInstances": 54,
}

# TODO: add more event types as needed, especially data-plane events

USER_TYPE_MAP = {"IAMUser": 1, "AssumedRole": 2, "Root": 3, "AWSService": 4}


def _ip_to_int(ip: str) -> int:
    # not a perfect feature but helps the model distinguish internal vs external traffic
    # internal RFC-1918 ranges all return 1 (low risk)
    # external IPs get 100 + last_octet to spread them out a bit
    # NB: use ipaddress rather than string prefixes — only 172.16-172.31 is
    # private, so a "172." prefix test wrongly scores public 172.x as internal.
    try:
        if ipaddress.ip_address(ip).is_private:
            return 1
    except ValueError:
        return 200

    try:
        last_octet = int(ip.split(".")[-1])
        return 100 + last_octet
    except (ValueError, IndexError):
        return 200


def extract_features(records: list) -> np.ndarray:
    feature_matrix = []

    for record in records:
        event_name = record.get("eventName", "Unknown")
        event_id = EVENT_NAME_MAP.get(event_name, 99)

        event_time = record.get("eventTime", "2026-01-01T12:00:00Z")
        try:
            hour = datetime.fromisoformat(event_time.replace("Z", "+00:00")).hour
        except (ValueError, AttributeError):
            hour = 12

        has_error = 1 if record.get("errorCode") else 0

        source_ip = record.get("sourceIPAddress", "0.0.0.0")
        ip_score = _ip_to_int(source_ip)

        user_type = record.get("userIdentity", {}).get("type", "Unknown")
        user_type_id = USER_TYPE_MAP.get(user_type, 0)

        # Size of requestParameters as a proxy for request complexity
        req_params = record.get("requestParameters")
        req_size = len(str(req_params)) if req_params else 0

        feature_matrix.append([event_id, hour, has_error, ip_score, user_type_id, req_size])

    return np.array(feature_matrix, dtype=float)


def detect_anomalies(records: list, contamination: float = 0.12) -> list:
    if not records:
        return []

    features = extract_features(records)
    scaler = StandardScaler()
    features_scaled = scaler.fit_transform(features)

    model = IsolationForest(
        n_estimators=200,
        contamination=contamination,
        random_state=42,
    )
    predictions = model.fit_predict(features_scaled)
    scores = model.decision_function(features_scaled)

    anomalies = []
    for i, (pred, score) in enumerate(zip(predictions, scores)):
        if pred == -1:  # Isolation Forest labels outliers as -1
            record = records[i]
            anomalies.append({
                "event_name": record.get("eventName"),
                "event_time": record.get("eventTime"),
                "source_ip": record.get("sourceIPAddress"),
                "user": record.get("userIdentity", {}).get("userName",
                        record.get("userIdentity", {}).get("type", "Unknown")),
                "error_code": record.get("errorCode"),
                "anomaly_score": round(float(score), 4),
                "index": i,
            })

    anomalies.sort(key=lambda x: x["anomaly_score"])
    return anomalies


def run(records: list = None) -> dict:
    from src.si4_system_monitoring.cloudtrail_collector import load_logs

    print(f"\n{Fore.CYAN}{'='*60}")
    print(f"  [SI-4] System Monitoring — ML Anomaly Detection")
    print(f"{'='*60}{Style.RESET_ALL}")

    if records is None:
        try:
            records = load_logs()
        except FileNotFoundError as e:
            print(f"  {Fore.RED}[ERROR] {e}{Style.RESET_ALL}")
            return {"control": "SI-4", "status": "ERROR", "findings": [], "summary": str(e)}

    print(f"  Loaded {len(records)} CloudTrail events")
    print(f"  Training Isolation Forest model (contamination=12%)...")

    anomalies = detect_anomalies(records)

    findings = []
    if not anomalies:
        print(f"  {Fore.GREEN}[PASS] No anomalous events detected{Style.RESET_ALL}")
    else:
        print(f"  {Fore.RED}[!] {len(anomalies)} anomalous event(s) detected:{Style.RESET_ALL}")
        for a in anomalies:
            risk = "CRITICAL" if a["anomaly_score"] < -0.1 else "HIGH"
            color = Fore.RED if risk == "CRITICAL" else Fore.LIGHTRED_EX
            print(f"  {color}[{risk}] {a['event_name']} | "
                  f"IP: {a['source_ip']} | "
                  f"Time: {a['event_time'][:19]} | "
                  f"User: {a['user']}{Style.RESET_ALL}")
            findings.append({
                "severity": risk,
                "type": "ML_ANOMALY",
                "detail": (f"Anomalous: {a['event_name']} from {a['source_ip']} "
                           f"at {a['event_time'][:19]} (score={a['anomaly_score']})"),
            })

    status = "FAIL" if anomalies else "PASS"
    summary = (f"{len(anomalies)} anomalous event(s) out of {len(records)} "
               f"CloudTrail records analyzed.")

    return {
        "control": "SI-4",
        "name": "Information System Monitoring",
        "status": status,
        "findings": findings,
        "summary": summary,
        "raw": {"total_events": len(records), "anomalies": anomalies},
    }
