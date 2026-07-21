import gzip
import json
import os
from pathlib import Path
from colorama import Fore, Style, init

init(autoreset=True)

DEFAULT_LOG_PATH = "./sample_data/sample_cloudtrail_logs.json"
MAX_OBJECTS = 50  # cap how many S3 objects are loaded per run


def load_logs(log_path: str = None) -> list:
    if log_path is None:
        log_path = os.getenv("CLOUDTRAIL_LOGS_PATH", DEFAULT_LOG_PATH)

    path = Path(log_path)
    if not path.exists():
        raise FileNotFoundError(f"CloudTrail log file not found: {log_path}")

    with open(path, encoding="utf-8") as f:
        data = json.load(f)

    return data.get("Records", [])


def load_from_s3(bucket: str = None, prefix: str = "AWSLogs/", region: str = None) -> list:
    """Loads the most-recent CloudTrail .json.gz log files from S3 (Phase 2)."""
    import boto3

    if bucket is None:
        bucket = os.getenv("S3_BUCKET_NAME", "")
    if region is None:
        region = os.getenv("AWS_REGION", "us-east-1")

    if not bucket:
        raise ValueError("S3_BUCKET_NAME is not set in .env")

    s3 = boto3.client("s3", region_name=region)
    paginator = s3.get_paginator("list_objects_v2")

    # Collect eligible objects
    objects = []
    for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            key = obj["Key"]
            if key.endswith(".json.gz") or key.endswith(".json"):
                objects.append((obj["LastModified"], key))

    if not objects:
        print(f"  {Fore.YELLOW}[WARN] No CloudTrail log files found in "
              f"s3://{bucket}/{prefix}{Style.RESET_ALL}")
        return []

    # Sort newest-first, take up to MAX_OBJECTS
    objects.sort(key=lambda x: x[0], reverse=True)
    objects = objects[:MAX_OBJECTS]

    print(f"  Loading {len(objects)} CloudTrail log file(s) from "
          f"s3://{bucket}/{prefix}")

    records = []
    for _, key in objects:
        try:
            resp = s3.get_object(Bucket=bucket, Key=key)
            body = resp["Body"].read()
            if key.endswith(".gz"):
                body = gzip.decompress(body)
            data = json.loads(body)
            records.extend(data.get("Records", []))
        except Exception as exc:
            print(f"  {Fore.YELLOW}[WARN] Skipping {key}: {exc}{Style.RESET_ALL}")

    return records
