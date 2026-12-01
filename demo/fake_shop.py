"""Simulates the login service of an online shop that reports to AuditTrail.

It plays three scenes:
  1. normal traffic: several users log in successfully, one mistypes once
  2. brute force:    an attacker tries many passwords for one account
  3. break-in:       after the failures the attacker succeeds

Usage (PowerShell):
    $env:AUDITTRAIL_API_KEY = "<api key of the application>"
    python demo/fake_shop.py
    python demo/fake_shop.py --dry-run      # only print the events

The API key is read from the environment, never from code or arguments.
Only the Python standard library is used.
"""
import argparse
import json
import os
import random
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone

DEFAULT_URL = ("https://audittrail-api.mangomeadow-2e24fe1d.germanywestcentral"
               ".azurecontainerapps.io/v1/ingest")
SOURCE_ID = "auth-service"
USERS = ["alice", "bob", "carla", "deniz", "emil"]


def login_event(user: str, success: bool, ip: str, run: str) -> dict:
    return {
        "event_id": f"shop-{run}-{uuid.uuid4().hex[:12]}",
        "source_id": SOURCE_ID,
        "action": "user.login",
        "outcome": "success" if success else "failure",
        "actor": {"type": "user", "id": user},
        "targets": [],
        "occurred_at": datetime.now(timezone.utc).isoformat(),
        "metadata": {"ip": ip, "client": "fake-shop-demo"},
    }


def send(event: dict, url: str, key: str, dry_run: bool) -> str:
    if dry_run:
        return "dry-run"
    body = json.dumps(event).encode()
    for attempt in range(3):
        request = urllib.request.Request(
            url, data=body, method="POST",
            headers={"Content-Type": "application/json", "X-API-Key": key})
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return str(response.status)
        except urllib.error.HTTPError as error:
            if error.code != 503:          # 401/409/422: retrying will not help
                return f"{error.code} {error.read().decode(errors='replace')[:120]}"
            time.sleep(2 * (attempt + 1))  # same event_id, so a retry is safe
        except urllib.error.URLError as error:
            return f"network error: {error.reason}"
    return "503 after 3 attempts"


def main() -> int:
    parser = argparse.ArgumentParser(description="Fake online shop for the AuditTrail demo")
    parser.add_argument("--url", default=os.getenv("AUDITTRAIL_URL", DEFAULT_URL))
    parser.add_argument("--target", default="alice", help="account the attacker goes after")
    parser.add_argument("--attempts", type=int, default=6, help="failed logins in the attack")
    parser.add_argument("--delay", type=float, default=0.5, help="seconds between events")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    key = os.getenv("AUDITTRAIL_API_KEY", "")
    if not key and not args.dry_run:
        print("Set AUDITTRAIL_API_KEY first (see the docstring).", file=sys.stderr)
        return 1

    run = datetime.now().strftime("%H%M%S")
    scenes = [
        ("Normal traffic", [(u, True, f"198.51.100.{10 + i}") for i, u in enumerate(USERS)]
         + [("bob", False, "198.51.100.11"), ("bob", True, "198.51.100.11")]),
        ("Brute force on " + args.target,
         [(args.target, False, "203.0.113.66") for _ in range(args.attempts)]),
        ("Attacker gets in", [(args.target, True, "203.0.113.66")]),
    ]

    for title, logins in scenes:
        print(f"\n== {title} ==")
        for user, success, ip in logins:
            event = login_event(user, success, ip, run)
            status = send(event, args.url, key, args.dry_run)
            print(f"  {event['outcome']:7} {user:6} from {ip:15} -> {status}")
            time.sleep(args.delay if not args.dry_run else 0)
        time.sleep(random.uniform(1, 2) if not args.dry_run else 0)

    print("\nDone. Open the dashboard (Refresh) and Azure Monitor > Alerts.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
