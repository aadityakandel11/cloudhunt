#!/usr/bin/env python3
"""
detect_cloudtrail.py

CloudHunt detection: reads CloudTrail logs and flags suspicious API activity
(reconnaissance + privilege escalation) grouped by user.

Cloud equivalent of the SentryLog identity detections. There the fields were
event_type + actor; here they are eventName + userIdentity.

Usage:
    python3 detect_cloudtrail.py logs/
"""

import sys
import gzip
import json
import glob
import os
from collections import defaultdict

# Suspicious API calls, grouped by attacker goal, mapped to MITRE ATT&CK.
SUSPICIOUS = {
    # Reconnaissance / discovery -- attacker mapping the account (T1087)
    "ListUsers": ("Account Discovery", "T1087"),
    "ListRoles": ("Account Discovery", "T1087"),
    "GetAccountAuthorizationDetails": ("Permissions Discovery", "T1087"),
    "ListBuckets": ("Cloud Storage Discovery", "T1580"),
    # Privilege escalation / persistence -- attacker gaining power (T1098)
    "AttachUserPolicy": ("Privilege Escalation", "T1098"),
    "CreateUser": ("Persistence - New Account", "T1136"),
    "CreateAccessKey": ("Persistence - New Credentials", "T1098"),
}


def get_actor(event):
    """CloudTrail's userIdentity varies by credential type. Fall through the
    common fields so we always name the actor instead of 'unknown':
      - IAM user  -> userName
      - Root      -> type 'Root'
      - Role/SSO  -> arn (contains the role/session name)
    """
    identity = event.get("userIdentity", {})
    if identity.get("userName"):
        return identity["userName"]
    if identity.get("type") == "Root":
        return "ROOT ACCOUNT"
    if identity.get("arn"):
        return identity["arn"].split("/")[-1]  # last part of the ARN
    return identity.get("type", "unknown")


def load_events(folder):
    """Read every CloudTrail .json.gz (and .json) file in the folder and yield
    each event. CloudTrail stores events inside a top-level 'Records' list."""
    events = []
    paths = glob.glob(os.path.join(folder, "*.json.gz")) + \
            glob.glob(os.path.join(folder, "*.json"))
    seen_files = set()
    for path in paths:
        # avoid reading both the .gz and its unzipped twin
        base = path[:-3] if path.endswith(".gz") else path
        if base in seen_files:
            continue
        seen_files.add(base)
        try:
            if path.endswith(".gz"):
                with gzip.open(path, "rt") as f:
                    data = json.load(f)
            else:
                with open(path) as f:
                    data = json.load(f)
            events.extend(data.get("Records", []))
        except Exception as e:
            print(f"  (skipped {os.path.basename(path)}: {e})")
    return events

def detect_root_usage(events):
    """High-fidelity detection: ANY use of the root account is suspicious.
    Root should never be used for routine operations (CIS AWS Benchmark 1.7).
    This fires regardless of what action root took."""
    root_events = []
    for e in events:
        if e.get("userIdentity", {}).get("type") == "Root":
            root_events.append((e.get("eventTime"), e.get("eventName")))
    return root_events

def main():
    folder = sys.argv[1] if len(sys.argv) > 1 else "logs"
    events = load_events(folder)

    # group suspicious events per user
    findings = defaultdict(list)
    for e in events:
        name = e.get("eventName")
        if name in SUSPICIOUS:
            user = get_actor(e)
            category, technique = SUSPICIOUS[name]
            findings[user].append((e.get("eventTime"), name, category, technique))

    print(f"Scanned {len(events)} CloudTrail events from '{folder}'.\n")

    if not findings:
        print("No suspicious activity detected.")
        return

    for user, hits in findings.items():
        print(f"ALERT: user '{user}' -- {len(hits)} suspicious action(s):")
        for when, name, category, technique in sorted(hits):
            print(f"    {when}  {name:<32} {category} ({technique})")
        print()

# --- Detection 2: root account usage (CIS 1.7) ---
    root_hits = detect_root_usage(events)
    if root_hits:
        print(f"CRITICAL: root account used {len(root_hits)} time(s) "
              f"-- root should never perform routine actions (CIS AWS 1.7):")
        for when, name in sorted(root_hits):
            print(f"    {when}  {name}")
        print()

if __name__ == "__main__":
    main()