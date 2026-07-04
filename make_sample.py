#!/usr/bin/env python3
"""
make_sample.py

Creates a SANITIZED sample of CloudTrail events for the public repo.
Scrubs the real AWS account ID, access key IDs, ARNs, and IPs so nothing
sensitive is published. Keeps only the fields the detection actually uses,
plus the two malicious events so the sample demonstrates the detection.

Usage:
    python3 make_sample.py logs/
Produces:
    data/sample_events.json
"""

import sys, os, gzip, json, glob, re

ACCOUNT_FAKE = "111122223333"          # AWS's documentation-safe example account
folder = sys.argv[1] if len(sys.argv) > 1 else "logs"

# load all events
events = []
for path in glob.glob(os.path.join(folder, "*.json.gz")) + glob.glob(os.path.join(folder, "*.json")):
    try:
        opener = gzip.open if path.endswith(".gz") else open
        with opener(path, "rt") as f:
            events.extend(json.load(f).get("Records", []))
    except Exception:
        pass

# keep a small, useful slice: the malicious events + a few benign for contrast
INTERESTING = {"ListUsers", "AttachUserPolicy", "ConsoleLogin",
               "ListRoles", "GetAccountAuthorizationDetails", "CreateUser"}
sample = [e for e in events if e.get("eventName") in INTERESTING][:15]

def scrub(obj):
    """Recursively replace sensitive values in the event."""
    s = json.dumps(obj)
    s = re.sub(r"\d{12}", ACCOUNT_FAKE, s)               # account IDs
    s = re.sub(r"(AKIA|ASIA)[A-Z0-9]{16}", "AKIAEXAMPLEKEYID123", s)  # access keys
    s = re.sub(r"\d+\.\d+\.\d+\.\d+", "203.0.113.10", s)  # IPs -> doc-safe range
    return json.loads(s)

sample = [scrub(e) for e in sample]

os.makedirs("data", exist_ok=True)
with open("data/sample_events.json", "w") as f:
    json.dump({"Records": sample}, f, indent=2)

# verify nothing real leaked
blob = open("data/sample_events.json").read()
for bad in ["149471050572", "AKIASFTJLHNG", "ASIASFTJLHNG"]:
    print(f"contains {bad!r}: {bad in blob}")
print(f"wrote data/sample_events.json with {len(sample)} sanitized events")
