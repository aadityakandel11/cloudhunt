# CloudHunt — AWS Cloud Attack Detection Lab

Detection-as-code for AWS. A self-built lab that provisions cloud logging with
Terraform, emulates attacker behavior against the account, and detects it with
custom Python detections over CloudTrail — mapped to MITRE ATT&CK.

This is the cloud counterpart to [SentryLog](https://github.com/aadityakandel11/sentrylog),
my identity-detection project. Together they cover both halves of the kill chain:
**SentryLog** detects the identity compromise (initial access); **CloudHunt**
detects what an attacker does *after* they have valid cloud credentials
(post-exploitation).

---

## The problem

When an attacker gets valid AWS credentials — usually via a leaked access key or
phishing — they look like a legitimate API user. You can't tell *how* they got in
from CloudTrail alone. What CloudTrail *does* reveal is their **behavior**:
reconnaissance, privilege escalation, and data access. CloudHunt detects that
behavior.

## Architecture

```
Terraform  ──provisions──▶  CloudTrail  ──delivers logs──▶  S3 bucket
                                                                 │
                                          Python detections ◀────┘
                                                 │
                                          Alerts (mapped to ATT&CK)
```

Everything is **infrastructure-as-code** (Terraform), so the entire lab builds in
one command (`terraform apply`) and tears down cleanly in one (`terraform destroy`)
— no lingering cloud resources, no surprise cost.

## Scope: post-compromise detection

This lab assumes the attacker already has valid credentials and focuses on
detecting their in-account behavior. The `terraform-lab` / root credentials stand
in for compromised access. Initial access (phishing, key leakage) is an
identity-layer problem covered by SentryLog.

---

## Detections

| # | Detection | Strategy | What it catches | MITRE ATT&CK |
|---|-----------|----------|-----------------|--------------|
| 1 | Suspicious API activity | **Action-based** (matches specific `eventName`s) | IAM enumeration, privilege-escalation attempts, S3/discovery recon | T1087, T1098, T1580, T1136 |
| 2 | Root account usage | **Identity-based** (matches on `userIdentity.type == Root`) | Any use of the root account, which should never perform routine operations | CIS AWS Benchmark 1.7 |

The two detections use **different strategies on purpose**: Detection 1 asks
*"what action was taken?"*; Detection 2 asks *"who took it?"* (ignoring the
action entirely). Layering signature-based and identity-based logic is how real
detection teams build overlapping coverage.

## How attacks were emulated

Using the AWS CLI against my own account, standing in for an attacker with stolen
credentials:

- **Reconnaissance (T1087):** `aws iam list-users`, `list-roles`,
  `get-account-authorization-details` — mapping accounts and permissions.
- **Privilege escalation (T1098):** `aws iam attach-user-policy` — attempting to
  grant admin.

These generated real CloudTrail events, which the detections then flagged.

## Results

On the captured telemetry (140 events), the detections flagged:

- **1x `ListUsers`** — Account Discovery (T1087)
- **1x `AttachUserPolicy`** — Privilege Escalation (T1098)
- **80x root-account actions**, including `ConsoleLogin` and the
  `AttachUserPolicy` escalation above.

**A notable finding:** the privilege-escalation actions were performed by the
**root account**. Root usage for routine operations is a critical AWS
misconfiguration (CIS 1.7) and a high-fidelity detection signal in its own right —
which is exactly why Detection 2 exists.

---

## Two engineering problems I hit and fixed

Documenting these because debugging them *is* the detection-engineering work.

**1. The actor came back as `unknown`.**
My first version read `userIdentity.userName` to identify who performed each
action. It returned `unknown`. The cause: **CloudTrail's `userIdentity` schema
varies by credential type** — IAM users populate `userName`, but the root account
and assumed roles do not (they use `type`, `arn`, and `sessionContext`). I
hardened actor extraction to fall through `userName → type=Root → arn → type`, so
the detection always names the actor. This is a real gotcha in cloud detection:
a rule that only reads `userName` goes blind on roles, federated sessions, and
root.

**2. The root detection was too noisy to be usable.**
Flagging *every* root action surfaced 80 events — including console-UI background
noise like `GetAccountColor` and `ListManagedNotificationEvents` every 4 minutes.
Handed to a SOC analyst, this is alert fatigue. This is a known limitation in the
current version (see below) and the planned v2 fix is per-session deduplication
plus severity tiering (root doing `AttachUserPolicy` = critical; root doing
`DescribeRegions` = informational).

---

## Limitations (honest)

- **Small sample.** The action-based detection fired on 2 malicious events. This
  proves the logic works; it is not a statistically meaningful performance
  measurement.
- **No precision/recall yet.** Detection 1 is signature matching with no
  false-positive analysis. A production version would be measured against a
  larger labeled dataset.
- **Root-usage detection is noisy.** High recall, low precision — it flags all
  root activity without deduplication or severity tiering. Documented above; v2
  will dedup per session and rank by action risk.
- **Attacked as root, not as the compromised IAM user.** The cleaner emulation
  would run the attack sequence from `terraform-lab` (the stand-in stolen
  credential). Root was used mid-session while remediating an IAM issue; the
  detections correctly caught it, and it produced the useful root-usage finding.
- **No data-plane events.** Object-level S3 access (`s3 ls s3://bucket`) is not
  logged unless CloudTrail data events are enabled; only management events are
  captured here.

## What I'd build next (v2)

- Per-session dedup + severity tiering for the root detection.
- Precision/recall measurement against a larger labeled event set.
- Detection for `CreateUser` / `CreateAccessKey` (persistence, T1136/T1098).
- Convert detections to a portable format and/or wire alerts to CloudWatch.

---

## Repo structure

```
cloudhunt/
├── README.md
├── .gitignore
├── providers.tf              # Terraform: AWS + random providers
├── cloudtrail.tf             # Terraform: S3 bucket + policy + CloudTrail trail
├── detect_cloudtrail.py      # the two detections
└── data/
    └── sample_events.json     # small SANITIZED sample of CloudTrail events
```

> **Data handling:** raw CloudTrail logs and `terraform.tfstate` are **never
> committed** — they contain the real AWS account ID and access key IDs. Only a
> sanitized sample is included. See `.gitignore`.

## Running it

```bash
# 1. Build the lab
terraform init
terraform apply        # provisions CloudTrail -> S3

# 2. (Emulate attacks via AWS CLI — see "How attacks were emulated")

# 3. Pull logs locally, then run the detections
aws s3 cp s3://<your-bucket>/AWSLogs/ ./logs/ --recursive
python3 detect_cloudtrail.py logs/

# 4. Tear everything down
terraform destroy
```

## MITRE ATT&CK coverage

- **T1087** — Account Discovery (`ListUsers`, `ListRoles`, `GetAccountAuthorizationDetails`)
- **T1098** — Account Manipulation / Privilege Escalation (`AttachUserPolicy`, `CreateAccessKey`)
- **T1136** — Create Account / Persistence (`CreateUser`)
- **T1580** — Cloud Infrastructure Discovery (`ListBuckets`)
- **CIS AWS Benchmark 1.7** — root account should not be used for routine operations
