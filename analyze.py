#!/usr/bin/env python3
import csv
import os

DATA_DIR = "/home/dsk/Projects/Orchestrate/dataset"
REPO_ROOT = "/home/dsk/Projects/Orchestrate"


# Load all data
def load_all():
    data = {}
    for f in os.listdir(DATA_DIR):
        if f.endswith(".csv"):
            key = f.replace(".csv", "")
            with open(os.path.join(DATA_DIR, f), encoding="utf-8") as fh:
                data[key] = list(csv.DictReader(fh))
    return data


data = load_all()

# Build maps
email_to_user = {r["email"].lower(): r for r in data["user_identities"]}
user_to_identity = {r["user_id"]: r for r in data["user_identities"]}
hist_email_to_user = {}
for a in data["user_audit_log"]:
    for field in ["old_value", "new_value"]:
        v = a[field].lower().strip()
        if "@" in v and v not in ["n/a", "none"]:
            hist_email_to_user[v] = a["user_id"]

evidence_manifest = {r["file_id"]: r for r in data["evidence_files"]}


# Helper to find all evidence up to audit time
def get_evidence_up_to(audit_at):
    res = []
    for fid, e in evidence_manifest.items():
        if e["captured_at"] <= audit_at:
            res.append((fid, e))
    return sorted(res, key=lambda x: x[1]["captured_at"])


# For a specific case, trace everything
# Look up case_09 again more closely
req = [r for r in data["deletion_requests"] if r["case_id"] == "case_09"][0]
print(req)
