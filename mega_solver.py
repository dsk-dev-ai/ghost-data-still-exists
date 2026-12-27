#!/usr/bin/env python3
import csv
import json
import os
import re
from collections import defaultdict

DATA_DIR = "/home/dsk/Projects/Orchestrate/dataset"
REPO_ROOT = "/home/dsk/Projects/Orchestrate"

# Load all
data = {}
for f in os.listdir(DATA_DIR):
    if f.endswith(".csv"):
        key = f.replace(".csv", "")
        with open(os.path.join(DATA_DIR, f), encoding="utf-8") as fh:
            data[key] = list(csv.DictReader(fh))

# Identity
email_to_user = {r["email"].lower(): r for r in data["user_identities"]}
user_to_identity = {r["user_id"]: r for r in data["user_identities"]}
hist_email_to_user = {}
for a in data["user_audit_log"]:
    for field in ["old_value", "new_value"]:
        v = str(a.get(field, "")).lower().strip()
        if "@" in v and v not in ["", "n/a", "none", "null"]:
            hist_email_to_user[v] = a["user_id"]

user_all_emails = defaultdict(set)
for email, u in email_to_user.items():
    user_all_emails[u["user_id"]].add(email)
for email, uid in hist_email_to_user.items():
    user_all_emails[uid].add(email)
    if uid in user_to_identity:
        user_all_emails[uid].add(user_to_identity[uid]["email"].lower())

evidence_manifest = {r["file_id"]: r for r in data["evidence_files"]}

# Load evidence
evidence_cache = {}
for ef_id, ef in evidence_manifest.items():
    fpath = os.path.join(DATA_DIR, ef["file_path"])
    if not os.path.exists(fpath):
        continue
    try:
        if fpath.endswith(".json"):
            with open(fpath, encoding="utf-8") as f:
                evidence_cache[ef_id] = ("json", json.load(f))
        elif fpath.endswith(".sql"):
            with open(fpath, encoding="utf-8") as f:
                evidence_cache[ef_id] = ("sql", f.read())
        elif fpath.endswith(".log"):
            with open(fpath, encoding="utf-8") as f:
                evidence_cache[ef_id] = ("log", f.read())
        elif fpath.endswith(".txt"):
            with open(fpath, encoding="utf-8") as f:
                evidence_cache[ef_id] = ("txt", f.read())
        else:
            evidence_cache[ef_id] = ("other", None)
    except:
        pass


def get_evidence_up_to(audit_at):
    res = []
    for ef_id, ef in evidence_manifest.items():
        if ef["captured_at"] <= audit_at:
            res.append(ef_id)
    res_sorted = sorted(res, key=lambda x: evidence_manifest[x]["captured_at"])
    return res_sorted


def is_deletion_request(text):
    t = text.lower()
    del_ind = [
        "delete",
        "deletion",
        "erase",
        "erased",
        "permanent deletion",
        "close my account",
        "remove my account",
        "exclusão",
        "eliminación",
        "supprimer",
        "完全な削除",
        "영구 삭제",
        "処分",
    ]
    if any(d in t for d in del_ind):
        if any(x in t for x in ["data portab", "right of access"]) and not any(
            d in t
            for d in [
                "delete",
                "deletion",
                "erase",
                "close my account",
                "permanent deletion",
            ]
        ):
            return False
        return True
    if re.search(r"\bdelet", t) and not re.search(r"access|export|correct|update", t):
        return True
    return False
