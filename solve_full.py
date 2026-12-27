#!/usr/bin/env python3
import csv
import json
import os
import re
from collections import defaultdict

DATA_DIR = "/home/dsk/Projects/Orchestrate/dataset"
REPO_ROOT = "/home/dsk/Projects/Orchestrate"


def load_csv(name):
    with open(os.path.join(DATA_DIR, name), encoding="utf-8") as f:
        return list(csv.DictReader(f))


requests = load_csv("deletion_requests.csv")
identities = load_csv("user_identities.csv")
audit_log = load_csv("user_audit_log.csv")
system_activity = load_csv("system_activity.csv")
evidence_manifest = load_csv("evidence_files.csv")
deletion_rules = load_csv("deletion_rules.csv")

email_to_user = {r["email"].lower(): r for r in identities}
user_to_identity = {r["user_id"]: r for r in identities}
hist_email_to_user = {}
for a in audit_log:
    for f in ["old_value", "new_value"]:
        v = str(a.get(f, "")).lower().strip()
        if "@" in v and v not in ["", "n/a", "none", "null", "-"]:
            hist_email_to_user[v] = a["user_id"]

user_all_emails = defaultdict(set)
for email, u in email_to_user.items():
    user_all_emails[u["user_id"]].add(email)
for email, uid in hist_email_to_user.items():
    user_all_emails[uid].add(email)
    if uid in user_to_identity:
        user_all_emails[uid].add(user_to_identity[uid]["email"].lower())

ev_manifest = {r["file_id"]: r for r in evidence_manifest}
ev_cache = {}
for ef_id, ef in ev_manifest.items():
    fpath = os.path.join(DATA_DIR, ef["file_path"])
    if not os.path.exists(fpath):
        continue
    try:
        ext = os.path.splitext(fpath)[1].lower()
        if ext == ".json":
            with open(fpath, encoding="utf-8") as f:
                ev_cache[ef_id] = ("json", json.load(f))
        elif ext == ".sql":
            with open(fpath, encoding="utf-8") as f:
                ev_cache[ef_id] = ("sql", f.read())
        elif ext in [".log", ".txt"]:
            with open(fpath, encoding="utf-8") as f:
                ev_cache[ef_id] = ("log", f.read())
        else:
            ev_cache[ef_id] = ("other", None)
    except:
        pass


def get_evs_up_to(audit_at):
    res = []
    for ef_id, ef in ev_manifest.items():
        if ef["captured_at"] <= audit_at:
            res.append(ef_id)
    return sorted(res, key=lambda x: ev_manifest[x]["captured_at"])


def is_deletion_request(text):
    t = text.lower()
    del_words = [
        "delete",
        "deletion",
        "erase",
        "erased",
        "suppression",
        "supprimer",
        "eliminación",
        "eliminar",
        "exclusão",
        "apagar",
        "削除",
        "영구 삭제",
        "지우",
        "close my account",
        "remove my account",
        "permanent deletion",
        "処分",
    ]
    if any(w in t for w in del_words):
        # exclude pure access/export requests
        if (
            any(x in t for x in ["right of access", "data portability"])
            and "delete" not in t
            and "deletion" not in t
            and "erase" not in t
            and "close" not in t
        ):
            return False
        return True
    # also catch variations
    if re.search(r"\bdelet(e|ion)", t):
        return True
    return False


def user_in_str(s, user_id, emails):
    if not s:
        return False
    sl = str(s).lower()
    if user_id and user_id.lower() in sl:
        return True
    for e in emails:
        if e and len(e) > 3 and e in sl:
            return True
    return False
