#!/usr/bin/env python3
import csv
import json
import os
from collections import defaultdict

DATA_DIR = "/home/dsk/Projects/Orchestrate/dataset"
REPO_ROOT = "/home/dsk/Projects/Orchestrate"


# Load all
def load_csv(name):
    path = os.path.join(DATA_DIR, name)
    with open(path, encoding="utf-8") as f:
        return list(csv.DictReader(f))


requests = load_csv("deletion_requests.csv")
identities = load_csv("user_identities.csv")
audit_log = load_csv("user_audit_log.csv")
system_activity = load_csv("system_activity.csv")
evidence_manifest = load_csv("evidence_files.csv")
deletion_rules = load_csv("deletion_rules.csv")

# Build mappings
email_to_user = {}
user_to_identity = {}
for r in identities:
    email_to_user[r["email"].lower()] = r
    user_to_identity[r["user_id"]] = r

# Historical emails
hist_email_to_user = {}
for a in audit_log:
    for f in ["old_value", "new_value"]:
        v = str(a.get(f, "")).lower().strip()
        if "@" in v and v not in ["", "n/a", "none", "null"]:
            hist_email_to_user[v] = a["user_id"]

# All emails per user
user_all_emails = defaultdict(set)
for email, u in email_to_user.items():
    user_all_emails[u["user_id"]].add(email)
for email, uid in hist_email_to_user.items():
    user_all_emails[uid].add(email)

# Manifest
ev_manifest = {r["file_id"]: r for r in evidence_manifest}

# Cache evidence
ev_cache = {}
for ef_id, ef in ev_manifest.items():
    fpath = os.path.join(DATA_DIR, ef["file_path"])
    if not os.path.exists(fpath):
        continue
    try:
        ext = os.path.splitext(fpath)[1].lower()
        if ext == ".json":
            with open(fpath, encoding="utf-8") as f:
                ev_cache[ef_id] = json.load(f)
        elif ext == ".sql" or ext in [".log", ".txt"]:
            with open(fpath, encoding="utf-8") as f:
                ev_cache[ef_id] = f.read()
        else:
            ev_cache[ef_id] = None
    except Exception:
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
        # check for non-deletion
        if any(
            x in t
            for x in [
                "right of access",
                "data portability",
                "rectify",
                "correction",
                "correct my",
            ]
        ) and not any(d in t for d in ["close my account", "permanent deletion"]):
            # be careful
            pass  # still might be deletion context
        return True
    return False


def user_related_any(obj, user_id, user_emails):
    if obj is None:
        return False
    s = str(obj).lower()
    if user_id and user_id.lower() in s:
        return True
    for ue in user_emails:
        if ue and len(ue) > 3 and ue in s:
            return True
    return False


def find_resources_for_user(obj, user_id, user_emails):
    results = []

    def walk(o, path=""):
        if isinstance(o, dict):
            s = json.dumps(o)
            if user_related_any(s, user_id, user_emails):
                # try to extract resource info
                res = (
                    o.get("resource_id")
                    or o.get("account_id")
                    or o.get("id")
                    or o.get("search_id")
                    or o.get("export_id")
                    or o.get("backup_id")
                    or o.get("analytics_id")
                    or o.get("support_id")
                    or o.get("audit_id")
                    or o.get("flow_id")
                    or o.get("data_flow_id")
                )
                if res:
                    # determine system
                    sys_id = (
                        o.get("system_id")
                        or o.get("service")
                        or o.get("data_store")
                        or ""
                    )
                    ds = str(o.get("data_store", "")).lower()
                    if (
                        "account" in ds
                        or "profile" in str(o).lower()
                        and "account_service" in str(o)
                    ):
                        results.append(("account_service", res))
                    elif "search" in ds or "index" in str(o).lower():
                        results.append(("search_service", res))
                    elif "support" in ds:
                        results.append(("support_platform", res))
                    elif "export" in ds:
                        results.append(("export_service", res))
                    elif "backup" in ds:
                        results.append(("backup_service", res))
                    elif "analytics" in ds:
                        results.append(("analytics_platform", res))
                    elif "integration" in ds or "flow" in ds:
                        results.append(("integration_service", res))
                    elif "security" in ds or "audit" in str(res).lower():
                        results.append(("security_service", res))
                    else:
                        results.append(("unknown", res))
            for k, v in o.items():
                walk(v, path + "." + k)
        elif isinstance(o, list):
            for i, item in enumerate(o):
                walk(item, path + f"[{i}]")

    walk(obj)
    # deduplicate
    seen = set()
    out = []
    for r in results:
        if r not in seen:
            out.append(r)
            seen.add(r)
    return out
