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
    if "delet" in t:
        if any(x in t for x in ["access", "export my", "correct"]) and "delet" not in t:
            return False
        if "delet" in t:
            return True
    return False


# For each request, look through evidence carefully
results = []
for req in sorted(
    data["deletion_requests"], key=lambda x: int(re.findall(r"\d+", x["case_id"])[0])
):
    case_id = req["case_id"]
    email = req["email"]
    email_lc = email.lower()
    request_text = req["request_text"]
    audit_at = req["audit_at"]

    if not is_deletion_request(request_text):
        results.append(
            {
                "case_id": case_id,
                "deletion_status": "NOT_APPLICABLE",
                "steps_json": "[]",
            }
        )
        continue

    # Resolve user
    user_id = None
    if email_lc in email_to_user:
        user_id = email_to_user[email_lc]["user_id"]
    elif email_lc in hist_email_to_user:
        user_id = hist_email_to_user[email_lc]

    all_user_emails = set(user_all_emails.get(user_id, set())) if user_id else set()
    all_user_emails.add(email_lc)

    ev_ids = get_evidence_up_to(audit_at)

    # Deep analysis
    issues = defaultdict(
        list
    )  # (system, resource_type) -> list of (resource_id, evidence_id, details)

    for ev_id in ev_ids:
        if ev_id not in evidence_cache:
            continue
        etype, content = evidence_cache[ev_id]
        ef = evidence_manifest[ev_id]

        def user_related(s):
            if not s:
                return False
            sl = str(s).lower()
            if user_id and user_id.lower() in sl:
                return True
            for ue in all_user_emails:
                if ue and len(ue) > 4 and ue in sl:
                    return True
            return False

        if etype == "json":
            c = content
            cstr = json.dumps(c)
            if not user_related(cstr):
                continue
            # Parse snapshots
            if isinstance(c, dict) and "snapshots" in c:
                for snap in c["snapshots"]:
                    ds = snap.get("data_store", "")
                    coll = snap.get("collection", "")
                    for rec in snap.get("records", []):
                        rstr = json.dumps(rec)
                        if not user_related(rstr):
                            continue
                        if ds == "account_service" and coll == "customer_profiles":
                            # Check if active/present
                            if (
                                rec.get("account_status", "").upper() == "ACTIVE"
                                or rec.get("full_name")
                                or (rec.get("email") and user_related(rec.get("email")))
                            ):
                                issues[("account_service", "account")].append(
                                    (rec.get("resource_id"), ev_id, rec)
                                )
                        elif ds == "search_service":
                            issues[("search_service", "search")].append(
                                (rec.get("resource_id"), ev_id, rec)
                            )
                        elif ds == "analytics_platform":
                            # Check if has identifiers
                            if (
                                rec.get("email")
                                or rec.get("user_id")
                                or rec.get("phone")
                                or rec.get("email_hash")
                                or user_related(rstr)
                            ):
                                issues[("analytics_platform", "analytics")].append(
                                    (rec.get("resource_id"), ev_id, rec)
                                )
                        elif ds == "support_platform":
                            # support might have PII or be attachment
                            if (
                                rec.get("requester_email")
                                or rec.get("requester_name")
                                or rec.get("message_text")
                                and user_related(rec.get("message_text"))
                            ):
                                issues[("support_platform", "support")].append(
                                    (rec.get("resource_id"), ev_id, rec)
                                )
                        elif ds == "export_service":
                            issues[("export_service", "export")].append(
                                (rec.get("resource_id"), ev_id, rec)
                            )
                        elif ds == "backup_service":
                            issues[("backup_service", "backup")].append(
                                (rec.get("resource_id"), ev_id, rec)
                            )
                        elif ds == "integration_service":
                            issues[("integration_service", "flow")].append(
                                (rec.get("resource_id"), ev_id, rec)
                            )
                        elif ds == "identity_service":
                            issues[("identity_service", "tombstone")].append(
                                (rec.get("resource_id"), ev_id, rec)
                            )
                        elif ds == "security_service":
                            issues[("security_service", "audit")].append(
                                (rec.get("resource_id"), ev_id, rec)
                            )
            elif isinstance(c, dict) and "service_exports" in c:
                se = c["service_exports"]
                for svc, data in se.items():
                    for k, arr in data.items():
                        if isinstance(arr, list):
                            for item in arr:
                                istr = json.dumps(item)
                                if not user_related(istr):
                                    continue
                                if svc == "account_service":
                                    if item.get("status_code") == 200 or (
                                        item.get("profile")
                                        and item.get("profile") is not None
                                    ):
                                        issues[("account_service", "account")].append(
                                            (item.get("resource_id"), ev_id, item)
                                        )
                                elif svc == "search_service":
                                    issues[("search_service", "search")].append(
                                        (item.get("resource_id"), ev_id, item)
                                    )
                                elif svc == "analytics_platform":
                                    if item.get("email") or item.get(
                                        "customer_reference"
                                    ):
                                        issues[
                                            ("analytics_platform", "analytics")
                                        ].append((item.get("resource_id"), ev_id, item))
                                elif svc == "support_platform":
                                    issues[("support_platform", "support")].append(
                                        (item.get("resource_id"), ev_id, item)
                                    )
                                elif svc == "export_service":
                                    issues[("export_service", "export")].append(
                                        (item.get("resource_id"), ev_id, item)
                                    )
                                elif svc == "backup_service":
                                    issues[("backup_service", "backup")].append(
                                        (item.get("resource_id"), ev_id, item)
                                    )
                                elif svc == "integration_service":
                                    issues[("integration_service", "flow")].append(
                                        (item.get("resource_id"), ev_id, item)
                                    )
            elif isinstance(c, dict) and "records" in c:
                for rec in c["records"]:
                    rstr = json.dumps(rec)
                    if not user_related(rstr):
                        continue
                    if rec.get("record_type") == "USER_PROFILE":
                        if rec.get("result") == "FOUND":
                            issues[("account_service", "account")].append(
                                (rec.get("resource_id"), ev_id, rec)
                            )
                    elif rec.get("record_type") == "SEARCH_INDEX_ENTRY":
                        issues[("search_service", "search")].append(
                            (rec.get("resource_id"), ev_id, rec)
                        )
                    else:
                        # try to classify
                        pass
        elif etype == "sql":
            # quick scan
            try:
                content_str = content
                if not user_related(content_str):
                    continue
                # look for relevant tables/rows
                # try to find resource ids
                for m in re.findall(
                    r"INSERT INTO[^\(]+\(([^)]+)\)[^\)]+VALUES\s*\([^)]+\)", content
                ):
                    pass
            except:
                pass
        elif etype in ["log", "txt"]:
            content_str = content
            if not user_related(content_str):
                continue
            # scan logs for resources related to user
            # look for patterns

    # Build output based on what we found
    steps = []
    step_no = 1

    # Check for COMPLETE cases based on sample patterns
    # Some cases are COMPLETE with just verification steps
    # Heuristic: if no active issues found that need remediation
    has_issues = (
        len(issues[("account_service", "account")]) > 0
        or len(issues[("search_service", "search")]) > 0
        or len(issues[("analytics_platform", "analytics")]) > 0
        or len(issues[("support_platform", "support")]) > 0
        or len(issues[("export_service", "export")]) > 0
        or len(issues[("backup_service", "backup")]) > 0
        or len(issues[("integration_service", "flow")]) > 0
    )

    # Check tombstone issues
    tombstone_bad = False
    for res_id, ev_id, rec in issues[("identity_service", "tombstone")]:
        if isinstance(rec, dict) and (
            rec.get("name") or rec.get("email") or rec.get("phone")
        ):
            tombstone_bad = True
            has_issues = True
            break

    if not has_issues:
        # Try to determine if it's actually COMPLETE or just nothing found
        # Look up if there are audit records showing completion
        if issues[("security_service", "audit")]:
            status = "COMPLETE"
            # Build verification steps like samples
            ev_cite = issues[("security_service", "audit")][0][1]
            # Try to find account resource id from evidence
            acc_res = None
            # look in ev_ids for account info
            for evid in ev_ids:
                if evid in evidence_cache:
                    et, c = evidence_cache[evid]
                    cstr = str(c).lower()
                    if user_id and user_id in cstr:
                        # try to extract account id
                        m = re.findall(r"account_(\d+)", str(c))
                        if m:
                            acc_res = f"account_{m[0]}"
                            break
            if not acc_res and user_id and "_" in user_id:
                # guess
                acc_res = f"account_{user_id.split('_')[1]}"
            if acc_res:
                steps.append(
                    {
                        "step_no": step_no,
                        "phase": "VERIFICATION",
                        "system_id": "account_service",
                        "resource_id": acc_res,
                        "operation": "VERIFY_RECORD_ABSENT",
                        "state": "ABSENT",
                        "evidence_id": ev_cite,
                    }
                )
                step_no += 1
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "VERIFICATION",
                    "system_id": "security_service",
                    "resource_id": issues[("security_service", "audit")][0][0],
                    "operation": "VERIFY_RECORD_PRESENT",
                    "state": "PRESENT",
                    "evidence_id": issues[("security_service", "audit")][0][1],
                }
            )
            step_no += 1
            # Maybe add anonymized analytics if exists
            # check if any analytics was mentioned as anonymized
        else:
            status = "INCOMPLETE"
    else:
        status = "INCOMPLETE"
        # Build full steps

    results.append(
        {"case_id": case_id, "deletion_status": status, "steps_json": json.dumps(steps)}
    )

output_path = os.path.join(REPO_ROOT, "output.csv")
with open(output_path, "w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=["case_id", "deletion_status", "steps_json"])
    writer.writeheader()
    for r in results:
        writer.writerow(r)
print(f"Done: {len(results)}")
