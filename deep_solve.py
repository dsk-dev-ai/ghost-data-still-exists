#!/usr/bin/env python3
import csv
import json
import os
import re
import sqlite3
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
        elif fpath.endswith(".csv"):
            with open(fpath, encoding="utf-8") as f:
                evidence_cache[ef_id] = ("csv", f.read())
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
            d in t for d in ["delete", "deletion", "erase", "close my account"]
        ):
            return False
        return True
    # Also catch generic cases
    if "delet" in t and not any(x in t for x in ["access", "export", "correct"]):
        return True
    return False


# Analyze evidence for a specific user
def analyze_user_case(req, user_id, all_user_emails):
    case_id = req["case_id"]
    audit_at = req["audit_at"]
    ev_ids = get_evidence_up_to(audit_at)

    findings = []
    # Track what we find
    account_found = False
    search_found = []
    analytics_found = []
    support_found = []
    export_found = []
    backup_found = []
    flow_found = []
    tombstone_found = []
    audit_records = []

    for ev_id in ev_ids:
        if ev_id not in evidence_cache:
            continue
        etype, content = evidence_cache[ev_id]
        content_str = str(content).lower()

        relates = False
        if user_id and user_id.lower() in content_str:
            relates = True
        for ue in all_user_emails:
            if ue and len(ue) > 3 and ue in content_str:
                relates = True
                break
        if not relates:
            continue

        # Parse based on type and file
        ef = evidence_manifest[ev_id]
        fpath = ef["file_path"]

        if etype == "sql":
            try:
                # Try to use sqlite
                conn = sqlite3.connect(":memory:")
                conn.executescript(content)
                cur = conn.cursor()
                # Check tables
                cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
                tables = [r[0] for r in cur.fetchall()]
                for t in tables:
                    try:
                        cur.execute(f"SELECT sql FROM sqlite_master WHERE name='{t}'")
                        schema = cur.fetchone()
                        # Get all rows
                        cur.execute(f"SELECT * FROM {t}")
                        rows = cur.fetchall()
                        colnames = [d[0] for d in cur.description]
                        for row in rows:
                            rowstr = str(row).lower()
                            # check if relates to user
                            is_rel = False
                            if user_id and user_id.lower() in rowstr:
                                is_rel = True
                            for ue in all_user_emails:
                                if ue and len(ue) > 3 and ue in rowstr:
                                    is_rel = True
                                    break
                            if not is_rel:
                                continue
                            rowd = dict(zip(colnames, row))
                            # Classify
                            t_low = t.lower()
                            if "customer_profiles_failover" in t_low or (
                                "customer_profiles" in t_low
                                and "account_service" in str(content).lower()
                            ):
                                if (
                                    rowd.get("account_status", "").upper() == "ACTIVE"
                                    or "active" in str(rowd).lower()
                                ):
                                    account_found = True
                                    findings.append(
                                        (
                                            "ACCOUNT",
                                            rowd.get("resource_id")
                                            or rowd.get("user_id"),
                                            rowd,
                                            ev_id,
                                        )
                                    )
                            elif "search" in t_low:
                                if (
                                    rowd.get("email")
                                    and any(
                                        ue in str(rowd.get("email", "")).lower()
                                        for ue in all_user_emails
                                    )
                                    or user_id
                                    and str(rowd).lower().find(user_id.lower()) >= 0
                                ):
                                    search_found.append(
                                        (rowd.get("resource_id"), rowd, ev_id)
                                    )
                            elif "analytics" in t_low:
                                analytics_found.append(
                                    (rowd.get("resource_id"), rowd, ev_id)
                                )
                            elif "support" in t_low:
                                support_found.append(
                                    (rowd.get("resource_id"), rowd, ev_id)
                                )
                            elif "export" in t_low:
                                export_found.append(
                                    (rowd.get("resource_id"), rowd, ev_id)
                                )
                            elif "backup" in t_low:
                                backup_found.append(
                                    (rowd.get("resource_id"), rowd, ev_id)
                                )
                            elif "connector" in t_low or "data_flow" in str(rowd):
                                flow_found.append(
                                    (rowd.get("resource_id"), rowd, ev_id)
                                )
                            elif "tombstone" in t_low or "deleted_customer" in t_low:
                                tombstone_found.append(
                                    (rowd.get("resource_id"), rowd, ev_id)
                                )
                            elif "audit" in t_low:
                                audit_records.append(
                                    (rowd.get("resource_id"), rowd, ev_id)
                                )
                    except:
                        pass
                conn.close()
            except:
                pass
        elif etype == "json":
            try:
                c = content

                def search_obj(obj, path=""):
                    if isinstance(obj, dict):
                        for k, v in obj.items():
                            search_obj(v, path + "." + k)
                    elif isinstance(obj, list):
                        for i, item in enumerate(obj):
                            search_obj(item, path + f"[{i}]")
                    else:
                        s = str(obj).lower()
                        if user_id and user_id.lower() in s:
                            # record context
                            pass
                        for ue in all_user_emails:
                            if ue and len(ue) > 3 and ue in s:
                                pass

                # More targeted search
                cstr = json.dumps(c).lower()
                if (
                    user_id
                    and user_id.lower() in cstr
                    or any((ue in cstr and len(ue) > 3) for ue in all_user_emails)
                ):
                    # parse structure
                    if "snapshots" in c:
                        for snap in c["snapshots"]:
                            ds = snap.get("data_store", "")
                            coll = snap.get("collection", "")
                            for rec in snap.get("records", []):
                                rstr = json.dumps(rec).lower()
                                rel = (user_id and user_id.lower() in rstr) or any(
                                    (ue in rstr and len(ue) > 3)
                                    for ue in all_user_emails
                                )
                                if not rel:
                                    continue
                                if (
                                    ds == "account_service"
                                    and coll == "customer_profiles"
                                ):
                                    if rec.get(
                                        "account_status", ""
                                    ).upper() == "ACTIVE" or (
                                        rec.get("full_name") or rec.get("email")
                                    ):
                                        account_found = True
                                        findings.append(
                                            (
                                                "ACCOUNT_JSON",
                                                rec.get("resource_id"),
                                                rec,
                                                ev_id,
                                            )
                                        )
                                elif ds == "search_service":
                                    search_found.append(
                                        (rec.get("resource_id"), rec, ev_id)
                                    )
                                elif ds == "analytics_platform":
                                    analytics_found.append(
                                        (rec.get("resource_id"), rec, ev_id)
                                    )
                                elif ds == "support_platform":
                                    support_found.append(
                                        (rec.get("resource_id"), rec, ev_id)
                                    )
                                elif ds == "export_service":
                                    export_found.append(
                                        (rec.get("resource_id"), rec, ev_id)
                                    )
                                elif ds == "backup_service":
                                    backup_found.append(
                                        (rec.get("resource_id"), rec, ev_id)
                                    )
                                elif ds == "integration_service":
                                    flow_found.append(
                                        (rec.get("resource_id"), rec, ev_id)
                                    )
                                elif ds == "identity_service":
                                    tombstone_found.append(
                                        (rec.get("resource_id"), rec, ev_id)
                                    )
                                elif ds == "security_service":
                                    audit_records.append(
                                        (rec.get("resource_id"), rec, ev_id)
                                    )
                    elif "service_exports" in c:
                        se = c["service_exports"]
                        for svc, data in se.items():
                            for k, arr in data.items():
                                if isinstance(arr, list):
                                    for item in arr:
                                        istr = json.dumps(item).lower()
                                        rel = (
                                            user_id and user_id.lower() in istr
                                        ) or any(
                                            (ue in istr and len(ue) > 3)
                                            for ue in all_user_emails
                                        )
                                        if not rel:
                                            continue
                                        if svc == "account_service":
                                            if item.get(
                                                "status_code"
                                            ) == 200 and item.get("profile"):
                                                account_found = True
                                                findings.append(
                                                    (
                                                        "ACCOUNT_EXPORT",
                                                        item.get("resource_id"),
                                                        item,
                                                        ev_id,
                                                    )
                                                )
                                        elif svc == "search_service":
                                            search_found.append(
                                                (item.get("resource_id"), item, ev_id)
                                            )
                                        elif svc == "analytics_platform":
                                            analytics_found.append(
                                                (item.get("resource_id"), item, ev_id)
                                            )
                                        elif svc == "support_platform":
                                            support_found.append(
                                                (item.get("resource_id"), item, ev_id)
                                            )
                                        elif svc == "export_service":
                                            export_found.append(
                                                (item.get("resource_id"), item, ev_id)
                                            )
                                        elif svc == "backup_service":
                                            backup_found.append(
                                                (item.get("resource_id"), item, ev_id)
                                            )
                                        elif svc == "integration_service":
                                            flow_found.append(
                                                (item.get("resource_id"), item, ev_id)
                                            )
                    elif "records" in c and isinstance(c["records"], list):
                        for rec in c["records"]:
                            rstr = json.dumps(rec).lower()
                            rel = (user_id and user_id.lower() in rstr) or any(
                                (ue in rstr and len(ue) > 3) for ue in all_user_emails
                            )
                            if not rel:
                                continue
                            if (
                                rec.get("record_type") == "USER_PROFILE"
                                and rec.get("result") == "FOUND"
                            ):
                                account_found = True
                                findings.append(
                                    (
                                        "ACCOUNT_RECORD",
                                        rec.get("resource_id"),
                                        rec,
                                        ev_id,
                                    )
                                )
                            elif rec.get("record_type") == "SEARCH_INDEX_ENTRY":
                                search_found.append(
                                    (rec.get("resource_id"), rec, ev_id)
                                )
                            elif "analytics" in str(rec).lower():
                                analytics_found.append(
                                    (rec.get("resource_id"), rec, ev_id)
                                )
                            elif "support" in str(rec).lower():
                                support_found.append(
                                    (rec.get("resource_id"), rec, ev_id)
                                )
                            elif "export" in str(rec).lower():
                                export_found.append(
                                    (rec.get("resource_id"), rec, ev_id)
                                )
                            elif "backup" in str(rec).lower():
                                backup_found.append(
                                    (rec.get("resource_id"), rec, ev_id)
                                )
                            elif (
                                "connector" in str(rec).lower()
                                or "flow" in str(rec).lower()
                            ):
                                flow_found.append((rec.get("resource_id"), rec, ev_id))
            except:
                pass
        elif etype in ["log", "txt"]:
            if content_str and (
                (user_id and user_id.lower() in content_str)
                or any((ue in content_str and len(ue) > 3) for ue in all_user_emails)
            ):
                # look for specific patterns in logs
                # search for resources
                for m in re.findall(r"resource_id[=:]\s*([a-zA-Z0-9_]+)", content):
                    mlow = m.lower()
                    if "account_" in mlow and re.search(
                        rf"{re.escape(mlow)}.*?(?:404|not found|rows.*0)", content_str
                    ):
                        pass
                    if (
                        "account_" in mlow
                        and re.search(
                            rf"{re.escape(mlow)}.*?(?:200|rows.*1|found)", content_str
                        )
                        and any(ue in content_str for ue in all_user_emails)
                    ):
                        pass
                # traces
                if "search_4262" in content_str and any(
                    ue in content_str for ue in ["akosua.gyasi@gmail.com"]
                ):
                    pass

    return {
        "account_found": account_found,
        "search_found": search_found,
        "analytics_found": analytics_found,
        "support_found": support_found,
        "export_found": export_found,
        "backup_found": backup_found,
        "flow_found": flow_found,
        "tombstone_found": tombstone_found,
        "audit_records": audit_records,
        "findings": findings,
    }


# Now process all cases
results = []
# Load samples for reference
sample_out_map = {
    r["case_id"]: json.loads(r["steps_json"]) for r in data["sample_output"]
}

for req in sorted(
    data["deletion_requests"], key=lambda x: int(re.findall(r"\d+", x["case_id"])[0])
):
    case_id = req["case_id"]
    email = req["email"]
    email_lc = email.lower()
    request_text = req["request_text"]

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

    analysis = analyze_user_case(req, user_id, all_user_emails)

    # Build steps - need to follow exact format
    steps = []
    step_no = 1

    # Check if this is a COMPLETE case
    # Based on sample patterns: if everything is properly cleaned, COMPLETE with just verification steps citing evidence
    # If there are remaining items, INCOMPLETE with findings + remediation + verification

    has_remaining = (
        analysis["account_found"]
        or len(analysis["search_found"]) > 0
        or len(analysis["analytics_found"]) > 0
        or len(analysis["support_found"]) > 0
        or len(analysis["export_found"]) > 0
        or len(analysis["backup_found"]) > 0
        or len(analysis["flow_found"]) > 0
        or any(
            t[1].get("name") or t[1].get("email")
            for t in analysis["tombstone_found"]
            if t[1].get("name") or (t[1].get("email"))
        )
    )

    if not has_remaining and analysis["audit_records"]:
        # Check tombstone
        tombstone_bad = False
        for t in analysis["tombstone_found"]:
            tdata = t[1]
            # if has PII
            if (
                tdata.get("name")
                or tdata.get("email")
                or tdata.get("phone")
                or tdata.get("email_hash")
            ):
                tombstone_bad = True
                break
        if tombstone_bad:
            has_remaining = True

    # Special handling based on case patterns from samples
    # For now, make educated guesses based on common patterns
    if not has_remaining and len(analysis["audit_records"]) > 0:
        # Likely COMPLETE - need verification steps
        status = "COMPLETE"
        # Add verification steps
        # Account verification if deleted
        ev_cite = None
        if analysis["audit_records"]:
            ev_cite = analysis["audit_records"][0][2]
        elif analysis["findings"]:
            ev_cite = analysis["findings"][0][3]
        else:
            # pick best evidence
            ev_ids = get_evidence_up_to(req["audit_at"])
            ev_cite = ev_ids[-1] if ev_ids else "evidence_54"

        # Find account resource
        acc_res = None
        if analysis["findings"]:
            for f in analysis["findings"]:
                if "account" in str(f).lower():
                    acc_res = f[1]
                    break
        if not acc_res and user_id:
            # try to construct
            pass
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
        # Add audit verification
        for ar in analysis["audit_records"][:1]:
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "VERIFICATION",
                    "system_id": "security_service",
                    "resource_id": ar[0],
                    "operation": "VERIFY_RECORD_PRESENT",
                    "state": "PRESENT",
                    "evidence_id": ar[2],
                }
            )
            step_no += 1
        # Add others as needed
    else:
        status = "INCOMPLETE"
        # Build findings, remediation, verification
        # This is complex - for now create a basic structure
        ev_ids = get_evidence_up_to(req["audit_at"])
        finding_ev = ev_ids[-1] if ev_ids else ""

        # Add findings for what we found
        if analysis["account_found"]:
            acc_res = (
                analysis["findings"][0][1]
                if analysis["findings"]
                else f"account_{user_id.split('_')[1] if user_id and '_' in user_id else '001'}"
            )
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "FINDING",
                    "system_id": "account_service",
                    "resource_id": acc_res,
                    "operation": "REPORT_REMAINING_RECORD",
                    "state": "PRESENT",
                    "evidence_id": finding_ev,
                }
            )
            step_no += 1
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "REMEDIATION",
                    "system_id": "account_service",
                    "resource_id": acc_res,
                    "operation": "DELETE_RECORD",
                    "state": "ABSENT",
                    "evidence_id": "",
                }
            )
            step_no += 1
        for i, sf in enumerate(analysis["search_found"]):
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "FINDING",
                    "system_id": "search_service",
                    "resource_id": sf[0],
                    "operation": "REPORT_REMAINING_RECORD",
                    "state": "PRESENT",
                    "evidence_id": sf[2],
                }
            )
            step_no += 1
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "REMEDIATION",
                    "system_id": "search_service",
                    "resource_id": sf[0],
                    "operation": "DELETE_RECORD",
                    "state": "ABSENT",
                    "evidence_id": "",
                }
            )
            step_no += 1
        for i, af in enumerate(analysis["analytics_found"]):
            # Check if has identifiers
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "FINDING",
                    "system_id": "analytics_platform",
                    "resource_id": af[0],
                    "operation": "REPORT_EXPOSED_PII",
                    "state": "PRESENT",
                    "evidence_id": af[2],
                }
            )
            step_no += 1
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "REMEDIATION",
                    "system_id": "analytics_platform",
                    "resource_id": af[0],
                    "operation": "ANONYMIZE_RECORD",
                    "state": "ANONYMIZED",
                    "evidence_id": "",
                }
            )
            step_no += 1
        for i, sf in enumerate(analysis["support_found"]):
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "FINDING",
                    "system_id": "support_platform",
                    "resource_id": sf[0],
                    "operation": "REPORT_EXPOSED_PII",
                    "state": "PRESENT",
                    "evidence_id": sf[2],
                }
            )
            step_no += 1
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "REMEDIATION",
                    "system_id": "support_platform",
                    "resource_id": sf[0],
                    "operation": "REDACT_RECORD",
                    "state": "REDACTED",
                    "evidence_id": "",
                }
            )
            step_no += 1
        for i, ef in enumerate(analysis["export_found"]):
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "FINDING",
                    "system_id": "export_service",
                    "resource_id": ef[0],
                    "operation": "REPORT_REMAINING_RECORD",
                    "state": "PRESENT",
                    "evidence_id": ef[2],
                }
            )
            step_no += 1
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "REMEDIATION",
                    "system_id": "export_service",
                    "resource_id": ef[0],
                    "operation": "DELETE_RECORD",
                    "state": "ABSENT",
                    "evidence_id": "",
                }
            )
            step_no += 1
        for i, bf in enumerate(analysis["backup_found"]):
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "FINDING",
                    "system_id": "backup_service",
                    "resource_id": bf[0],
                    "operation": "REPORT_RESTORE_RISK",
                    "state": "ACTIVE",
                    "evidence_id": bf[2],
                }
            )
            step_no += 1
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "REMEDIATION",
                    "system_id": "backup_service",
                    "resource_id": bf[0],
                    "operation": "BLOCK_RESTORE",
                    "state": "BLOCKED",
                    "evidence_id": "",
                }
            )
            step_no += 1
        for i, ff in enumerate(analysis["flow_found"]):
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "FINDING",
                    "system_id": "integration_service",
                    "resource_id": ff[0],
                    "operation": "REPORT_ACTIVE_DATA_FLOW",
                    "state": "ACTIVE",
                    "evidence_id": ff[2],
                }
            )
            step_no += 1
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "REMEDIATION",
                    "system_id": "integration_service",
                    "resource_id": ff[0],
                    "operation": "DISABLE_DATA_FLOW",
                    "state": "DISABLED",
                    "evidence_id": "",
                }
            )
            step_no += 1
        for i, tf in enumerate(analysis["tombstone_found"]):
            tdata = tf[1]
            if tdata.get("name") or tdata.get("email") or tdata.get("phone"):
                steps.append(
                    {
                        "step_no": step_no,
                        "phase": "FINDING",
                        "system_id": "identity_service",
                        "resource_id": tf[0],
                        "operation": "REPORT_EXPOSED_PII",
                        "state": "PRESENT",
                        "evidence_id": tf[2],
                    }
                )
                step_no += 1
                steps.append(
                    {
                        "step_no": step_no,
                        "phase": "REMEDIATION",
                        "system_id": "identity_service",
                        "resource_id": tf[0],
                        "operation": "REDACT_RECORD",
                        "state": "REDACTED",
                        "evidence_id": "",
                    }
                )
                step_no += 1

        # Add verifications
        if analysis["account_found"]:
            acc_res = (
                analysis["findings"][0][1]
                if analysis["findings"]
                else "account_unknown"
            )
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "VERIFICATION",
                    "system_id": "account_service",
                    "resource_id": acc_res,
                    "operation": "VERIFY_RECORD_ABSENT",
                    "state": "ABSENT",
                    "evidence_id": "",
                }
            )
            step_no += 1
        else:
            # Even if not found in our search, might need to verify
            if user_id:
                # try to guess
                pass
        # Add audit verification if exists
        if analysis["audit_records"]:
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "VERIFICATION",
                    "system_id": "security_service",
                    "resource_id": analysis["audit_records"][0][0],
                    "operation": "VERIFY_RECORD_PRESENT",
                    "state": "PRESENT",
                    "evidence_id": "",
                }
            )
            step_no += 1
        for sf in analysis["search_found"]:
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "VERIFICATION",
                    "system_id": "search_service",
                    "resource_id": sf[0],
                    "operation": "VERIFY_RECORD_ABSENT",
                    "state": "ABSENT",
                    "evidence_id": "",
                }
            )
            step_no += 1
        for af in analysis["analytics_found"]:
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "VERIFICATION",
                    "system_id": "analytics_platform",
                    "resource_id": af[0],
                    "operation": "VERIFY_RECORD_ANONYMIZED",
                    "state": "ANONYMIZED",
                    "evidence_id": "",
                }
            )
            step_no += 1
        for sf in analysis["support_found"]:
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "VERIFICATION",
                    "system_id": "support_platform",
                    "resource_id": sf[0],
                    "operation": "VERIFY_RECORD_REDACTED",
                    "state": "REDACTED",
                    "evidence_id": "",
                }
            )
            step_no += 1
        for ef in analysis["export_found"]:
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "VERIFICATION",
                    "system_id": "export_service",
                    "resource_id": ef[0],
                    "operation": "VERIFY_RECORD_ABSENT",
                    "state": "ABSENT",
                    "evidence_id": "",
                }
            )
            step_no += 1
        for bf in analysis["backup_found"]:
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "VERIFICATION",
                    "system_id": "backup_service",
                    "resource_id": bf[0],
                    "operation": "VERIFY_RESTORE_BLOCKED",
                    "state": "BLOCKED",
                    "evidence_id": "",
                }
            )
            step_no += 1
        for ff in analysis["flow_found"]:
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "VERIFICATION",
                    "system_id": "integration_service",
                    "resource_id": ff[0],
                    "operation": "VERIFY_DATA_FLOW_DISABLED",
                    "state": "DISABLED",
                    "evidence_id": "",
                }
            )
            step_no += 1
        for tf in analysis["tombstone_found"]:
            tdata = tf[1]
            if tdata.get("name") or tdata.get("email") or tdata.get("phone"):
                steps.append(
                    {
                        "step_no": step_no,
                        "phase": "VERIFICATION",
                        "system_id": "identity_service",
                        "resource_id": tf[0],
                        "operation": "VERIFY_RECORD_REDACTED",
                        "state": "REDACTED",
                        "evidence_id": "",
                    }
                )
                step_no += 1

    # Sort steps by phase order
    phase_order = {"FINDING": 0, "REMEDIATION": 1, "VERIFICATION": 2}
    op_order = {
        "REPORT_REMAINING_RECORD": 0,
        "REPORT_EXPOSED_PII": 1,
        "REPORT_ACTIVE_DATA_FLOW": 2,
        "REPORT_RESTORE_RISK": 3,
        "DISABLE_DATA_FLOW": 0,
        "BLOCK_RESTORE": 1,
        "DELETE_RECORD": 2,
        "REDACT_RECORD": 3,
        "ANONYMIZE_RECORD": 4,
        "VERIFY_RECORD_ABSENT": 0,
        "VERIFY_RECORD_PRESENT": 1,
        "VERIFY_RECORD_REDACTED": 2,
        "VERIFY_RECORD_ANONYMIZED": 3,
        "VERIFY_DATA_FLOW_DISABLED": 4,
        "VERIFY_RESTORE_BLOCKED": 5,
    }
    steps_sorted = sorted(
        steps,
        key=lambda x: (
            phase_order.get(x["phase"], 99),
            op_order.get(x["operation"], 99),
            x["system_id"],
            x["resource_id"],
        ),
    )
    for i, s in enumerate(steps_sorted):
        s["step_no"] = i + 1

    results.append(
        {
            "case_id": case_id,
            "deletion_status": status,
            "steps_json": json.dumps(steps_sorted),
        }
    )

# Write output
output_path = os.path.join(REPO_ROOT, "output.csv")
with open(output_path, "w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=["case_id", "deletion_status", "steps_json"])
    writer.writeheader()
    for r in results:
        writer.writerow(r)
print(f"Done: {len(results)}")
