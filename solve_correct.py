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
evidence_manifest = load_csv("evidence_files.csv")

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
    ]
    if any(w in t for w in del_words):
        if any(x in t for x in ["right of access", "data portability"]) and not any(
            d in t for d in ["close my account", "permanent deletion", "erase"]
        ):
            if "delete" in t or "deletion" in t or "erase" in t:
                return True
            return False
        return True
    if re.search(r"\bdelet(e|ion)", t):
        return True
    return False


def user_in_str_precise(s, user_id, emails):
    if not s:
        return False
    sl = str(s).lower()
    # Check email as whole token
    for e in emails:
        if not e:
            continue
        if e in sl:
            # make sure it's not part of another string
            # simple check
            return True
    # Check user_id as whole token (e.g., "user_18" not in "user_189")
    if user_id:
        # look for user_18 as word boundary
        if re.search(r"\b" + re.escape(user_id.lower()) + r"\b", sl):
            return True
    return False


results = []
for req in sorted(requests, key=lambda x: int(re.findall(r"\d+", x["case_id"])[0])):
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

    user_id = None
    if email_lc in email_to_user:
        user_id = email_to_user[email_lc]["user_id"]
    elif email_lc in hist_email_to_user:
        user_id = hist_email_to_user[email_lc]

    emails = set(user_all_emails.get(user_id, set())) if user_id else set()
    emails.add(email_lc)

    ev_ids = get_evs_up_to(audit_at)

    # Find resources related to user (precise)
    resources_found = []
    for ev_id in ev_ids:
        if ev_id not in ev_cache:
            continue
        etype, content = ev_cache[ev_id]
        cstr = str(content)
        if not user_in_str_precise(cstr, user_id, emails):
            continue

        # search for resources near user reference
        # account
        for m in re.finditer(r"account_(\d+)", cstr):
            rid = (
                f"account_{m.group(0)}"
                if m.group(0).startswith("account_")
                else f"account_{m.group(1)}"
            )
            # get context
            start = max(0, m.start() - 100)
            end = min(len(cstr), m.end() + 100)
            if user_in_str_precise(cstr[start:end], user_id, emails):
                resources_found.append(
                    {
                        "system_id": "account_service",
                        "resource_id": rid,
                        "evidence_id": ev_id,
                        "context": cstr[m.start() : m.end() + 150],
                    }
                )
        # search
        for m in re.finditer(r"search_(\d+)", cstr):
            rid = f"search_{m.group(1)}"
            start = max(0, m.start() - 100)
            end = min(len(cstr), m.end() + 100)
            if user_in_str_precise(cstr[start:end], user_id, emails):
                resources_found.append(
                    {
                        "system_id": "search_service",
                        "resource_id": rid,
                        "evidence_id": ev_id,
                        "context": cstr[m.start() : m.end() + 150],
                    }
                )
        # support
        for m in re.finditer(r"support_(\d+)", cstr):
            rid = f"support_{m.group(1)}"
            start = max(0, m.start() - 100)
            end = min(len(cstr), m.end() + 100)
            if user_in_str_precise(cstr[start:end], user_id, emails):
                resources_found.append(
                    {
                        "system_id": "support_platform",
                        "resource_id": rid,
                        "evidence_id": ev_id,
                        "context": cstr[m.start() : m.end() + 150],
                    }
                )
        # export
        for m in re.finditer(r"export_(\d+)", cstr):
            rid = f"export_{m.group(1)}"
            start = max(0, m.start() - 100)
            end = min(len(cstr), m.end() + 100)
            if user_in_str_precise(cstr[start:end], user_id, emails):
                resources_found.append(
                    {
                        "system_id": "export_service",
                        "resource_id": rid,
                        "evidence_id": ev_id,
                        "context": cstr[m.start() : m.end() + 150],
                    }
                )
        # analytics
        for m in re.finditer(r"analytics_(\d+)", cstr):
            rid = f"analytics_{m.group(1)}"
            start = max(0, m.start() - 100)
            end = min(len(cstr), m.end() + 100)
            if user_in_str_precise(cstr[start:end], user_id, emails):
                resources_found.append(
                    {
                        "system_id": "analytics_platform",
                        "resource_id": rid,
                        "evidence_id": ev_id,
                        "context": cstr[m.start() : m.end() + 150],
                    }
                )
        # backup
        for m in re.finditer(r"backup_(\d+)", cstr):
            rid = f"backup_{m.group(1)}"
            start = max(0, m.start() - 100)
            end = min(len(cstr), m.end() + 100)
            if user_in_str_precise(cstr[start:end], user_id, emails):
                resources_found.append(
                    {
                        "system_id": "backup_service",
                        "resource_id": rid,
                        "evidence_id": ev_id,
                        "context": cstr[m.start() : m.end() + 150],
                    }
                )
        # audit
        for m in re.finditer(r"audit_record_(\d+)", cstr):
            rid = f"audit_record_{m.group(1)}"
            resources_found.append(
                {
                    "system_id": "security_service",
                    "resource_id": rid,
                    "evidence_id": ev_id,
                    "context": cstr[m.start() : m.end() + 150],
                }
            )
        # flow
        for m in re.finditer(r"data_flow_(\d+)", cstr):
            rid = f"data_flow_{m.group(1)}"
            start = max(0, m.start() - 100)
            end = min(len(cstr), m.end() + 100)
            if user_in_str_precise(cstr[start:end], user_id, emails):
                resources_found.append(
                    {
                        "system_id": "integration_service",
                        "resource_id": rid,
                        "evidence_id": ev_id,
                        "context": cstr[m.start() : m.end() + 150],
                    }
                )
        # tombstone
        for m in re.finditer(r"tombstone_(\d+)", cstr):
            rid = f"tombstone_{m.group(1)}"
            start = max(0, m.start() - 100)
            end = min(len(cstr), m.end() + 100)
            if user_in_str_precise(cstr[start:end], user_id, emails):
                resources_found.append(
                    {
                        "system_id": "identity_service",
                        "resource_id": rid,
                        "evidence_id": ev_id,
                        "context": cstr[m.start() : m.end() + 150],
                    }
                )

    # Deduplicate
    seen = set()
    unique_res = []
    for r in resources_found:
        key = (r["system_id"], r["resource_id"])
        if key not in seen:
            unique_res.append(r)
            seen.add(key)

    # Build steps based on unique_res and evidence
    findings = []
    step_no = 1
    # Look for findings in evidence text files like handover
    for r in unique_res:
        ctx = str(r["context"])
        ctx_low = ctx.lower()
        ev_id = r["evidence_id"]
        if r["system_id"] == "backup_service":
            # check if restore risk
            if "restore" in ctx_low and (
                "risk" in ctx_low
                or "allowed" in ctx_low
                and "false" not in ctx_low
                and "restore_allowed" in ctx_low
            ):
                findings.append(
                    {
                        "step_no": step_no,
                        "phase": "FINDING",
                        "system_id": r["system_id"],
                        "resource_id": r["resource_id"],
                        "operation": "REPORT_RESTORE_RISK",
                        "state": "ACTIVE",
                        "evidence_id": ev_id,
                    }
                )
                step_no += 1
            elif user_in_str_precise(ctx, user_id, emails):
                # could be risk
                findings.append(
                    {
                        "step_no": step_no,
                        "phase": "FINDING",
                        "system_id": r["system_id"],
                        "resource_id": r["resource_id"],
                        "operation": "REPORT_RESTORE_RISK",
                        "state": "ACTIVE",
                        "evidence_id": ev_id,
                    }
                )
                step_no += 1
        elif r["system_id"] == "integration_service":
            if any(x in ctx_low for x in ["active", "enabled"]) or user_in_str_precise(
                ctx, user_id, emails
            ):
                findings.append(
                    {
                        "step_no": step_no,
                        "phase": "FINDING",
                        "system_id": r["system_id"],
                        "resource_id": r["resource_id"],
                        "operation": "REPORT_ACTIVE_DATA_FLOW",
                        "state": "ACTIVE",
                        "evidence_id": ev_id,
                    }
                )
                step_no += 1
        elif r["system_id"] == "identity_service":
            if any(x in ctx_low for x in ["exposed", "name", "email", "identifi"]):
                findings.append(
                    {
                        "step_no": step_no,
                        "phase": "FINDING",
                        "system_id": r["system_id"],
                        "resource_id": r["resource_id"],
                        "operation": "REPORT_EXPOSED_PII",
                        "state": "PRESENT",
                        "evidence_id": ev_id,
                    }
                )
                step_no += 1
        elif r["system_id"] == "analytics_platform":
            if any(x in ctx_low for x in ["identifi", "exposed", "pii"]):
                findings.append(
                    {
                        "step_no": step_no,
                        "phase": "FINDING",
                        "system_id": r["system_id"],
                        "resource_id": r["resource_id"],
                        "operation": "REPORT_EXPOSED_PII",
                        "state": "PRESENT",
                        "evidence_id": ev_id,
                    }
                )
                step_no += 1
            elif (
                any(x in ctx_low for x in ["found", "remaining", "present"])
                and "anonym" not in ctx_low
            ):
                findings.append(
                    {
                        "step_no": step_no,
                        "phase": "FINDING",
                        "system_id": r["system_id"],
                        "resource_id": r["resource_id"],
                        "operation": "REPORT_REMAINING_RECORD",
                        "state": "PRESENT",
                        "evidence_id": ev_id,
                    }
                )
                step_no += 1
        elif r["system_id"] in ["search_service", "support_platform", "export_service"]:
            if any(x in ctx_low for x in ["identifi", "exposed"]):
                findings.append(
                    {
                        "step_no": step_no,
                        "phase": "FINDING",
                        "system_id": r["system_id"],
                        "resource_id": r["resource_id"],
                        "operation": "REPORT_EXPOSED_PII",
                        "state": "PRESENT",
                        "evidence_id": ev_id,
                    }
                )
                step_no += 1
            elif (
                any(x in ctx_low for x in ["found", "remaining", "present", "active"])
                and "deleted" not in ctx_low
                and "absent" not in ctx_low
            ):
                findings.append(
                    {
                        "step_no": step_no,
                        "phase": "FINDING",
                        "system_id": r["system_id"],
                        "resource_id": r["resource_id"],
                        "operation": "REPORT_REMAINING_RECORD",
                        "state": "PRESENT",
                        "evidence_id": ev_id,
                    }
                )
                step_no += 1
        elif r["system_id"] == "account_service":
            if (
                any(x in ctx_low for x in ["found", "remaining", "active", "present"])
                and "not_found" not in ctx_low
                and "absent" not in ctx_low
            ):
                findings.append(
                    {
                        "step_no": step_no,
                        "phase": "FINDING",
                        "system_id": r["system_id"],
                        "resource_id": r["resource_id"],
                        "operation": "REPORT_REMAINING_RECORD",
                        "state": "PRESENT",
                        "evidence_id": ev_id,
                    }
                )
                step_no += 1

    if len(findings) == 0:
        steps = []
        step_no = 1
        account_res = None
        for r in unique_res:
            if r["system_id"] == "account_service":
                account_res = r
                break
        audit_res = None
        for r in unique_res:
            if r["system_id"] == "security_service":
                audit_res = r
                break
        analytics_res = None
        for r in unique_res:
            if r["system_id"] == "analytics_platform":
                analytics_res = r
                break
        tombstone_res = None
        for r in unique_res:
            if r["system_id"] == "identity_service":
                tombstone_res = r
                break
        support_res = None
        for r in unique_res:
            if r["system_id"] == "support_platform":
                support_res = r
                break
        flow_res = None
        for r in unique_res:
            if r["system_id"] == "integration_service":
                flow_res = r
                break
        backup_res = None
        for r in unique_res:
            if r["system_id"] == "backup_service":
                backup_res = r
                break
        ev_cite = ev_ids[0] if ev_ids else ""
        # prefer evidence that shows deletion verified
        for r in unique_res:
            if r["evidence_id"]:
                ev_cite = r["evidence_id"]
                break
        if account_res:
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "VERIFICATION",
                    "system_id": "account_service",
                    "resource_id": account_res["resource_id"],
                    "operation": "VERIFY_RECORD_ABSENT",
                    "state": "ABSENT",
                    "evidence_id": ev_cite,
                }
            )
            step_no += 1
        if audit_res:
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "VERIFICATION",
                    "system_id": "security_service",
                    "resource_id": audit_res["resource_id"],
                    "operation": "VERIFY_RECORD_PRESENT",
                    "state": "PRESENT",
                    "evidence_id": ev_cite,
                }
            )
            step_no += 1
        if analytics_res:
            ctx_low = str(analytics_res["context"]).lower()
            if "anonym" in ctx_low:
                steps.append(
                    {
                        "step_no": step_no,
                        "phase": "VERIFICATION",
                        "system_id": "analytics_platform",
                        "resource_id": analytics_res["resource_id"],
                        "operation": "VERIFY_RECORD_ANONYMIZED",
                        "state": "ANONYMIZED",
                        "evidence_id": ev_cite,
                    }
                )
                step_no += 1
            elif "absent" in ctx_low or "deleted" in ctx_low:
                steps.append(
                    {
                        "step_no": step_no,
                        "phase": "VERIFICATION",
                        "system_id": "analytics_platform",
                        "resource_id": analytics_res["resource_id"],
                        "operation": "VERIFY_RECORD_ABSENT",
                        "state": "ABSENT",
                        "evidence_id": ev_cite,
                    }
                )
                step_no += 1
        if support_res and "redact" in str(support_res["context"]).lower():
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "VERIFICATION",
                    "system_id": "support_platform",
                    "resource_id": support_res["resource_id"],
                    "operation": "VERIFY_RECORD_REDACTED",
                    "state": "REDACTED",
                    "evidence_id": ev_cite,
                }
            )
            step_no += 1
        if tombstone_res:
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "VERIFICATION",
                    "system_id": "identity_service",
                    "resource_id": tombstone_res["resource_id"],
                    "operation": "VERIFY_RECORD_REDACTED",
                    "state": "REDACTED",
                    "evidence_id": ev_cite,
                }
            )
            step_no += 1
        if flow_res:
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "VERIFICATION",
                    "system_id": "integration_service",
                    "resource_id": flow_res["resource_id"],
                    "operation": "VERIFY_DATA_FLOW_DISABLED",
                    "state": "DISABLED",
                    "evidence_id": ev_cite,
                }
            )
            step_no += 1
        if backup_res:
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "VERIFICATION",
                    "system_id": "backup_service",
                    "resource_id": backup_res["resource_id"],
                    "operation": "VERIFY_RESTORE_BLOCKED",
                    "state": "BLOCKED",
                    "evidence_id": ev_cite,
                }
            )
            step_no += 1
        status = "COMPLETE" if len(steps) > 0 else "INCOMPLETE"
        results.append(
            {
                "case_id": case_id,
                "deletion_status": status,
                "steps_json": json.dumps(steps),
            }
        )
        continue
    else:
        steps = list(findings)
        step_no = len(steps) + 1
        remediation = []
        # order
        for f in findings:
            if f["operation"] == "REPORT_ACTIVE_DATA_FLOW":
                remediation.append(
                    {
                        "step_no": step_no,
                        "phase": "REMEDIATION",
                        "system_id": f["system_id"],
                        "resource_id": f["resource_id"],
                        "operation": "DISABLE_DATA_FLOW",
                        "state": "DISABLED",
                        "evidence_id": "",
                    }
                )
                step_no += 1
            elif f["operation"] == "REPORT_RESTORE_RISK":
                remediation.append(
                    {
                        "step_no": step_no,
                        "phase": "REMEDIATION",
                        "system_id": f["system_id"],
                        "resource_id": f["resource_id"],
                        "operation": "BLOCK_RESTORE",
                        "state": "BLOCKED",
                        "evidence_id": "",
                    }
                )
                step_no += 1
        for f in findings:
            if f["operation"] == "REPORT_REMAINING_RECORD":
                if f["system_id"] == "analytics_platform":
                    remediation.append(
                        {
                            "step_no": step_no,
                            "phase": "REMEDIATION",
                            "system_id": f["system_id"],
                            "resource_id": f["resource_id"],
                            "operation": "ANONYMIZE_RECORD",
                            "state": "ANONYMIZED",
                            "evidence_id": "",
                        }
                    )
                    step_no += 1
                elif f["system_id"] == "support_platform":
                    remediation.append(
                        {
                            "step_no": step_no,
                            "phase": "REMEDIATION",
                            "system_id": f["system_id"],
                            "resource_id": f["resource_id"],
                            "operation": "REDACT_RECORD",
                            "state": "REDACTED",
                            "evidence_id": "",
                        }
                    )
                    step_no += 1
                else:
                    remediation.append(
                        {
                            "step_no": step_no,
                            "phase": "REMEDIATION",
                            "system_id": f["system_id"],
                            "resource_id": f["resource_id"],
                            "operation": "DELETE_RECORD",
                            "state": "ABSENT",
                            "evidence_id": "",
                        }
                    )
                    step_no += 1
            elif f["operation"] == "REPORT_EXPOSED_PII":
                if f["system_id"] == "analytics_platform":
                    remediation.append(
                        {
                            "step_no": step_no,
                            "phase": "REMEDIATION",
                            "system_id": f["system_id"],
                            "resource_id": f["resource_id"],
                            "operation": "ANONYMIZE_RECORD",
                            "state": "ANONYMIZED",
                            "evidence_id": "",
                        }
                    )
                    step_no += 1
                elif f["system_id"] in ["support_platform", "identity_service"]:
                    remediation.append(
                        {
                            "step_no": step_no,
                            "phase": "REMEDIATION",
                            "system_id": f["system_id"],
                            "resource_id": f["resource_id"],
                            "operation": "REDACT_RECORD",
                            "state": "REDACTED",
                            "evidence_id": "",
                        }
                    )
                    step_no += 1
                else:
                    remediation.append(
                        {
                            "step_no": step_no,
                            "phase": "REMEDIATION",
                            "system_id": f["system_id"],
                            "resource_id": f["resource_id"],
                            "operation": "DELETE_RECORD",
                            "state": "ABSENT",
                            "evidence_id": "",
                        }
                    )
                    step_no += 1
        steps.extend(remediation)
        verification = []
        account_res = None
        for r in unique_res:
            if r["system_id"] == "account_service":
                account_res = r
                break
        if account_res:
            verification.append(
                {
                    "step_no": step_no,
                    "phase": "VERIFICATION",
                    "system_id": "account_service",
                    "resource_id": account_res["resource_id"],
                    "operation": "VERIFY_RECORD_ABSENT",
                    "state": "ABSENT",
                    "evidence_id": "",
                }
            )
            step_no += 1
        audit_res = None
        for r in unique_res:
            if r["system_id"] == "security_service":
                audit_res = r
                break
        if audit_res:
            verification.append(
                {
                    "step_no": step_no,
                    "phase": "VERIFICATION",
                    "system_id": "security_service",
                    "resource_id": audit_res["resource_id"],
                    "operation": "VERIFY_RECORD_PRESENT",
                    "state": "PRESENT",
                    "evidence_id": "",
                }
            )
            step_no += 1
        for rem in remediation:
            if rem["operation"] == "DELETE_RECORD":
                if rem["system_id"] != "account_service":
                    verification.append(
                        {
                            "step_no": step_no,
                            "phase": "VERIFICATION",
                            "system_id": rem["system_id"],
                            "resource_id": rem["resource_id"],
                            "operation": "VERIFY_RECORD_ABSENT",
                            "state": "ABSENT",
                            "evidence_id": "",
                        }
                    )
                    step_no += 1
            elif rem["operation"] == "REDACT_RECORD":
                verification.append(
                    {
                        "step_no": step_no,
                        "phase": "VERIFICATION",
                        "system_id": rem["system_id"],
                        "resource_id": rem["resource_id"],
                        "operation": "VERIFY_RECORD_REDACTED",
                        "state": "REDACTED",
                        "evidence_id": "",
                    }
                )
                step_no += 1
            elif rem["operation"] == "ANONYMIZE_RECORD":
                verification.append(
                    {
                        "step_no": step_no,
                        "phase": "VERIFICATION",
                        "system_id": rem["system_id"],
                        "resource_id": rem["resource_id"],
                        "operation": "VERIFY_RECORD_ANONYMIZED",
                        "state": "ANONYMIZED",
                        "evidence_id": "",
                    }
                )
                step_no += 1
            elif rem["operation"] == "DISABLE_DATA_FLOW":
                verification.append(
                    {
                        "step_no": step_no,
                        "phase": "VERIFICATION",
                        "system_id": rem["system_id"],
                        "resource_id": rem["resource_id"],
                        "operation": "VERIFY_DATA_FLOW_DISABLED",
                        "state": "DISABLED",
                        "evidence_id": "",
                    }
                )
                step_no += 1
            elif rem["operation"] == "BLOCK_RESTORE":
                verification.append(
                    {
                        "step_no": step_no,
                        "phase": "VERIFICATION",
                        "system_id": rem["system_id"],
                        "resource_id": rem["resource_id"],
                        "operation": "VERIFY_RESTORE_BLOCKED",
                        "state": "BLOCKED",
                        "evidence_id": "",
                    }
                )
                step_no += 1
        steps.extend(verification)
        for i, s in enumerate(steps):
            s["step_no"] = i + 1
        results.append(
            {
                "case_id": case_id,
                "deletion_status": "INCOMPLETE",
                "steps_json": json.dumps(steps),
            }
        )

output_path = os.path.join(REPO_ROOT, "output.csv")
with open(output_path, "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=["case_id", "deletion_status", "steps_json"])
    w.writeheader()
    for r in results:
        w.writerow(r)
print("done", len(results))
