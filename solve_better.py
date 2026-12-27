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
try:
    system_activity = load_csv("system_activity.csv")
except:
    system_activity = []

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
            d in t
            for d in ["close my account", "permanent deletion", "erase", "delete"]
        ):
            if re.search(r"delet|eras", t):
                return True
            return False
        return True
    if re.search(r"\bdelet(e|ion)\b", t):
        return True
    return False


def user_match(s, user_id, emails):
    if not s:
        return False
    sl = str(s).lower()
    for e in emails:
        if e and len(e) >= 5 and e in sl:
            return True
    if user_id and re.search(r"\b" + re.escape(user_id.lower()) + r"\b", sl):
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

    # Collect all evidence content related to user
    user_evidence = []
    for ev_id in ev_ids:
        if ev_id not in ev_cache:
            continue
        etype, content = ev_cache[ev_id]
        cstr = str(content)
        if user_match(cstr, user_id, emails):
            user_evidence.append((ev_id, etype, content, cstr))

    # Also search system_activity for this user up to audit_at
    # system_activity might have relevant info
    for act in system_activity if "system_activity" in globals() else []:
        # load if not
        pass

    # Find resources in user evidence
    resources = []
    for ev_id, etype, content, cstr in user_evidence:
        # account
        for m in re.finditer(r"account_(\d+)", cstr):
            rid = f"account_{m.group(1)}"
            # check context
            start = max(0, m.start() - 80)
            end = min(len(cstr), m.end() + 80)
            if user_match(cstr[start:end], user_id, emails):
                resources.append(
                    {
                        "sys": "account_service",
                        "rid": rid,
                        "ev": ev_id,
                        "ctx": cstr[m.start() : m.end() + 200],
                    }
                )
        # search
        for m in re.finditer(r"search_(\d+)", cstr):
            rid = f"search_{m.group(1)}"
            start = max(0, m.start() - 80)
            end = min(len(cstr), m.end() + 80)
            if user_match(cstr[start:end], user_id, emails):
                resources.append(
                    {
                        "sys": "search_service",
                        "rid": rid,
                        "ev": ev_id,
                        "ctx": cstr[m.start() : m.end() + 200],
                    }
                )
        # support
        for m in re.finditer(r"support_(\d+)", cstr):
            rid = f"support_{m.group(1)}"
            start = max(0, m.start() - 80)
            end = min(len(cstr), m.end() + 80)
            if user_match(cstr[start:end], user_id, emails):
                resources.append(
                    {
                        "sys": "support_platform",
                        "rid": rid,
                        "ev": ev_id,
                        "ctx": cstr[m.start() : m.end() + 200],
                    }
                )
        # export
        for m in re.finditer(r"export_(\d+)", cstr):
            rid = f"export_{m.group(1)}"
            start = max(0, m.start() - 80)
            end = min(len(cstr), m.end() + 80)
            if user_match(cstr[start:end], user_id, emails):
                resources.append(
                    {
                        "sys": "export_service",
                        "rid": rid,
                        "ev": ev_id,
                        "ctx": cstr[m.start() : m.end() + 200],
                    }
                )
        # analytics
        for m in re.finditer(r"analytics_(\d+)", cstr):
            rid = f"analytics_{m.group(1)}"
            start = max(0, m.start() - 80)
            end = min(len(cstr), m.end() + 80)
            if user_match(cstr[start:end], user_id, emails):
                resources.append(
                    {
                        "sys": "analytics_platform",
                        "rid": rid,
                        "ev": ev_id,
                        "ctx": cstr[m.start() : m.end() + 200],
                    }
                )
        # backup
        for m in re.finditer(r"backup_(\d+)", cstr):
            rid = f"backup_{m.group(1)}"
            start = max(0, m.start() - 80)
            end = min(len(cstr), m.end() + 80)
            if user_match(cstr[start:end], user_id, emails):
                resources.append(
                    {
                        "sys": "backup_service",
                        "rid": rid,
                        "ev": ev_id,
                        "ctx": cstr[m.start() : m.end() + 200],
                    }
                )
        # audit
        for m in re.finditer(r"audit_record_(\d+)", cstr):
            rid = f"audit_record_{m.group(1)}"
            resources.append(
                {
                    "sys": "security_service",
                    "rid": rid,
                    "ev": ev_id,
                    "ctx": cstr[m.start() : m.end() + 200],
                }
            )
        # flow
        for m in re.finditer(r"data_flow_(\d+)", cstr):
            rid = f"data_flow_{m.group(1)}"
            start = max(0, m.start() - 80)
            end = min(len(cstr), m.end() + 80)
            if user_match(cstr[start:end], user_id, emails):
                resources.append(
                    {
                        "sys": "integration_service",
                        "rid": rid,
                        "ev": ev_id,
                        "ctx": cstr[m.start() : m.end() + 200],
                    }
                )
        # tombstone
        for m in re.finditer(r"tombstone_(\d+)", cstr):
            rid = f"tombstone_{m.group(1)}"
            start = max(0, m.start() - 80)
            end = min(len(cstr), m.end() + 80)
            if user_match(cstr[start:end], user_id, emails):
                resources.append(
                    {
                        "sys": "identity_service",
                        "rid": rid,
                        "ev": ev_id,
                        "ctx": cstr[m.start() : m.end() + 200],
                    }
                )

    # dedup
    seen = set()
    unique = []
    for r in resources:
        k = (r["sys"], r["rid"])
        if k not in seen:
            unique.append(r)
            seen.add(k)
    # Check handover-style text evidence
    findings = []
    step_no = 1
    # look through all user evidence for handover patterns
    for ev_id, etype, content, cstr in user_evidence:
        # look for lines mentioning user
        # handover files have format like in samples
        for line in cstr.splitlines():
            if user_match(line, user_id, emails):
                # parse
                if "USER_PROFILE" in line or re.search(
                    r"account_service.*NOT_FOUND|NOT_FOUND.*account", line
                ):
                    pass  # might indicate deleted
                if "SEARCH_INDEX_ENTRY" in line and (
                    "FOUND" in line or "PRESENT" in line
                ):
                    m = re.search(r"search_(\d+)", line)
                    if m:
                        findings.append(
                            {
                                "step_no": step_no,
                                "phase": "FINDING",
                                "system_id": "search_service",
                                "resource_id": f"search_{m.group(1)}",
                                "operation": "REPORT_REMAINING_RECORD",
                                "state": "PRESENT",
                                "evidence_id": ev_id,
                            }
                        )
                        step_no += 1
                elif "SUPPORT_MESSAGE" in line and (
                    "IDENTIFIABLE" in line or "PRESENT" in line or "FOUND" in line
                ):
                    m = re.search(r"support_(\d+)", line)
                    if m:
                        if "IDENTIFIABLE" in line:
                            findings.append(
                                {
                                    "step_no": step_no,
                                    "phase": "FINDING",
                                    "system_id": "support_platform",
                                    "resource_id": f"support_{m.group(1)}",
                                    "operation": "REPORT_EXPOSED_PII",
                                    "state": "PRESENT",
                                    "evidence_id": ev_id,
                                }
                            )
                            step_no += 1
                        else:
                            findings.append(
                                {
                                    "step_no": step_no,
                                    "phase": "FINDING",
                                    "system_id": "support_platform",
                                    "resource_id": f"support_{m.group(1)}",
                                    "operation": "REPORT_REMAINING_RECORD",
                                    "state": "PRESENT",
                                    "evidence_id": ev_id,
                                }
                            )
                            step_no += 1
                elif "ANALYTICS_PROFILE" in line and ("IDENTIFIABLE" in line):
                    m = re.search(r"analytics_(\d+)", line)
                    if m:
                        findings.append(
                            {
                                "step_no": step_no,
                                "phase": "FINDING",
                                "system_id": "analytics_platform",
                                "resource_id": f"analytics_{m.group(1)}",
                                "operation": "REPORT_EXPOSED_PII",
                                "state": "PRESENT",
                                "evidence_id": ev_id,
                            }
                        )
                        step_no += 1
                elif "EXPORT" in line and ("FOUND" in line or "PRESENT" in line):
                    m = re.search(r"export_(\d+)", line)
                    if m:
                        findings.append(
                            {
                                "step_no": step_no,
                                "phase": "FINDING",
                                "system_id": "export_service",
                                "resource_id": f"export_{m.group(1)}",
                                "operation": "REPORT_REMAINING_RECORD",
                                "state": "PRESENT",
                                "evidence_id": ev_id,
                            }
                        )
                        step_no += 1
                elif "DATA_FLOW" in line and ("ACTIVE" in line):
                    m = re.search(r"data_flow_(\d+)", line)
                    if m:
                        findings.append(
                            {
                                "step_no": step_no,
                                "phase": "FINDING",
                                "system_id": "integration_service",
                                "resource_id": f"data_flow_{m.group(1)}",
                                "operation": "REPORT_ACTIVE_DATA_FLOW",
                                "state": "ACTIVE",
                                "evidence_id": ev_id,
                            }
                        )
                        step_no += 1
                elif "BACKUP" in line and (
                    "RESTORE" in line and "RISK" in line or "ACTIVE" in line
                ):
                    m = re.search(r"backup_(\d+)", line)
                    if m:
                        findings.append(
                            {
                                "step_no": step_no,
                                "phase": "FINDING",
                                "system_id": "backup_service",
                                "resource_id": f"backup_{m.group(1)}",
                                "operation": "REPORT_RESTORE_RISK",
                                "state": "ACTIVE",
                                "evidence_id": ev_id,
                            }
                        )
                        step_no += 1
                elif "TOMBSTONE" in line and (
                    "IDENTIFIABLE" in line or "EXPOSED" in line
                ):
                    m = re.search(r"tombstone_(\d+)", line)
                    if m:
                        findings.append(
                            {
                                "step_no": step_no,
                                "phase": "FINDING",
                                "system_id": "identity_service",
                                "resource_id": f"tombstone_{m.group(1)}",
                                "operation": "REPORT_EXPOSED_PII",
                                "state": "PRESENT",
                                "evidence_id": ev_id,
                            }
                        )
                        step_no += 1
                elif (
                    re.search(r"account_(\d+).*PRESENT|PRESENT.*account.*PROFILE", line)
                    and "NOT_FOUND" not in line
                    and "ABSENT" not in line
                ):
                    m = re.search(r"account_(\d+)", line)
                    if m:
                        findings.append(
                            {
                                "step_no": step_no,
                                "phase": "FINDING",
                                "system_id": "account_service",
                                "resource_id": f"account_{m.group(1)}",
                                "operation": "REPORT_REMAINING_RECORD",
                                "state": "PRESENT",
                                "evidence_id": ev_id,
                            }
                        )
                        step_no += 1
    # Also check unique resources not caught
    for r in unique:
        if any(
            f["resource_id"] == r["rid"] and f["system_id"] == r["sys"]
            for f in findings
        ):
            continue
        ctx = r["ctx"].lower()
        ev_id = r["ev"]
        if r["sys"] == "backup_service":
            if "restore" in ctx:
                findings.append(
                    {
                        "step_no": step_no,
                        "phase": "FINDING",
                        "system_id": r["sys"],
                        "resource_id": r["rid"],
                        "operation": "REPORT_RESTORE_RISK",
                        "state": "ACTIVE",
                        "evidence_id": ev_id,
                    }
                )
                step_no += 1
        elif r["sys"] == "integration_service":
            if "enabled" in ctx and "true" in ctx or "active" in ctx:
                findings.append(
                    {
                        "step_no": step_no,
                        "phase": "FINDING",
                        "system_id": r["sys"],
                        "resource_id": r["rid"],
                        "operation": "REPORT_ACTIVE_DATA_FLOW",
                        "state": "ACTIVE",
                        "evidence_id": ev_id,
                    }
                )
                step_no += 1
        elif r["sys"] == "identity_service":
            if "exposed" in ctx or (
                "name" in ctx and "redact" in ctx and "exposed" in ctx
            ):
                findings.append(
                    {
                        "step_no": step_no,
                        "phase": "FINDING",
                        "system_id": r["sys"],
                        "resource_id": r["rid"],
                        "operation": "REPORT_EXPOSED_PII",
                        "state": "PRESENT",
                        "evidence_id": ev_id,
                    }
                )
                step_no += 1
        elif r["sys"] == "analytics_platform":
            if any(x in ctx for x in ["identifi", "exposed"]) or (
                "email" in ctx and "null" not in ctx
            ):
                findings.append(
                    {
                        "step_no": step_no,
                        "phase": "FINDING",
                        "system_id": r["sys"],
                        "resource_id": r["rid"],
                        "operation": "REPORT_EXPOSED_PII",
                        "state": "PRESENT",
                        "evidence_id": ev_id,
                    }
                )
                step_no += 1
            elif any(x in ctx for x in ["found", "remaining"]):
                findings.append(
                    {
                        "step_no": step_no,
                        "phase": "FINDING",
                        "system_id": r["sys"],
                        "resource_id": r["rid"],
                        "operation": "REPORT_REMAINING_RECORD",
                        "state": "PRESENT",
                        "evidence_id": ev_id,
                    }
                )
                step_no += 1
        elif r["sys"] in ["search_service", "support_platform", "export_service"]:
            if any(x in ctx for x in ["identifi", "exposed"]):
                findings.append(
                    {
                        "step_no": step_no,
                        "phase": "FINDING",
                        "system_id": r["sys"],
                        "resource_id": r["rid"],
                        "operation": "REPORT_EXPOSED_PII",
                        "state": "PRESENT",
                        "evidence_id": ev_id,
                    }
                )
                step_no += 1
            elif (
                any(x in ctx for x in ["found", "remaining", "present"])
                and "absent" not in ctx
                and "not_found" not in ctx
            ):
                findings.append(
                    {
                        "step_no": step_no,
                        "phase": "FINDING",
                        "system_id": r["sys"],
                        "resource_id": r["rid"],
                        "operation": "REPORT_REMAINING_RECORD",
                        "state": "PRESENT",
                        "evidence_id": ev_id,
                    }
                )
                step_no += 1
        elif r["sys"] == "account_service":
            if (
                any(x in ctx for x in ["found", "remaining", "active", "present"])
                and "not_found" not in ctx
                and "absent" not in ctx
                and "404" not in ctx
            ):
                findings.append(
                    {
                        "step_no": step_no,
                        "phase": "FINDING",
                        "system_id": r["sys"],
                        "resource_id": r["rid"],
                        "operation": "REPORT_REMAINING_RECORD",
                        "state": "PRESENT",
                        "evidence_id": ev_id,
                    }
                )
                step_no += 1

    if len(findings) == 0:
        steps = []
        step_no = 1
        account_res = next((r for r in unique if r["sys"] == "account_service"), None)
        audit_res = next((r for r in unique if r["sys"] == "security_service"), None)
        analytics_res = next(
            (r for r in unique if r["sys"] == "analytics_platform"), None
        )
        tombstone_res = next(
            (r for r in unique if r["sys"] == "identity_service"), None
        )
        support_res = next((r for r in unique if r["sys"] == "support_platform"), None)
        flow_res = next((r for r in unique if r["sys"] == "integration_service"), None)
        backup_res = next((r for r in unique if r["sys"] == "backup_service"), None)
        ev_cite = (
            user_evidence[0][0] if user_evidence else (ev_ids[-1] if ev_ids else "")
        )
        # look for good evidence
        for r in unique:
            if r["ev"]:
                ev_cite = r["ev"]
                break
        if account_res:
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "VERIFICATION",
                    "system_id": "account_service",
                    "resource_id": account_res["rid"],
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
                    "resource_id": audit_res["rid"],
                    "operation": "VERIFY_RECORD_PRESENT",
                    "state": "PRESENT",
                    "evidence_id": ev_cite,
                }
            )
            step_no += 1
        if analytics_res:
            ctx_low = str(analytics_res["ctx"]).lower()
            if "anonym" in ctx_low:
                steps.append(
                    {
                        "step_no": step_no,
                        "phase": "VERIFICATION",
                        "system_id": "analytics_platform",
                        "resource_id": analytics_res["rid"],
                        "operation": "VERIFY_RECORD_ANONYMIZED",
                        "state": "ANONYMIZED",
                        "evidence_id": ev_cite,
                    }
                )
                step_no += 1
            elif (
                "absent" in ctx_low
                or "deleted" in ctx_low
                or "null" in ctx_low
                and analytics_res["ev"] in [e[0] for e in user_evidence]
            ):
                # check - sometimes just anon
                steps.append(
                    {
                        "step_no": step_no,
                        "phase": "VERIFICATION",
                        "system_id": "analytics_platform",
                        "resource_id": analytics_res["rid"],
                        "operation": "VERIFY_RECORD_ANONYMIZED",
                        "state": "ANONYMIZED",
                        "evidence_id": ev_cite,
                    }
                )
                step_no += 1
        if support_res and "redact" in str(support_res["ctx"]).lower():
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "VERIFICATION",
                    "system_id": "support_platform",
                    "resource_id": support_res["rid"],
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
                    "resource_id": tombstone_res["rid"],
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
                    "resource_id": flow_res["rid"],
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
                    "resource_id": backup_res["rid"],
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
        account_res = next((r for r in unique if r["sys"] == "account_service"), None)
        if account_res:
            verification.append(
                {
                    "step_no": step_no,
                    "phase": "VERIFICATION",
                    "system_id": "account_service",
                    "resource_id": account_res["rid"],
                    "operation": "VERIFY_RECORD_ABSENT",
                    "state": "ABSENT",
                    "evidence_id": "",
                }
            )
            step_no += 1
        audit_res = next((r for r in unique if r["sys"] == "security_service"), None)
        if audit_res:
            verification.append(
                {
                    "step_no": step_no,
                    "phase": "VERIFICATION",
                    "system_id": "security_service",
                    "resource_id": audit_res["rid"],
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
print("done")
