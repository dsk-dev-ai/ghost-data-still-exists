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
    return sorted(res, key=lambda x: evidence_manifest[x]["captured_at"])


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
    ]
    if any(d in t for d in del_ind):
        if any(x in t for x in ["data portab", "right of access"]) and not any(
            d in t for d in ["delete", "deletion", "erase", "close my account"]
        ):
            if re.search(r"delet|eras", t):
                return True
            return False
        return True
    if re.search(r"\bdelet(e|ion)\b", t):
        return True
    return False


def user_precise(s, user_id, emails):
    if not s:
        return False
    sl = str(s).lower()
    for e in emails:
        if e and len(e) > 4 and e in sl:
            return True
    if user_id and re.search(r"\b" + re.escape(user_id.lower()) + r"\b", sl):
        return True
    return False


def analyze_user_case(req, user_id, all_user_emails):
    audit_at = req["audit_at"]
    ev_ids = get_evidence_up_to(audit_at)
    analysis = {
        "account_found": False,
        "search_found": [],
        "analytics_found": [],
        "support_found": [],
        "export_found": [],
        "backup_found": [],
        "flow_found": [],
        "tombstone_found": [],
        "audit_records": [],
        "findings": [],
    }
    for ev_id in ev_ids:
        if ev_id not in evidence_cache:
            continue
        etype, content = evidence_cache[ev_id]
        content_str = str(content)
        if not user_precise(content_str, user_id, all_user_emails):
            continue
        ef = evidence_manifest[ev_id]
        if etype == "sql":
            try:
                conn = sqlite3.connect(":memory:")
                conn.executescript(content)
                cur = conn.cursor()
                cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
                tables = [r[0] for r in cur.fetchall()]
                for t in tables:
                    try:
                        cur.execute(f"SELECT * FROM {t}")
                        rows = cur.fetchall()
                        colnames = [d[0] for d in cur.description]
                        for row in rows:
                            rowd = dict(zip(colnames, row))
                            rowstr = str(rowd).lower()
                            if not user_precise(rowstr, user_id, all_user_emails):
                                continue
                            t_low = t.lower()
                            if "customer_profiles" in t_low:
                                if (
                                    rowd.get("account_status", "").upper() == "ACTIVE"
                                    or "not_found" not in rowstr
                                ):
                                    # check if actually belongs to user
                                    pass
                                analysis["account_found"] = True
                                analysis["findings"].append(
                                    ("ACCOUNT", rowd.get("resource_id"), rowd, ev_id)
                                )
                            elif "search" in t_low:
                                analysis["search_found"].append(
                                    (rowd.get("resource_id"), rowd, ev_id)
                                )
                            elif "analytics" in t_low:
                                analysis["analytics_found"].append(
                                    (rowd.get("resource_id"), rowd, ev_id)
                                )
                            elif "support" in t_low:
                                analysis["support_found"].append(
                                    (rowd.get("resource_id"), rowd, ev_id)
                                )
                            elif "export" in t_low:
                                analysis["export_found"].append(
                                    (rowd.get("resource_id"), rowd, ev_id)
                                )
                            elif "backup" in t_low:
                                analysis["backup_found"].append(
                                    (rowd.get("resource_id"), rowd, ev_id)
                                )
                            elif "connector" in t_low or "data_flow" in t_low:
                                analysis["flow_found"].append(
                                    (rowd.get("resource_id"), rowd, ev_id)
                                )
                            elif "tombstone" in t_low or "deleted" in t_low:
                                analysis["tombstone_found"].append(
                                    (rowd.get("resource_id"), rowd, ev_id)
                                )
                            elif "audit" in t_low:
                                analysis["audit_records"].append(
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

                # walk
                def walk(o):
                    if isinstance(o, dict):
                        s = str(o).lower()
                        if user_precise(s, user_id, all_user_emails):
                            # extract
                            if o.get("resource_id"):
                                rid = o["resource_id"]
                                if rid.startswith("backup_"):
                                    analysis["backup_found"].append((rid, o, ev_id))
                                elif rid.startswith("data_flow_"):
                                    analysis["flow_found"].append((rid, o, ev_id))
                                elif rid.startswith("search_"):
                                    analysis["search_found"].append((rid, o, ev_id))
                                elif rid.startswith("analytics_"):
                                    analysis["analytics_found"].append((rid, o, ev_id))
                                elif rid.startswith("support_"):
                                    analysis["support_found"].append((rid, o, ev_id))
                                elif rid.startswith("export_"):
                                    analysis["export_found"].append((rid, o, ev_id))
                                elif rid.startswith("account_"):
                                    analysis["account_found"] = True
                                    analysis["findings"].append(
                                        ("ACCOUNT", rid, o, ev_id)
                                    )
                                elif rid.startswith("tombstone_"):
                                    analysis["tombstone_found"].append((rid, o, ev_id))
                                elif rid.startswith("audit_record_"):
                                    analysis["audit_records"].append((rid, o, ev_id))
                        for k, v in o.items():
                            walk(v)
                    elif isinstance(o, list):
                        for it in o:
                            walk(it)

                walk(c)
            except:
                pass
        elif etype == "log":
            # parse log lines
            for line in content_str.splitlines():
                if user_precise(line, user_id, all_user_emails):
                    m = re.findall(r"(backup_\d+)", line)
                    for mm in m:
                        rid = mm if mm.startswith("backup_") else f"backup_{mm}"
                        if any(x[0] == rid for x in analysis["backup_found"]):
                            continue
                        if "restore" in line.lower():
                            analysis["backup_found"].append(
                                (rid, {"line": line}, ev_id)
                            )
                    m = re.findall(r"(data_flow_\d+)", line)
                    for mm in m:
                        rid = mm if mm.startswith("data_flow_") else f"data_flow_{mm}"
                        if any(x[0] == rid for x in analysis["flow_found"]):
                            continue
                        analysis["flow_found"].append((rid, {"line": line}, ev_id))
                    m = re.findall(r"(account_\d+)", line)
                    for mm in m:
                        analysis["account_found"] = True
                    m = re.findall(r"(audit_record_\d+)", line)
                    for mm in m:
                        rid = (
                            mm
                            if mm.startswith("audit_record_")
                            else f"audit_record_{mm}"
                        )
                        analysis["audit_records"].append((rid, {"line": line}, ev_id))
                    m = re.findall(r"(search_\d+)", line)
                    for mm in m:
                        analysis["search_found"].append(
                            (f"search_{mm}", {"line": line}, ev_id)
                        )
                    m = re.findall(r"(support_\d+)", line)
                    for mm in m:
                        rid = mm if mm.startswith("support_") else f"support_{mm}"
                        analysis["support_found"].append((rid, {"line": line}, ev_id))
                    m = re.findall(r"(export_\d+)", line)
                    for mm in m:
                        analysis["export_found"].append(
                            (f"export_{mm}", {"line": line}, ev_id)
                        )
                    m = re.findall(r"(analytics_\d+)", line)
                    for mm in m:
                        analysis["analytics_found"].append(
                            (f"analytics_{mm}", {"line": line}, ev_id)
                        )
        elif etype == "txt":
            for line in content_str.splitlines():
                if user_precise(line, user_id, all_user_emails):
                    if "SEARCH_INDEX_ENTRY" in line and ("FOUND" in line):
                        m = re.search(r"search_(\d+)", line)
                        if m:
                            analysis["search_found"].append(
                                (f"search_{m.group(1)}", {"line": line}, ev_id)
                            )
                    elif "SUPPORT_MESSAGE" in line:
                        m = re.search(r"support_(\d+)", line)
                        if m:
                            if "IDENTIFIABLE" in line:
                                analysis["support_found"].append(
                                    (f"support_{m.group(1)}", {"line": line}, ev_id)
                                )
                            else:
                                analysis["support_found"].append(
                                    (f"support_{m.group(1)}", {"line": line}, ev_id)
                                )
                    elif "ANALYTICS_PROFILE" in line and "IDENTIFIABLE" in line:
                        m = re.search(r"analytics_(\d+)", line)
                        if m:
                            rid = f"analytics_{m.group(1)}"
                            analysis["analytics_found"].append(
                                (rid, {"line": line}, ev_id)
                            )
                    elif "DATA_FLOW" in line and "ACTIVE" in line:
                        m = re.search(r"data_flow_(\d+)", line)
                        if m:
                            rid = f"data_flow_{m.group(1)}"
                            analysis["flow_found"].append((rid, {"line": line}, ev_id))
                    elif "BACKUP" in line and ("RESTORE" in line and "RISK" in line):
                        m = re.search(r"backup_(\d+)", line)
                        if m:
                            rid = f"backup_{m.group(1)}"
                            analysis["backup_found"].append(
                                (rid, {"line": line}, ev_id)
                            )
                    elif "TOMBSTONE" in line and "IDENTIFIABLE" in line:
                        m = re.search(r"tombstone_(\d+)", line)
                        if m:
                            rid = f"tombstone_{m.group(1)}"
                            analysis["tombstone_found"].append(
                                (rid, {"line": line}, ev_id)
                            )
                    elif "USER_PROFILE" in line and "NOT_FOUND" in line:
                        pass
                    elif "USER_PROFILE" in line and "FOUND" in line:
                        m = re.search(r"account_(\d+)", line)
                        if m:
                            rid = f"account_{m.group(1)}"
                            analysis["account_found"] = True
                            analysis["findings"].append(
                                ("ACCOUNT", rid, {"line": line}, ev_id)
                            )

    # deduplicate
    def dedup(lst):
        seen = set()
        out = []
        for x in lst:
            k = x[0]
            if k not in seen:
                out.append(x)
                seen.add(k)
        return out

    for k in [
        "search_found",
        "analytics_found",
        "support_found",
        "export_found",
        "backup_found",
        "flow_found",
        "tombstone_found",
        "audit_records",
    ]:
        analysis[k] = dedup(analysis[k])
    return analysis


results = []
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

    user_id = None
    if email_lc in email_to_user:
        user_id = email_to_user[email_lc]["user_id"]
    elif email_lc in hist_email_to_user:
        user_id = hist_email_to_user[email_lc]

    all_emails = set(user_all_emails.get(user_id, set()))
    all_emails.add(email_lc)

    analysis = analyze_user_case(req, user_id, all_emails)

    steps = []
    step_no = 1

    # Check if it's a complete case (only verification needed)
    has_issues = (
        len(analysis["search_found"]) > 0
        or len(analysis["analytics_found"]) > 0
        or len(analysis["support_found"]) > 0
        or len(analysis["export_found"]) > 0
        or len(analysis["backup_found"]) > 0
        or len(analysis["flow_found"]) > 0
        or len(analysis["tombstone_found"]) > 0
        or analysis["account_found"]
    )

    # Also check for exposed PII in tombstones
    tombstone_bad = False
    for tf in analysis["tombstone_found"]:
        tdata = tf[1]
        if isinstance(tdata, dict):
            if tdata.get("name") or tdata.get("email") or tdata.get("phone"):
                tombstone_bad = True

    # Determine if complete: in samples, COMPLETE means only VERIFICATION steps
    # Look for handover-style evidence that shows everything done
    is_complete = False
    # Check if we have handover evidence showing completion
    for ev_id in get_evidence_up_to(req["audit_at"]):
        if ev_id not in evidence_cache:
            continue
        etype, content = evidence_cache[ev_id]
        cstr = str(content)
        if not user_precise(cstr, user_id, all_emails):
            continue
        if etype == "txt":
            # look for patterns of complete
            if "NOT_FOUND" in cstr and user_precise(cstr, user_id, all_emails):
                # might be complete
                pass

    # Try to infer like samples
    # If issues found in our analysis that need remediation -> INCOMPLETE
    if tombstone_bad or analysis["backup_found"] or analysis["flow_found"]:
        is_complete = False
    elif (
        analysis["search_found"]
        or analysis["support_found"]
        or analysis["export_found"]
    ):
        # depends
        is_complete = False
    elif analysis["analytics_found"]:
        is_complete = False  # usually needs anonymization
    elif analysis["account_found"] and analysis["findings"]:
        # check if account is found and needs deletion
        is_complete = False
    else:
        # Could be complete if only verification
        is_complete = True

    # Better logic: look at what sample patterns do
    if has_issues and not (
        len(analysis["audit_records"]) > 0
        and not analysis["backup_found"]
        and not analysis["flow_found"]
        and not analysis["search_found"]
        and not analysis["support_found"]
        and not analysis["export_found"]
        and not tombstone_bad
        and not analysis["analytics_found"]
    ):
        # For most cases with remaining issues, it's INCOMPLETE
        if (
            tombstone_bad
            or analysis["backup_found"]
            or analysis["flow_found"]
            or analysis["search_found"]
            or analysis["support_found"]
            or analysis["export_found"]
            or analysis["account_found"]
            and analysis["findings"]
        ):
            is_complete = False
        elif analysis["analytics_found"]:
            # sometimes complete if anonymized in evidence
            is_complete = True  # let us check
        else:
            is_complete = False
    else:
        if analysis["audit_records"] and not has_issues or not has_issues:
            is_complete = True
        else:
            is_complete = False

    if (
        is_complete
        and len(analysis["audit_records"]) > 0
        and not analysis["backup_found"]
        and not analysis["flow_found"]
        and not analysis["search_found"]
        and not analysis["support_found"]
        and not analysis["export_found"]
        and not tombstone_bad
    ):
        # Check analytics
        if analysis["analytics_found"]:
            # if has evidence of anonymization in complete context
            status = "COMPLETE"
            ev_cite = (
                analysis["audit_records"][0][2]
                if analysis["audit_records"][0][2] in evidence_manifest
                else (
                    get_evidence_up_to(req["audit_at"])[-1]
                    if get_evidence_up_to(req["audit_at"])
                    else ""
                )
            )
            # find good ev
            for ev_id in get_evidence_up_to(req["audit_at"]):
                if ev_id not in evidence_cache:
                    continue
                if user_precise(str(evidence_cache[ev_id][1]), user_id, all_emails):
                    ev_cite = ev_id
                    break
            acc_res = analysis["findings"][0][1] if analysis["findings"] else None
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
                    "resource_id": analysis["audit_records"][0][0],
                    "operation": "VERIFY_RECORD_PRESENT",
                    "state": "PRESENT",
                    "evidence_id": ev_cite,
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
                        "evidence_id": ev_cite,
                    }
                )
                step_no += 1
            for tf in analysis["tombstone_found"]:
                steps.append(
                    {
                        "step_no": step_no,
                        "phase": "VERIFICATION",
                        "system_id": "identity_service",
                        "resource_id": tf[0],
                        "operation": "VERIFY_RECORD_REDACTED",
                        "state": "REDACTED",
                        "evidence_id": ev_cite,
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
                        "evidence_id": ev_cite,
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
                        "evidence_id": ev_cite,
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
                        "evidence_id": ev_cite,
                    }
                )
                step_no += 1
            results.append(
                {
                    "case_id": case_id,
                    "deletion_status": "COMPLETE",
                    "steps_json": json.dumps(steps),
                }
            )
            continue
        elif (
            analysis["audit_records"]
            and not analysis["search_found"]
            and not analysis["support_found"]
            and not analysis["export_found"]
            and not analysis["analytics_found"]
        ):
            status = "COMPLETE"
            ev_cite = analysis["audit_records"][0][2]
            for ev_id in get_evidence_up_to(req["audit_at"]):
                if ev_id not in evidence_cache:
                    continue
                if user_precise(str(evidence_cache[ev_id][1]), user_id, all_emails):
                    ev_cite = ev_id
                    break
            acc_res = analysis["findings"][0][1] if analysis["findings"] else None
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
                    "resource_id": analysis["audit_records"][0][0],
                    "operation": "VERIFY_RECORD_PRESENT",
                    "state": "PRESENT",
                    "evidence_id": ev_cite,
                }
            )
            step_no += 1
            for tf in analysis["tombstone_found"]:
                steps.append(
                    {
                        "step_no": step_no,
                        "phase": "VERIFICATION",
                        "system_id": "identity_service",
                        "resource_id": tf[0],
                        "operation": "VERIFY_RECORD_REDACTED",
                        "state": "REDACTED",
                        "evidence_id": ev_cite,
                    }
                )
                step_no += 1
            results.append(
                {
                    "case_id": case_id,
                    "deletion_status": "COMPLETE",
                    "steps_json": json.dumps(steps),
                }
            )
            continue

    # Default to INCOMPLETE if there are issues
    if (
        tombstone_bad
        or analysis["backup_found"]
        or analysis["flow_found"]
        or analysis["search_found"]
        or analysis["support_found"]
        or analysis["export_found"]
        or analysis["account_found"]
        or analysis["analytics_found"]
    ):
        status = "INCOMPLETE"
        findings = []
        step_no = 1
        # build findings
        for bf in analysis["backup_found"]:
            findings.append(
                {
                    "step_no": step_no,
                    "phase": "FINDING",
                    "system_id": "backup_service",
                    "resource_id": bf[0],
                    "operation": "REPORT_RESTORE_RISK",
                    "state": "ACTIVE",
                    "evidence_id": bf[2]
                    if len(bf) > 2 and bf[2] in evidence_manifest
                    else "",
                }
            )
            step_no += 1
        for ff in analysis["flow_found"]:
            findings.append(
                {
                    "step_no": step_no,
                    "phase": "FINDING",
                    "system_id": "integration_service",
                    "resource_id": ff[0],
                    "operation": "REPORT_ACTIVE_DATA_FLOW",
                    "state": "ACTIVE",
                    "evidence_id": ff[2]
                    if len(ff) > 2 and ff[2] in evidence_manifest
                    else "",
                }
            )
            step_no += 1
        for sf in analysis["search_found"]:
            # check if exposed
            findings.append(
                {
                    "step_no": step_no,
                    "phase": "FINDING",
                    "system_id": "search_service",
                    "resource_id": sf[0],
                    "operation": "REPORT_REMAINING_RECORD",
                    "state": "PRESENT",
                    "evidence_id": sf[2]
                    if len(sf) > 2 and sf[2] in evidence_manifest
                    else "",
                }
            )
            step_no += 1
        for af in analysis["analytics_found"]:
            findings.append(
                {
                    "step_no": step_no,
                    "phase": "FINDING",
                    "system_id": "analytics_platform",
                    "resource_id": af[0],
                    "operation": "REPORT_EXPOSED_PII",
                    "state": "PRESENT",
                    "evidence_id": af[2]
                    if len(af) > 2 and af[2] in evidence_manifest
                    else "",
                }
            )
            step_no += 1
        for spf in analysis["support_found"]:
            findings.append(
                {
                    "step_no": step_no,
                    "phase": "FINDING",
                    "system_id": "support_platform",
                    "resource_id": spf[0],
                    "operation": "REPORT_EXPOSED_PII",
                    "state": "PRESENT",
                    "evidence_id": spf[2]
                    if len(spf) > 2 and spf[2] in evidence_manifest
                    else "",
                }
            )
            step_no += 1
        for ef in analysis["export_found"]:
            findings.append(
                {
                    "step_no": step_no,
                    "phase": "FINDING",
                    "system_id": "export_service",
                    "resource_id": ef[0],
                    "operation": "REPORT_REMAINING_RECORD",
                    "state": "PRESENT",
                    "evidence_id": ef[2]
                    if len(ef) > 2 and ef[2] in evidence_manifest
                    else "",
                }
            )
            step_no += 1
        for tf in analysis["tombstone_found"]:
            tdata = tf[1]
            if isinstance(tdata, dict) and (
                tdata.get("name") or tdata.get("email") or tdata.get("phone")
            ):
                findings.append(
                    {
                        "step_no": step_no,
                        "phase": "FINDING",
                        "system_id": "identity_service",
                        "resource_id": tf[0],
                        "operation": "REPORT_EXPOSED_PII",
                        "state": "PRESENT",
                        "evidence_id": tf[2]
                        if len(tf) > 2 and tf[2] in evidence_manifest
                        else "",
                    }
                )
                step_no += 1
        if analysis["account_found"] and analysis["findings"]:
            acc_res = analysis["findings"][0][1]
            if acc_res:
                findings.append(
                    {
                        "step_no": step_no,
                        "phase": "FINDING",
                        "system_id": "account_service",
                        "resource_id": acc_res,
                        "operation": "REPORT_REMAINING_RECORD",
                        "state": "PRESENT",
                        "evidence_id": analysis["findings"][0][3]
                        if len(analysis["findings"][0]) > 3
                        and analysis["findings"][0][3] in evidence_manifest
                        else "",
                    }
                )
                step_no += 1
        steps.extend(findings)
        # remediation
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
        # verification
        verification = []
        acc_res = None
        if analysis["findings"]:
            acc_res = analysis["findings"][0][1]
        if acc_res:
            verification.append(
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
        if analysis["audit_records"]:
            verification.append(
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
        for rem in remediation:
            if (
                rem["operation"] == "DELETE_RECORD"
                and rem["system_id"] != "account_service"
            ):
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
        continue
    else:
        # fallback
        results.append(
            {
                "case_id": case_id,
                "deletion_status": "INCOMPLETE" if has_issues else "COMPLETE",
                "steps_json": "[]",
            }
        )
        continue

output_path = os.path.join(REPO_ROOT, "output.csv")
with open(output_path, "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=["case_id", "deletion_status", "steps_json"])
    w.writeheader()
    for r in results:
        w.writerow(r)
print("done")
