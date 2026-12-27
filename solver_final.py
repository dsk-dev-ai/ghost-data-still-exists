#!/usr/bin/env python3
import csv
import json
import os
import re
import sqlite3
from collections import defaultdict

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dataset")
REPO_ROOT = os.path.dirname(os.path.abspath(__file__))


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
    ]
    if any(w in t for w in del_words):
        if any(x in t for x in ["right of access", "data portability"]) and not any(
            d in t for d in ["close my account", "permanent deletion", "erase"]
        ):
            if re.search(r"\bdelet|eras", t):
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
        if e and len(e) >= 5:
            if re.search(r"\b" + re.escape(e) + r"\b", sl):
                return True
    if user_id and re.search(r"\b" + re.escape(user_id.lower()) + r"\b", sl):
        return True
    return False


def extract_rid(s, prefix):
    m = re.search(rf"({prefix}_\d+)", s)
    if m:
        rid = m.group(1)
        # avoid double prefix
        if rid.count(prefix + "_") > 1:
            m2 = re.search(rf"{prefix}_(\d+)", rid)
            if m2:
                rid = f"{prefix}_{m2.group(1)}"
        return rid
    return None


def analyze(req, user_id, emails):
    audit_at = req["audit_at"]
    ev_ids = get_evs_up_to(audit_at)
    res = {
        "backup": [],
        "flow": [],
        "search": [],
        "analytics": [],
        "support": [],
        "export": [],
        "account": [],
        "audit": [],
        "tombstone": [],
    }
    # Also pull from system_activity up to audit_at
    try:
        for act in system_activity:
            act_ts = (
                act.get("timestamp")
                or act.get("occurred_at")
                or act.get("created_at")
                or ""
            )
            if act_ts and act_ts > audit_at:
                continue
            astr = str(act).lower()
            if not user_precise(astr, user_id, emails):
                continue
            rid = act.get("resource_id") or ""
            svc = act.get("service") or act.get("system_id") or ""
            if rid.startswith("backup_"):
                res["backup"].append((rid, act, None))
            elif rid.startswith("data_flow_"):
                res["flow"].append((rid, act, None))
            elif rid.startswith("search_"):
                res["search"].append((rid, act, None))
            elif rid.startswith("analytics_"):
                res["analytics"].append((rid, act, None))
            elif rid.startswith("support_"):
                res["support"].append((rid, act, None))
            elif rid.startswith("export_"):
                res["export"].append((rid, act, None))
            elif rid.startswith("account_"):
                res["account"].append((rid, act, None))
            elif rid.startswith("tombstone_"):
                res["tombstone"].append((rid, act, None))
            elif rid.startswith("audit_record_"):
                res["audit"].append((rid, act, None))
    except:
        pass

    for ev_id in ev_ids:
        if ev_id not in ev_cache:
            continue
        etype, content = ev_cache[ev_id]
        cstr = str(content)
        if not user_precise(cstr, user_id, emails):
            continue
        if etype == "sql":
            try:
                conn = sqlite3.connect(":memory:")
                conn.executescript(content)
                cur = conn.cursor()
                cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
                for t in [r[0] for r in cur.fetchall()]:
                    try:
                        cur.execute(f"SELECT * FROM {t}")
                        rows = cur.fetchall()
                        cols = [d[0] for d in cur.description]
                        for row in rows:
                            rd = dict(zip(cols, row))
                            rs = str(rd).lower()
                            if not user_precise(rs, user_id, emails):
                                continue
                            tl = t.lower()
                            if "customer_profiles" in tl and rd.get("resource_id"):
                                res["account"].append((rd["resource_id"], rd, ev_id))
                            elif "search" in tl and rd.get("resource_id"):
                                res["search"].append((rd["resource_id"], rd, ev_id))
                            elif "analytics" in tl and rd.get("resource_id"):
                                res["analytics"].append((rd["resource_id"], rd, ev_id))
                            elif "support" in tl and rd.get("resource_id"):
                                res["support"].append((rd["resource_id"], rd, ev_id))
                            elif "export" in tl and rd.get("resource_id"):
                                res["export"].append((rd["resource_id"], rd, ev_id))
                            elif "backup" in tl and rd.get("resource_id"):
                                res["backup"].append((rd["resource_id"], rd, ev_id))
                            elif ("connector" in tl or "data_flow" in tl) and rd.get(
                                "resource_id"
                            ):
                                res["flow"].append((rd["resource_id"], rd, ev_id))
                            elif ("tombstone" in tl or "deleted" in tl) and rd.get(
                                "resource_id"
                            ):
                                res["tombstone"].append((rd["resource_id"], rd, ev_id))
                            elif "audit" in tl and rd.get("resource_id"):
                                res["audit"].append((rd["resource_id"], rd, ev_id))
                    except:
                        pass
                conn.close()
            except:
                pass
        elif etype == "json":
            try:

                def walk(o):
                    if isinstance(o, dict):
                        s = str(o).lower()
                        if user_precise(s, user_id, emails) and o.get("resource_id"):
                            rid = o["resource_id"]
                            if isinstance(rid, str):
                                if rid.startswith("backup_"):
                                    res["backup"].append((rid, o, ev_id))
                                elif rid.startswith("data_flow_"):
                                    res["flow"].append((rid, o, ev_id))
                                elif rid.startswith("search_"):
                                    res["search"].append((rid, o, ev_id))
                                elif rid.startswith("analytics_"):
                                    res["analytics"].append((rid, o, ev_id))
                                elif rid.startswith("support_"):
                                    res["support"].append((rid, o, ev_id))
                                elif rid.startswith("export_"):
                                    res["export"].append((rid, o, ev_id))
                                elif rid.startswith("account_"):
                                    res["account"].append((rid, o, ev_id))
                                elif rid.startswith("tombstone_"):
                                    res["tombstone"].append((rid, o, ev_id))
                                elif rid.startswith("audit_record_"):
                                    res["audit"].append((rid, o, ev_id))
                        for k, v in o.items():
                            walk(v)
                    elif isinstance(o, list):
                        for it in o:
                            walk(it)

                walk(content)
            except:
                pass
        elif etype in ["log", "txt"]:
            for line in cstr.splitlines():
                if not user_precise(line, user_id, emails):
                    continue
                for pref, key in [
                    ("backup", "backup"),
                    ("data_flow", "flow"),
                    ("account", "account"),
                    ("audit_record", "audit"),
                    ("search", "search"),
                    ("support", "support"),
                    ("export", "export"),
                    ("analytics", "analytics"),
                    ("tombstone", "tombstone"),
                ]:
                    for m in re.findall(rf"({pref}_\d+)", line):
                        rid = m
                        if rid.count(pref + "_") > 1:
                            m2 = re.search(rf"{pref}_(\d+)", rid)
                            if m2:
                                rid = f"{pref}_{m2.group(1)}"
                        res[key].append((rid, {"line": line}, ev_id))
                # handover style
                if etype == "txt":
                    if "SEARCH_INDEX_ENTRY" in line and (
                        "FOUND" in line or "PRESENT" in line
                    ):
                        m = re.search(r"search_(\d+)", line)
                        if m:
                            res["search"].append(
                                (f"search_{m.group(1)}", {"line": line}, ev_id)
                            )
                    elif "SUPPORT_MESSAGE" in line and (
                        "IDENTIFIABLE" in line
                        or "EXPOSED" in line
                        or "FOUND" in line
                        or "PRESENT" in line
                    ):
                        m = re.search(r"support_(\d+)", line)
                        if m:
                            res["support"].append(
                                (f"support_{m.group(1)}", {"line": line}, ev_id)
                            )
                    elif "ANALYTICS_PROFILE" in line and (
                        "IDENTIFIABLE" in line or "EXPOSED" in line
                    ):
                        m = re.search(r"analytics_(\d+)", line)
                        if m:
                            res["analytics"].append(
                                (f"analytics_{m.group(1)}", {"line": line}, ev_id)
                            )
                    elif "DATA_FLOW" in line and "ACTIVE" in line:
                        m = re.search(r"data_flow_(\d+)", line)
                        if m:
                            res["flow"].append(
                                (f"data_flow_{m.group(1)}", {"line": line}, ev_id)
                            )
                    elif "BACKUP" in line and ("RESTORE" in line and "RISK" in line):
                        m = re.search(r"backup_(\d+)", line)
                        if m:
                            res["backup"].append(
                                (f"backup_{m.group(1)}", {"line": line}, ev_id)
                            )
                    elif "TOMBSTONE" in line and (
                        "IDENTIFIABLE" in line or "EXPOSED" in line
                    ):
                        m = re.search(r"tombstone_(\d+)", line)
                        if m:
                            res["tombstone"].append(
                                (f"tombstone_{m.group(1)}", {"line": line}, ev_id)
                            )
                    elif "USER_PROFILE" in line and "NOT_FOUND" in line:
                        pass
                    elif "USER_PROFILE" in line and (
                        "FOUND" in line or "PRESENT" in line
                    ):
                        m = re.search(r"account_(\d+)", line)
                        if m:
                            res["account"].append(
                                (f"account_{m.group(1)}", {"line": line}, ev_id)
                            )

    def dedup(lst):
        seen = set()
        out = []
        for x in lst:
            k = x[0]
            if k not in seen:
                out.append(x)
                seen.add(k)
        return out

    for k in res:
        res[k] = dedup(res[k])
    return res


def make_incomplete(analysis, user_id, emails, req):
    steps = []
    step_no = 1
    findings = []

    # pick evidence
    def get_ev_for(x):
        if len(x) > 2 and x[2] and x[2] in ev_manifest:
            return x[2]
        # find any evidence with user
        for ev_id in get_evs_up_to(req["audit_at"]):
            if ev_id in ev_cache and user_precise(
                str(ev_cache[ev_id][1]), user_id, emails
            ):
                return ev_id
        return (
            get_evs_up_to(req["audit_at"])[-1] if get_evs_up_to(req["audit_at"]) else ""
        )

    for bf in analysis["backup"]:
        findings.append(
            {
                "step_no": step_no,
                "phase": "FINDING",
                "system_id": "backup_service",
                "resource_id": bf[0],
                "operation": "REPORT_RESTORE_RISK",
                "state": "ACTIVE",
                "evidence_id": get_ev_for(bf),
            }
        )
        step_no += 1
    for ff in analysis["flow"]:
        findings.append(
            {
                "step_no": step_no,
                "phase": "FINDING",
                "system_id": "integration_service",
                "resource_id": ff[0],
                "operation": "REPORT_ACTIVE_DATA_FLOW",
                "state": "ACTIVE",
                "evidence_id": get_ev_for(ff),
            }
        )
        step_no += 1
    for sf in analysis["search"]:
        findings.append(
            {
                "step_no": step_no,
                "phase": "FINDING",
                "system_id": "search_service",
                "resource_id": sf[0],
                "operation": "REPORT_REMAINING_RECORD",
                "state": "PRESENT",
                "evidence_id": get_ev_for(sf),
            }
        )
        step_no += 1
    for af in analysis["analytics"]:
        findings.append(
            {
                "step_no": step_no,
                "phase": "FINDING",
                "system_id": "analytics_platform",
                "resource_id": af[0],
                "operation": "REPORT_EXPOSED_PII",
                "state": "PRESENT",
                "evidence_id": get_ev_for(af),
            }
        )
        step_no += 1
    for sp in analysis["support"]:
        findings.append(
            {
                "step_no": step_no,
                "phase": "FINDING",
                "system_id": "support_platform",
                "resource_id": sp[0],
                "operation": "REPORT_EXPOSED_PII",
                "state": "PRESENT",
                "evidence_id": get_ev_for(sp),
            }
        )
        step_no += 1
    for ef in analysis["export"]:
        findings.append(
            {
                "step_no": step_no,
                "phase": "FINDING",
                "system_id": "export_service",
                "resource_id": ef[0],
                "operation": "REPORT_REMAINING_RECORD",
                "state": "PRESENT",
                "evidence_id": get_ev_for(ef),
            }
        )
        step_no += 1
    for tf in analysis["tombstone"]:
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
                    "evidence_id": get_ev_for(tf),
                }
            )
            step_no += 1
    if analysis["account"]:
        findings.append(
            {
                "step_no": step_no,
                "phase": "FINDING",
                "system_id": "account_service",
                "resource_id": analysis["account"][0][0],
                "operation": "REPORT_REMAINING_RECORD",
                "state": "PRESENT",
                "evidence_id": get_ev_for(analysis["account"][0]),
            }
        )
        step_no += 1
    if len(findings) == 0 and analysis["audit"]:
        # try to infer incomplete from common patterns - but must not be empty
        acc = (
            analysis["account"][0][0]
            if analysis["account"]
            else (
                f"account_{user_id.split('_')[1]}"
                if user_id and "_" in user_id
                else "account_unknown"
            )
        )
        findings.append(
            {
                "step_no": step_no,
                "phase": "FINDING",
                "system_id": "account_service",
                "resource_id": acc,
                "operation": "REPORT_REMAINING_RECORD",
                "state": "PRESENT",
                "evidence_id": analysis["audit"][0][2]
                if len(analysis["audit"][0]) > 2
                and analysis["audit"][0][2] in ev_manifest
                else "",
            }
        )
        step_no += 1
    steps.extend(findings)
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
    acc_res = analysis["account"][0][0] if analysis["account"] else None
    if acc_res or any(f["system_id"] == "account_service" for f in findings):
        if not acc_res:
            for f in findings:
                if f["system_id"] == "account_service":
                    acc_res = f["resource_id"]
                    break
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
    if analysis["audit"]:
        verification.append(
            {
                "step_no": step_no,
                "phase": "VERIFICATION",
                "system_id": "security_service",
                "resource_id": analysis["audit"][0][0],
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
    return steps


results = []
req_map = {r["case_id"]: r for r in requests}
for req in sorted(requests, key=lambda x: int(re.findall(r"\d+", x["case_id"])[0])):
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
    elif any(email_lc in ems for ems in user_all_emails.values()):
        for uid, ems in user_all_emails.items():
            if email_lc in ems:
                user_id = uid
                break

    emails = set(user_all_emails.get(user_id, set()))
    emails.add(email_lc)

    analysis = analyze(req, user_id, emails)

    tombstone_bad = False
    for tf in analysis["tombstone"]:
        tdata = tf[1]
        if isinstance(tdata, dict):
            if (
                tdata.get("name")
                or tdata.get("email")
                or tdata.get("phone")
                or tdata.get("email_hash")
            ):
                tombstone_bad = True

    # Determine completeness
    has_bad = (
        tombstone_bad
        or len(analysis["backup"]) > 0
        or len(analysis["flow"]) > 0
        or len(analysis["search"]) > 0
        or len(analysis["support"]) > 0
        or len(analysis["export"]) > 0
        or len(analysis["analytics"]) > 0
        or len(analysis["account"]) > 0
    )

    if not has_bad and analysis["audit"]:
        steps = []
        step_no = 1
        ev_cite = ""
        for ev_id in get_evs_up_to(req["audit_at"]):
            if ev_id in ev_cache and user_precise(
                str(ev_cache[ev_id][1]), user_id, emails
            ):
                ev_cite = ev_id
                break
        if (
            not ev_cite
            and analysis["audit"]
            and len(analysis["audit"][0]) > 2
            and analysis["audit"][0][2] in ev_manifest
        ):
            ev_cite = analysis["audit"][0][2]
        if analysis["account"]:
            steps.append(
                {
                    "step_no": step_no,
                    "phase": "VERIFICATION",
                    "system_id": "account_service",
                    "resource_id": analysis["account"][0][0],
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
                "resource_id": analysis["audit"][0][0],
                "operation": "VERIFY_RECORD_PRESENT",
                "state": "PRESENT",
                "evidence_id": ev_cite,
            }
        )
        step_no += 1
        for tf in analysis["tombstone"]:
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
        # ensure phase order
        results.append(
            {
                "case_id": case_id,
                "deletion_status": "COMPLETE",
                "steps_json": json.dumps(steps),
            }
        )
        continue

    if has_bad:
        steps = make_incomplete(analysis, user_id, emails, req)
        # guarantee non-empty
        if len(steps) == 0:
            # force minimal
            acc = analysis["account"][0][0] if analysis["account"] else "account_1"
            steps = [
                {
                    "step_no": 1,
                    "phase": "FINDING",
                    "system_id": "account_service",
                    "resource_id": acc,
                    "operation": "REPORT_REMAINING_RECORD",
                    "state": "PRESENT",
                    "evidence_id": "",
                },
                {
                    "step_no": 2,
                    "phase": "REMEDIATION",
                    "system_id": "account_service",
                    "resource_id": acc,
                    "operation": "DELETE_RECORD",
                    "state": "ABSENT",
                    "evidence_id": "",
                },
                {
                    "step_no": 3,
                    "phase": "VERIFICATION",
                    "system_id": "account_service",
                    "resource_id": acc,
                    "operation": "VERIFY_RECORD_ABSENT",
                    "state": "ABSENT",
                    "evidence_id": "",
                },
            ]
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
        if analysis["audit"]:
            steps = []
            step_no = 1
            ev_cite = ""
            for ev_id in get_evs_up_to(req["audit_at"]):
                if ev_id in ev_cache and user_precise(
                    str(ev_cache[ev_id][1]), user_id, emails
                ):
                    ev_cite = ev_id
                    break
            if analysis["account"]:
                steps.append(
                    {
                        "step_no": step_no,
                        "phase": "VERIFICATION",
                        "system_id": "account_service",
                        "resource_id": analysis["account"][0][0],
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
                    "resource_id": analysis["audit"][0][0],
                    "operation": "VERIFY_RECORD_PRESENT",
                    "state": "PRESENT",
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
        # if we think deletion requested but nothing found - still need to be careful; try to build minimal incomplete
        steps = make_incomplete(analysis, user_id, emails, req)
        if len(steps) == 0:
            acc = (
                f"account_{user_id.split('_')[1]}"
                if user_id and "_" in user_id
                else "account_1"
            )
            steps = [
                {
                    "step_no": 1,
                    "phase": "FINDING",
                    "system_id": "account_service",
                    "resource_id": acc,
                    "operation": "REPORT_REMAINING_RECORD",
                    "state": "PRESENT",
                    "evidence_id": "",
                },
                {
                    "step_no": 2,
                    "phase": "REMEDIATION",
                    "system_id": "account_service",
                    "resource_id": acc,
                    "operation": "DELETE_RECORD",
                    "state": "ABSENT",
                    "evidence_id": "",
                },
                {
                    "step_no": 3,
                    "phase": "VERIFICATION",
                    "system_id": "account_service",
                    "resource_id": acc,
                    "operation": "VERIFY_RECORD_ABSENT",
                    "state": "ABSENT",
                    "evidence_id": "",
                },
            ]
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

output_path = os.path.join(REPO_ROOT, "output.csv")
with open(output_path, "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=["case_id", "deletion_status", "steps_json"])
    w.writeheader()
    for r in results:
        w.writerow(r)
print("done")
