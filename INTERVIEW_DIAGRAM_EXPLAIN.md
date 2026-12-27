# INTERVIEW EXPLANATION (Professional + Diagrammatic)

## 1) Problem Statement in Simple Terms
Northstar Shop had a case where a customer was told "deletion complete" but when they tried to sign up again with same email, it said "This email is already registered". 

Investigation found:
- Personal data in secondary DBs, replicas, support attachments, search indexes, analytics, logs, archives, backups
- A sync job recreated data that was deleted from primary account service
- Workflows show "COMPLETE" but ghost data still exists

Goal: Build an AI-powered deletion-audit agent that can prove if data is TRULY gone or not. If not, give ordered remediation. If yes, give proof.

## 2) Approach (Diagrammatic View)
```
Input: dataset/deletion_requests.csv (case_id,email,requested_at,reported_status,reported_at,audit_at,request_text)
                ↓
Step 1: Check if it's a REAL deletion request
                ↓
Step 2: Identity Resolution (current + historical)
                ↓
Step 3: Evidence Collection (filter by audit_at <= cutoff)
                ↓
Step 4: Correlation (match user -> resources across systems)
                ↓
Step 5: Apply deletion_rules.csv
                ↓
Step 6: Decide COMPLETE / INCOMPLETE / NOT_APPLICABLE
                ↓
Output: output.csv (case_id,deletion_status,steps_json) with FINDING -> REMEDIATION -> VERIFICATION
```

## 3) How I Solved It

### A) Intent Check
First, I look at `request_text`. 
- If it says delete/erase/suppression/close account -> treat as deletion
- If it says access/correction/export/opt-out/portability -> `NOT_APPLICABLE` with steps `[]`

### B) Identity Resolution
I need to know "who" this is.
- `user_identities.csv` -> current snapshot (user_id, email, name, phone, email_hash)
- `user_audit_log.csv` -> track old/new emails over time
- I build a UNION of all emails tied to that `user_id`
- Use word-boundary regex (`\bemail\b`) so `user_18` doesn't match `user_189`

### C) Evidence Filtering by Time
"Reconstruct state AT `audit_at`"
- Use `evidence_files.csv` as manifest (file_id, file_path, source, captured_at)
- ONLY take files where `captured_at <= audit_at`
- Never use evidence created after audit_at
- `reported_status` is just a claim

### D) Find All Copies
I parse everything in `dataset/evidence/`:
- **SQL** (tables, snapshots, replicas) -> find customer_profiles, support, search, analytics, backups, data_flow, tombstones, audit tables
- **JSON** -> walk structure to find resource_id linked to user
- **LOG/TXT** -> grep for resource IDs + user identifiers (customer handover style files)
- **Cross-check** `system_activity.csv` up to audit_at

Resources I look for: `account_*`, `backup_*`, `data_flow_*`, `search_*`, `support_*`, `export_*`, `analytics_*`, `tombstone_*`, `audit_record_*`

### E) Apply Policy (deletion_rules.csv)
For each resource, see what rule says:
- **DELETE** -> must be completely removed
- **REDACT** -> remove direct identifiers but maybe keep record
- **ANONYMIZE** -> unlink from user irreversibly
- **RETAIN** -> must keep as is
- **ACCOUNT_TOMBSTONE** -> keep ONLY stable internal user reference. Remove name/email/phone/email_hash

### F) Decide Status
- **NOT_APPLICABLE** -> request not for deletion
- **COMPLETE** -> All relevant copies done as per rule. No active sync/import/restore can recreate prohibited data. Retained records ok. Only VERIFICATION steps citing evidence proving compliant state.
- **INCOMPLETE** -> Any remaining copy/exposed PII/active data_flow/restore risk. Must show FINDING (evidence), REMEDIATION (fix), VERIFICATION (check after fix)

### G) Build Steps
Phases in order: `FINDING` -> `REMEDIATION` -> `VERIFICATION`

Allowed operations:
- FINDING: REPORT_REMAINING_RECORD, REPORT_EXPOSED_PII, REPORT_ACTIVE_DATA_FLOW, REPORT_RESTORE_RISK
- REMEDIATION: DELETE_RECORD, REDACT_RECORD, ANONYMIZE_RECORD, DISABLE_DATA_FLOW, BLOCK_RESTORE
- VERIFICATION: VERIFY_RECORD_ABSENT, VERIFY_RECORD_REDACTED, VERIFY_RECORD_ANONYMIZED, VERIFY_DATA_FLOW_DISABLED, VERIFY_RESTORE_BLOCKED, VERIFY_RECORD_PRESENT

**Rule:** Findings cite existing evidence (`evidence_id`). Remediation and post-remediation verification use `""` because they are planned actions.

## 4) Connection to Real World (Leak Example)
This matches real incidents like old PHP/WordPress sites, forgotten backups, logs, cached data, cookie/session stores.
- Primary account deleted but backups restored old data
- Search index still had user info
- Support tickets/emails kept PII
- Sync jobs pushed deleted data back
- Analytics retained identifiable profiles

My agent mimics what a real DPO/GDPR deletion audit would do: trace every copy, check time, apply policy, find recreation paths, give a remediation plan and proof of deletion.

## 5) My Answer to "Give me a 2-minute pitch"
Keep this natural:

*"The problem is 'ghost data'. A user is told deletion is complete, but traces remain in backups, replicas, logs, search, support, analytics and can be recreated by sync/restore jobs. 
I built a deterministic deletion-audit agent. First I check if it's actually a deletion request. I resolve the user using current and historical emails with word-boundary matching. I only look at evidence captured at or before `audit_at`, parse SQL/JSON/logs/text to find all linked resources, and also check `system_activity` for active flows and restore risks. I apply `deletion_rules.csv` for each resource. If everything is clean with no way to recreate data, it's COMPLETE with evidence-backed verification. If anything remains or is exposed, it's INCOMPLETE with FINDING, REMEDIATION and VERIFICATION in order. I output 518 rows to `output.csv` in the exact schema."*
