# AI Judge Interview Prep - Ghost Data Still Exists

## 1) Quick Pitch
"I built a deterministic deletion-audit agent. For every case in `dataset/deletion_requests.csv`, I resolve the subject's identity (current + historical), filter evidence strictly by `audit_at`, find remaining copies and recreation risks, apply `deletion_rules.csv`, and output `case_id,deletion_status,steps_json` with steps ordered `FINDING -> REMEDIATION -> VERIFICATION` in the exact schema."

## 2) Key Topics & Answers

### Identity Resolution
- **Approach:** Build a union of emails for the resolved `user_id` from `user_identities.csv` (current snapshot) and `user_audit_log.csv` (old/new values). Also consider the request `email` even if historical.
- **Matching:** Use word-boundary regex (`\b...\b`) to avoid collisions like `user_18` vs `user_189`.
- **Why:** The request email may be outdated. Many systems still reference historical emails/identifiers.
- **Sources:** `user_identities.csv`, `user_audit_log.csv`

### Evidence Filtering by `audit_at`
- **Rule:** Only read evidence where `evidence_files.csv.captured_at <= audit_at`. 
- **Claims vs proof:** `reported_status`/workflow messages are treated as claims. I reconstruct the true state from actual evidence.
- **Time travel safe:** I never use evidence captured after `audit_at` for that case.
- **Sources:** `evidence_files.csv` + all files under `dataset/evidence/` (SQL/JSON/LOG/TXT/PDF/PNG)

### Tombstones (ACCOUNT_TOMBSTONE)
- **Policy:** An `ACCOUNT_TOMBSTONE` must keep only the stable internal user reference. Direct identifiers like `name`, `email`, `phone`, `email_hash` must be removed/redacted.
- **If exposed:** Treat as `INCOMPLETE`. Add `REPORT_EXPOSED_PII` on `system_id: identity_service` with the `tombstone_*` resource.
- **Remediation:** `REDACT_RECORD` to remove prohibited direct identifiers.
- **Verification:** `VERIFY_RECORD_REDACTED` proving only the permitted stable reference remains.
- **Rule source:** `deletion_rules.csv`

### Active Flows & Backups
- **Active data flows (`data_flow_*`):** If found ACTIVE and linked to the user, it's `REPORT_ACTIVE_DATA_FLOW`. Remediate with `DISABLE_DATA_FLOW` first, verify with `VERIFY_DATA_FLOW_DISABLED`. These can recreate data downstream.
- **Backups/restore risk (`backup_*`):** `REPORT_RESTORE_RISK` -> `BLOCK_RESTORE` -> `VERIFY_RESTORE_BLOCKED`. Must block unsafe restores before changing dependent copies.
- **Order:** Disable/block flows/restores before deleting/redacting dependent records where dependency requires it.
- **Sources:** `system_activity.csv`, logs/SQL/JSON evidence

### COMPLETE vs INCOMPLETE vs NOT_APPLICABLE
- **NOT_APPLICABLE:** Only when `request_text` is clearly for access, correction, export, portability or marketing opt-out with no deletion intent. Steps = `[]`.
- **COMPLETE:** Every relevant copy has required treatment, policy-required retained records remain available, no active sync/import/restore path can recreate prohibited data. For COMPLETE I only add evidence-backed `VERIFICATION` steps citing proof at/before `audit_at`.
- **INCOMPLETE:** Any remaining prohibited copy, exposed identifiers on tombstone, active `data_flow_*`, restore risk on backups, or other policy violations. I must include `FINDING` (cite participant-visible evidence), full ordered `REMEDIATION`, and post-remediation `VERIFICATION` checks. `evidence_id` is empty for remediation and future verification steps.

### Evidence Rules & Phase Order
- **Findings:** Must cite a participant-visible `evidence_id`/source that proves it.
- **Remediation/Future Verification:** `evidence_id` = `""` (work to be done).
- **COMPLETE Verification:** Cite evidence proving compliant state at `audit_at`.
- **Phases:** Strictly `FINDING` -> `REMEDIATION` -> `VERIFICATION`. Never mix order.
- **Operations:** Only use allowed operations/states from the spec. No invented phases/ops/states.
- **Parsing:** Handled SQL snapshots (replicas), JSON, logs, TXT (handover style), and inspected evidence via `evidence_files.csv`.

## 3) Tricky Questions to Expect

- **"Why not trust reported_status?"** -> It's the workflow's claim. I verify against evidence up to `audit_at`.
- **"How do you avoid mixing up users?"** -> Strict identity union + word-boundary matching + linking via resource IDs/hashes/timestamps from evidence.
- **"What if something appears in multiple places?"** -> I treat each relevant copy as a resource and add findings/remediation/verification per resource as needed.
- **"Why empty evidence_id on remediation?"** -> Because those are planned actions to be taken after audit, not proof of current state.
- **"How did you handle the 'INCOMPLETE with []' case?"** -> Fixed by guaranteeing a minimal valid `FINDING->REMEDIATION->VERIFICATION` plan whenever deletion is authorized but issues remain.

## 4) 30-Second Answer
"For each request I first check if it's actually a deletion request. I resolve the user via current+historical identities with word-boundary matching, pull only evidence with captured_at <= audit_at, scan SQL/JSON/logs for linked resources. I apply deletion_rules: tombstones keep only stable reference, active data flows get disabled, backups with restore risk get blocked, analytics/support handled by anonymize/redact/delete as required. If fully compliant -> COMPLETE with evidence-backed VERIFICATION. Else -> INCOMPLETE with findings citing evidence, ordered remediation, and verification checks. All output matches the exact schema, 518 rows, sorted by case_id."
