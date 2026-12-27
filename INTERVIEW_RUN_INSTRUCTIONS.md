# How To Run The Solution (For Interview)

## Quick Answer
"If required to run, go to the repo root, run `python3 code/main.py`. It reads from `dataset/` and writes `output.csv` at the repo root."

## Detailed Answer If Asked
"My solution is in `code/`. The entry point is `code/main.py`. 

Steps:
1. `cd <repo-root>`
2. `python3 code/main.py`
3. It will read all files from `dataset/` (deletion_requests.csv, user_identities.csv, user_audit_log.csv, system_activity.csv, deletion_rules.csv, evidence_files.csv and evidence/*)
4. It produces `output.csv` at the repository root with exactly `case_id,deletion_status,steps_json` for all 518 cases."

## If They Want To See Files
- `code/main.py` - entry point
- `code/solver.py` - core logic (identity resolution, evidence filtering by audit_at, parsing, rule application, step generation)
- `README.md` - setup and run instructions
- `evaluation/` - evaluation_report.md and usage_report.md

## One Line To Say
"Run `python3 code/main.py` from repo root. It uses only files under `dataset/`, enforces `audit_at` cutoff, applies `deletion_rules.csv`, and outputs `output.csv` sorted by `case_id`."
