# GhostTrace — Product Plan

> A continuous deletion-audit and erasure-proof platform. It proves whether a person's data is
> actually gone across every system — not just whether a workflow marked the ticket "complete".

This plan turns the Ghost Data challenge work into a real, sellable product.

---

## 1. Executive Summary

**Product:** GhostTrace — the "proof layer" for data deletion.

**One-liner:** Connect your systems once; GhostTrace finds every copy of a person's data,
proves what still exists, safely orchestrates the erasure, and issues a signed certificate
that the deletion is truly complete.

**Why now:** GDPR Art. 17, CCPA/CPRA, LGPD, PIPL and similar laws all require provable
erasure. Regulators fine up to 4% of global turnover. Most companies can delete from the
primary app but have no idea what remains in replicas, caches, search indexes, warehouses,
logs, SaaS tools, exports and backups — or that a sync/restore job can resurrect it.

**Buyer:** Privacy/Legal Ops, Security/Compliance, Data Platform teams at mid-market and
enterprise SaaS, e-commerce, fintech and healthcare.

**Category:** Deletion verification / erasure attestation. Complementary to DSAR
orchestration platforms (OneTrust, Transcend, DataGrail) — GhostTrace is the proof engine
underneath them.

---

## 2. Problem

A deletion request is "done" when:

1. every relevant copy received the treatment the policy requires;
2. no active sync, import or restore path can recreate the data;
3. retained records contain only permitted identifiers; and
4. records that must be retained remain available.

Real failures:

- Primary DB deleted, replica / read model / cache still holds PII.
- Search index (Elasticsearch/OpenSearch) still returns the user.
- Analytics warehouse (Snowflake/BigQuery) still has identifiable rows.
- Logs (Splunk/Datadog/CloudWatch) still contain email/phone in plaintext.
- Object storage exports and attachments remain.
- SaaS tools (Zendesk, Salesforce, HubSpot, Mailchimp) keep copies.
- CDC/sync jobs (Fivetran, Debezium) re-push deleted rows.
- Backups restore the "deleted" user after a failover or DR test.
- Account tombstone still exposes name/email/phone/hash instead of only the stable ID.

Result: "This email is already registered" — and a $2.4M incident like the challenge story.

---

## 3. What GhostTrace Does

For each subject (data subject / user), GhostTrace:

1. **Resolves identity** across current and historical identifiers (emails, phones, hashes,
   external IDs) into one identity graph.
2. **Discovers every copy** through read-only connectors, as of a chosen `audit_at` time.
3. **Matches resources** to the subject using deterministic keys first, then probabilistic
   matching with confidence scores.
4. **Applies policy** (`delete / redact / anonymize / retain / tombstone`) per category.
5. **Plans remediation** in a safe, dependency-aware order.
6. **Executes** with approvals, idempotency, dry-run and rollback-safe sagas.
7. **Verifies** the final state and issues a signed, evidence-linked **attestation**.
8. **Monitors continuously** for resurrection, drift and new copies.

**Core promise: prove, don't claim.**

---

## 4. Design Principles

1. **Evidence over status.** Workflow statuses are claims; only evidence proves state.
2. **Time-travel correctness.** Answers are computed for a specific `audit_at`; evidence
   captured after it must never change the result.
3. **Read-only by default.** Write actions are explicit, scoped, approved and reversible.
4. **Least privilege.** Connectors get the minimum permissions to find and act on one subject.
5. **Idempotent and safe.** Every action can run twice harmlessly; destructive steps support
   dry-run and two-person approval.
6. **Immutable proof.** Evidence is append-only (WORM), hash-chained, and exportable.
7. **Policy-as-code.** Versioned rules, testable, auditable.
8. **Deterministic where possible.** Same inputs → same plan → same result.

---

## 5. Architecture

```
                            ┌──────────────────────────────┐
                            │        Control Plane         │
                            │  API · UI · Auth · Scheduler │
                            └──────────────┬───────────────┘
                                           │
        ┌──────────────────────────────────┼──────────────────────────────────┐
        │                                  │                                  │
┌───────▼────────┐              ┌──────────▼─────────┐              ┌─────────▼────────┐
│ Identity Graph │              │  Policy Engine     │              │ Remediation      │
│ (resolution)   │              │  (OPA/CEL rules)   │              │ Orchestrator     │
└───────┬────────┘              └──────────┬─────────┘              │ (Temporal saga)  │
        │                                  │                        └─────────┬────────┘
        │                                  │                                  │
        └──────────────┬───────────────────┴──────────────┬───────────────────┘
                       │                                  │
              ┌────────▼─────────┐              ┌─────────▼──────────┐
              │  Evidence Store  │              │  Connector Runtime │
              │  (WORM / hashes) │              │  (workers, sandbox)│
              └──────────────────┘              └─────────┬──────────┘
                       │                                  │
              ┌────────▼─────────┐              ┌─────────▼──────────────────────────┐
              │  Audit Ledger    │              │ Connectors: Postgres, S3, ES,      │
              │  (hash chain)    │              │ Snowflake, Zendesk, Salesforce,    │
              └──────────────────┘              │ Kafka, Splunk, backups, ...        │
                                                └────────────────────────────────────┘
```

**Deployment modes**

- **SaaS** (default) with customer-owned connector agents for data residency.
- **VPC / self-hosted** for regulated customers (no data leaves their cloud).

---

## 6. Components

### 6.1 Identity Resolution Service
- Inputs: request email/phone/external ID, `user_identities` snapshot, identifier history.
- Builds a union of identifiers per subject with `valid_from` / `valid_to` intervals.
- Deterministic matching on exact normalized identifiers and hashes.
- Probabilistic matching (name+dob+address, fuzzy email) only with configurable thresholds.
- Produces a `SubjectGraph` with confidence and provenance.

### 6.2 Discovery / Evidence Collectors
- Read-only scans per connector, run in parallel.
- Each resource gets a `Snapshot` (state + `captured_at` + content hash + provenance).
- Bitemporal storage: we can answer "what did system X look like at `audit_at`?"

### 6.3 Policy Engine
- Policy-as-code (OPA/Rego or CEL) with versioned rule packs.
- Categories: PRIMARY_ACCOUNT, REPLICA, SEARCH_INDEX, ANALYTICS, SUPPORT, EXPORT, LOG,
  ARCHIVE, BACKUP, TOMBSTONE, AUDIT_TRAIL, LEGAL_HOLD.
- Actions: DELETE, REDACT, ANONYMIZE, RETAIN, TOMBSTONE.
- Supports jurisdiction overrides (GDPR vs CCPA vs sector rules) and legal hold.

### 6.4 Findings & Planner
- Produces findings: `REMAINING_RECORD`, `EXPOSED_PII`, `ACTIVE_DATA_FLOW`,
  `RESTORE_RISK`, `MISSING_RETAINED_RECORD`.
- Builds a **topologically ordered** remediation plan:
  1. disable data flows,
  2. block unsafe restores,
  3. process downstream copies,
  4. process source records,
  5. redact/anonymize retained or tombstoned records.
- Enforces safety invariants (see §8) and marks each step destructive/safe.

### 6.5 Remediation Orchestrator
- Temporal-style durable sagas; every step idempotent with compensation.
- Modes: `plan` (dry run) → `approve` → `execute` → `verify`.
- Risk tiers: auto-approve (search delete), human approve (warehouse delete),
  two-person approve (backup block / destructive).

### 6.6 Verification & Attestation
- Re-scans the exact resources and asserts expected final state.
- Produces a signed certificate: subject (pseudonymized), scope of systems, findings,
  actions, before/after hashes, timestamp, signer, policy version.
- Exportable as PDF + JSON for regulators/auditors.

### 6.7 Continuous Monitoring
- Scheduled re-scans for handled subjects.
- Detects resurrection (data reappears), drift, new connectors, policy changes.
- Alerts on new copies discovered post-deletion.

### 6.8 Audit Ledger
- Append-only, hash-chained log of every finding, decision, approval and action.
- Optional Merkle anchoring (e.g., to an external timestamp authority).

---

## 7. Data Model (core entities)

| Entity | Key fields |
|---|---|
| Tenant | id, name, region, plan |
| Subject | id, tenant_id, status |
| Identifier | id, subject_id, type, value_hash, valid_from, valid_to, source |
| Request | id, subject_id, intent, requested_at, audit_at, jurisdiction, status |
| Policy | id, version, jurisdiction, ruleset |
| Category | code, description |
| Connector | id, type, config_ref, capabilities, health |
| Resource | id, connector_id, system_id, category, external_id, state |
| Snapshot | id, resource_id, captured_at, content_hash, payload_ref |
| Finding | id, request_id, resource_id, operation, state, evidence_id, confidence |
| Plan | id, request_id, version, status |
| Action | id, plan_id, order, operation, target, risk, status, idempotency_key |
| Verification | id, action_id, expected_state, actual_state, passed, evidence_id |
| Evidence | id, hash, captured_at, source, storage_ref, provenance |
| Attestation | id, request_id, scope, signature, issued_at, pdf_ref |
| Flow | id, source, dest, status, owner |
| Backup | id, system, restore_policy, blocked |

---

## 8. Connector SDK

Every connector implements a small, safe contract.

```python
class Connector(Protocol):
    def capabilities(self) -> Capabilities: ...
    def discover(self, subject: SubjectGraph) -> list[ResourceRef]: ...
    def snapshot(self, ref: ResourceRef, as_of: datetime) -> Snapshot: ...
    def remediate(self, ref: ResourceRef, action: Action) -> ActionResult: ...
    def verify(
        self, ref: ResourceRef, expected: ExpectedState
    ) -> VerificationResult: ...
    def disable_flow(self, flow: FlowRef) -> ActionResult: ...
    def block_restore(self, backup: BackupRef) -> ActionResult: ...
```

Connectors are sandboxed workers with scoped, short-lived credentials. Each declares which
capabilities it supports (discover/delete/redact/anonymize/disable-flow/block-restore/verify),
so the planner never asks for something a system cannot do.

**MVP connectors:** PostgreSQL, S3, Elasticsearch/OpenSearch, Snowflake, Zendesk, generic
REST. **Later:** Salesforce, HubSpot, Kafka, Splunk/Datadog, BigQuery, MongoDB, Redis,
Salesforce Marketing, Braze, Segment, Fivetran/Debezium state.

---

## 9. Core Workflow

```
DSAR intake (API/webhook/email)
        │
        ▼
[1] Intent classification  ── not a deletion? ──► NOT_APPLICABLE + close with reason
        │ deletion
        ▼
[2] Identity resolution (current + historical, as-of audit_at)
        │
        ▼
[3] Parallel discovery across connectors (read-only, time-bounded)
        │
        ▼
[4] Policy evaluation → findings (present / exposed / active flow / restore risk)
        │
        ▼
[5] Plan generation (safety-ordered, risk-tiered, dry-run)
        │
        ▼
[6] Approval (auto / human / two-person by risk)
        │
        ▼
[7] Execution (durable saga, idempotent, compensating actions)
        │
        ▼
[8] Verification + signed attestation
        │
        ▼
[9] Continuous monitoring (resurrection & drift alerts)
```

**Result states:** `COMPLETE` (verified), `INCOMPLETE` (findings/risks remain),
`NOT_APPLICABLE` (not a deletion request), plus operational states
`PENDING_APPROVAL`, `EXECUTING`, `FAILED`, `ON_HOLD`.

---

## 10. Safety & Ordering Rules (non-negotiable)

1. Disable data flows **before** deleting downstream copies.
2. Block unsafe restores **before** touching backup-dependent data.
3. Process downstream copies **before** source records when a dependency exists.
4. Never delete records under legal hold or policy-mandated retention.
5. Tombstones keep only the stable internal reference; redact name/email/phone/hash.
6. Every destructive action: dry-run first, idempotency key, approval, audit record.
7. Verify after every action; fail closed if verification cannot run.
8. All connector credentials are scoped, short-lived, and never logged.

---

## 11. Security & Compliance

- Read-only by default; write scopes requested per connector and per action.
- Encryption in transit (TLS 1.3) and at rest (KMS).
- WORM evidence storage (S3 Object Lock / equivalent).
- PII minimization: store hashes and metadata; raw PII only where required, with retention.
- RBAC, SSO (SAML/OIDC), SCIM, audit of admin actions.
- Tenant isolation; optional customer-managed keys.
- Target certifications: SOC 2 Type II, ISO 27001; GDPR DPA and subprocessor list.
- Secret management via Vault/KMS; no credentials in logs or traces.
- Redaction pipeline for logs/traces before they leave the customer boundary.

---

## 12. Tech Stack

| Layer | Choice | Why |
|---|---|---|
| API / control plane | Python + FastAPI (or Go) | Fast iteration; strong connector ecosystem |
| Workflow orchestration | Temporal | Durable sagas, retries, compensation |
| State DB | PostgreSQL | Relational core, bitemporal tables |
| Event/time-series | ClickHouse or TimescaleDB | Fast as-of queries and scans |
| Evidence store | S3 + Object Lock (WORM) | Immutable, cheap, verifiable |
| Policy | OPA/Rego or CEL | Auditable, versioned, testable |
| Search (internal) | OpenSearch | Finding/resource search |
| Queue | Kafka / NATS | Event ingestion, connector fan-out |
| UI | Next.js + TypeScript | Dashboard, approvals, attestations |
| Secrets | Vault / cloud KMS | Scoped credentials |
| Deploy | Docker + Kubernetes; Helm | SaaS + VPC/self-hosted |
| Observability | OpenTelemetry + Prometheus/Grafana | Trace every audit action |

---

## 13. MVP Scope (ship in ~12–16 weeks)

**Goal:** one real customer can run a deletion request end-to-end and receive a signed
attestation.

Must-haves:
- 5 connectors: PostgreSQL, S3, Elasticsearch, Snowflake, Zendesk.
- Deterministic identity resolution with historical identifiers.
- Policy packs for GDPR + CCPA with core categories.
- Discovery → findings → plan → approval → execute → verify → attestation.
- CLI + minimal dashboard.
- Immutable evidence + hash-chained audit ledger.
- Dry-run and two-person approval for destructive actions.
- Evaluation harness (like the challenge) with seeded test tenants and golden answers.

Out of scope for MVP: probabilistic identity ML, marketplace, mobile, full DR-test automation.

---

## 14. Roadmap

| Phase | Timeline | Deliverable |
|---|---|---|
| 0. Discovery/POC | 2–3 weeks | 2 connectors, identity + policy prototype, demo on seeded data |
| 1. MVP | 12–16 weeks | 5 connectors, end-to-end proof + attestation, CLI/dashboard |
| 2. Automation | +8 weeks | Temporal remediation, approvals, rollback, more connectors |
| 3. Continuous | +6 weeks | Resurrection/drift monitoring, alerts, scheduled re-audits |
| 4. Enterprise | +8 weeks | SSO/SCIM, RBAC, on-prem/VPC, SOC 2 readiness, CMK |
| 5. Ecosystem | ongoing | Connector marketplace, DSAR-platform integrations, ML matching |

---

## 15. Metrics

**Product**
- Coverage: % of customer systems connected.
- Verified-complete rate: % of requests proven `COMPLETE`.
- Mean time to prove (MTTP) a deletion.
- Resurrection incidents caught per month.
- Evidence integrity: % attestations with verified hashes.

**Quality**
- Identity match precision/recall.
- False-positive findings (deleted something retained).
- False-negative findings (missed a copy — the dangerous one).
- Verification pass rate after remediation.

**Business**
- ARR, net revenue retention, connectors per account, requests processed.

---

## 16. Monetization & Go-to-Market

- **SaaS:** platform subscription + per-request or per-subject pricing tiers.
- **Enterprise:** annual contract, VPC/self-hosted, premium connectors, attestation add-on.
- **Marketplace:** revenue share on community connectors.
- **Land:** free "deletion risk scan" (read-only) → paid remediation + attestation.
- **Integrate, don't replace:** plug into OneTrust/Transcend/DataGrail as the proof layer.
- **Beachhead:** mid-market SaaS/e-commerce with high DSAR volume and audit pressure.

---

## 17. Risks & Mitigations

| Risk | Mitigation |
|---|---|
| Connector permissions too invasive | Read-only by default; scoped tokens; customer-owned agents |
| Destructive action causes outage | Dry-run, approvals, idempotency, rollback, rate limits |
| Missing a data source (false negative) | Coverage scoring, connector gaps surfaced, continuous discovery |
| Identity mismatch deletes wrong person | Deterministic-first, confidence thresholds, human review |
| Regulatory variance | Versioned jurisdiction policy packs, legal review |
| Backup restore re-creates data | First-class restore blocking + resurrection monitoring |
| Data residency | VPC/self-hosted, regional evidence stores, CMK |

---

## 18. How the Challenge Maps to the Product

| Challenge concept | Product component |
|---|---|
| `deletion_requests.csv` | Request intake + case model |
| `user_identities.csv` / `user_audit_log.csv` | Identity graph with historical identifiers |
| `system_activity.csv` | Flow and restore-risk detection |
| `deletion_rules.csv` | Policy-as-code engine |
| `evidence_files.csv` + evidence/ | Connector snapshots + evidence store |
| `audit_at` cutoff | Bitemporal as-of answers |
| `reported_status` as a claim | "Evidence over status" principle |
| Tombstone handling | Redaction/anonymization policy + verification |
| Active flows / restore risk | Flow disable + restore block ordering |
| `FINDING → REMEDIATION → VERIFICATION` | Plan + orchestrator + attestation |
| Signed/hash-chained evidence | Immutable audit ledger |

The challenge solver becomes the **single-tenant prototype** of the policy engine + planner.
The product adds connectors, orchestration, UI, identity service, monitoring and compliance.

---

## 19. Immediate Next Steps

1. **Decide the wedge:** pick one vertical (e.g., e-commerce) and 3 systems that matter most.
2. **Scaffold the MVP repo** (FastAPI + Postgres + Temporal + connector SDK).
3. **Port the challenge logic** into `policy/` and `planner/` as the deterministic core.
4. **Build 2 connectors first** (PostgreSQL + S3) with the capability contract.
5. **Seed a demo tenant** and run one request end-to-end → attestation PDF.
6. **Add the evaluation harness** with seeded cases and golden answers.
7. **Design partner:** find 1–3 companies to run read-only scans.

---

## 20. One-Paragraph Pitch

> Companies are legally required to prove they deleted a person's data, but data hides in
> replicas, caches, search indexes, warehouses, logs, exports, SaaS tools and backups — and
> sync or restore jobs can bring it back. GhostTrace connects to every system, resolves the
> person's current and historical identities, reconstructs exactly what still exists at a
> given time, applies your deletion policy, safely orchestrates remediation in the right
> order, and issues a signed certificate proving the deletion is truly complete. We turn
> "we think it's deleted" into "we can prove it's deleted."
