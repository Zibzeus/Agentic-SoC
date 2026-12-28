# Agentic-Soc Architecture Blueprint

**Agentic-Soc** is a standalone, SIEM-agnostic, open-source (**AGPL-3.0**) Agentic SOC Control Plane and Reasoning Engine. It separates **reasoning, orchestration, governance, and MCP tooling** from underlying telemetry/EDR planes such as **RastroSOC (`/home/aiadmin/SIEM`)**, Wazuh, Elastic, or Splunk.

---

## 1. System Topology

```mermaid
flowchart TB
  subgraph Sources["Telemetry & Action Planes (External)"]
    RS["RastroSOC SIEM/EDR<br/>(/rastro-api/*)"]
    WH["Generic Webhooks<br/>(Elastic / Splunk / Wazuh)"]
    TI["Threat Intel / CISA KEV<br/>& IOC Watchlist"]
  end

  subgraph Bus["Durable Event Bus"]
    NATS[("NATS JetStream<br/>SOC_FINDINGS · SOC_WORKFLOWS<br/>SOC_TI_RESWEEP · SOC_DLQ")]
  end

  subgraph Core["Agentic-Soc Control Plane & Runtime"]
    API["FastAPI Control Plane (:7101)<br/>/api/v1/* · Frozen /mcp · RBAC · 4-Eyes"]
    AG["Python Agent Runtime<br/>L1-L3 · WORKFLOW.md · YAML Manifests"]
    MCPR["Supervised MCP Runner (:7102)<br/>mcp-config.json · Egress Allowlist"]
    BIF["Bifrost LLM Gateway (:7108)<br/>Ollama Air-Gap · Cloud Providers"]
  end

  subgraph Data["Multi-Tenant Storage (tenant_id)"]
    PG[("PostgreSQL 16 + pgvector<br/>Findings · Cases · Approvals<br/>Hash-Chained Ledger · Verdict Memory")]
  end

  subgraph UI["Operator Surfaces"]
    WEB["React + Vite Console (:7100)<br/>WIB Default · Zero-Fabrication"]
    EXT["External MCP Clients<br/>(Claude / Cursor / IDE)"]
  end

  RS -->|"Federation Sync"| API
  WH -->|"POST /webhooks/{source_id}"| API
  TI -->|"IOC / KEV Ingest"| API
  API -->|"Publish Events"| NATS
  API <--> PG
  NATS -->|"Pull Consumers"| AG
  AG -->|"Tool Calls"| MCPR
  MCPR -->|"Read-Only Lookups"| RS
  AG -->|"Chat / Embeddings"| BIF
  AG -->|"Proposals & Ledger Writes"| API
  WEB <-->|"REST /api/v1"| API
  EXT <-->|"JSON-RPC /mcp"| API
```

---

## 2. OSS Cherry-Pick Matrix

| Capability | Primary Inspiration | License | Phase | Status |
|---|---|---|---|---|
| Federation & Source Health Judge + Install Readiness | Vigil SOC | Apache-2.0 | Phase 1 | Implemented |
| First-Class RastroSOC Connector (`/rastro-api/*`) | RastroSOC | MIT | Phase 1 | Implemented |
| Alert Fusion & 7-Stage Kill Chain Device Triage | RastroSOC + AiSOC | MIT / AGPL-3.0 | Phase 1 | Implemented |
| Declarative `WORKFLOW.md` & YAML Agent Manifests | Vigil SOC | Apache-2.0 | Phase 1 | Implemented |
| Prompt-Injection Boundaries (`<agentic_soc:tool_result>`) | Vigil SOC | Apache-2.0 | Phase 1 | Implemented |
| Outbound Supervised MCP Hub + Inbound Frozen `/mcp` | Vigil SOC | Apache-2.0 | Phase 1 | Implemented |
| Epistemic Investigation Brief (`Hypotheses`, `Falsification`, `Would Settle It`) | RastroSOC | MIT | Phase 1 | Implemented |
| Hybrid Tiered Autonomy + Demotion Invariant | Vigil SOC + Wazuh-Autopilot | Apache-2.0 / MIT | Phase 1 | Implemented |
| HITL + 4-Eyes Approval Gate & SHA-256 Hash-Chained Ledger | RastroSOC + AiSOC | MIT / AGPL-3.0 | Phase 1 | Implemented |
| System of Learning (`pgvector` Verdict Recall) | Vigil SOC | Apache-2.0 | Phase 1 | Implemented |
| Retrospective TI / CISA KEV History Re-Sweep | AiSOC | AGPL-3.0 | Phase 1 | Implemented |
| Bifrost Multi-LLM & Air-Gapped Ollama Gateway | Vigil SOC | Apache-2.0 | Phase 1 | Implemented |
| Bounded Deep Hunt & FinOps `$` Budget Guard | RastroSOC | MIT | Phase 2 | Hooked |
| Zoomable Context & Attack Graph + Shortest Hop Path | RastroSOC + AiSOC | MIT / AGPL-3.0 | Phase 2 | Roadmap |
| Dual-SHA-256 Provenance Reports, `.pptx` Decks & UU PDP/OJK Compliance | RastroSOC | MIT | Phase 2 | Roadmap |
| Agent Evals Harness & Mock SIEM Fleet Mode | Wazuh-Autopilot | MIT | Phase 2 | Roadmap |
| Sandboxed Script Runner (`nsjail`) & Visual Workflow Builder | Tracecat | AGPL-3.0 | Phase 2 | Roadmap |

---

## 3. Multi-Tenant PostgreSQL + `pgvector` Schema

Every operational table carries `tenant_id` (default `'default-soc'`) for MSSP readiness without migration overhead. All timestamps are stored as UTC timezone-aware datetimes and rendered in **WIB (`Asia/Jakarta`, UTC+7)** by default. Unavailable metrics strictly report **`Not recorded`**.

Key tables in [0001_init.sql](infra/database/migrations/0001_init.sql):
- `users`: bcrypt password hashes, RBAC role (`admin`, `containment_approver`, `tier2_analyst`, `tier1_analyst`, `readonly`), optional TOTP 2FA secret.
- `sources`: Federation connectors (`rastrosoc`, `webhook`, `wazuh`, `elastic`, `mcp`), autonomy tier, health judge counters (`consecutive_failures`, `dropped_total`, `last_attempt_at`, `last_data_at`, `health_state`).
- `findings`: Normalized alerts with `entity_host`, `entity_ip`, `entity_user`, `kill_chain_stage`, `mitre_techniques_json`, `iocs_json`, `risk_score`, `triage_bucket`, `raw_payload_json`.
- `device_triage_states`: Analyst decisions per `entity_key` (`recommended`, `needs_look`, `watching`, `not_a_concern`, `investigating`, `snooze_until`).
- `cases`: Investigation containers holding `epistemic_brief_json` (`verdict`, `confidence_pct`, `hypotheses`, `claims`, `would_settle_it`, `measured_telemetry`, `next_steps`).
- `workflow_runs`: Execution log of `WORKFLOW.md` runs with `autonomy_tier` and `demoted_reason`.
- `approvals`: HITL & 4-Eyes response proposals (`destructive`, `required_approvals` = 1 or 2, `approvers_json` distinct actor check, `status`, `execution_result_json`).
- `decision_ledger`: Append-only, monotonically sequenced **SHA-256 hash chain** (`prev_hash` -> `entry_hash`). Any mutation breaks verification.
- `verdict_memory`: System of Learning storing historical verdicts with 64-dim `pgvector` embeddings (`vector(64)`).
- `iocs` & `ti_resweep_matches`: Watchlist / CISA KEV entries and retrospective matches against historical `findings`.

---

## 4. NATS JetStream Contract

| Stream | Subjects | Retention / Consumer | Purpose |
|---|---|---|---|
| `SOC_FINDINGS` | `soc.findings.ingested` | WorkQueue / `agent_runtime_findings` | Triggers L1 auto-triage when source `autonomy_tier >= enrich_triage` |
| `SOC_WORKFLOWS` | `soc.workflows.run` | WorkQueue / `agent_runtime_workflows` | Dispatches explicit `WORKFLOW.md` executions |
| `SOC_TI_RESWEEP` | `soc.ti.resweep` | WorkQueue / `agent_runtime_resweep` | Triggers asynchronous retrospective IOC/KEV sweeps |
| `SOC_DLQ` | `soc.dlq.*` | Limits (7d) | Dead-letter quarantine for poison payloads after max retries |

---

## 5. Hybrid Tiered Autonomy & 4-Eyes Governance

### Autonomy Tiers (Ordered Lowest to Highest)
1. `observe`: Ingest and fuse alerts only. No automated LLM calls.
2. `enrich_triage`: Auto-triage L1 findings, recall historical verdicts, attach epistemic context.
3. `propose_response`: Everything above plus automatic proposal of containment actions into the HITL queue.
4. `four_eyes_destructive`: High-privilege operational tier; destructive actions (`isolate_host`, `block_ip`, `disable_user`, `rtr_exec`) **always** require 2 distinct approvers with role `admin` or `containment_approver`.

### Non-Negotiable Safety Invariants
1. **Autonomy Demotion Invariant:** Automated systems/agents (`actor_type = "agent"` or `"system"`) may **only demote** a source's autonomy tier (e.g. on repeated LLM failures, low confidence, or budget exhaustion). Attempts to promote autonomy programmatically are rejected with `HTTP 403`. Only a human `admin` may promote autonomy.
2. **No Autonomous Destructive Execution:** Agents can only create `approvals` records. They never invoke destructive connector actions directly.
3. **4-Eyes Distinctness:** Self-approval or duplicate approval by the same user is rejected. Destructive actions stay `pending` until `len(distinct_approvers) >= 2`.
4. **Tamper-Evident Ledger:** Every ingest, triage decision, agent step, autonomy change, approval decision, and TI resweep match appends a SHA-256 hash-chained entry computed over canonical JSON including `prev_hash`.

---

## 6. API & Frozen `/mcp` Contract

### REST Control Plane (`/api/v1/*`)
- **Auth:** `/auth/bootstrap`, `/auth/login`, `/auth/me`, `/auth/totp/setup`, `/auth/totp/verify`
- **Federation & Health:** `/sources`, `/sources/{id}/sync`, `/sources/{id}/autonomy`, `/integration-health`, `/install-readiness`, `/webhooks/{source_id}`
- **Triage:** `/findings`, `/triage/devices`, `/triage/queue`, `/triage/actions`
- **Cases & Epistemic Brief:** `/cases`, `/cases/{id}`, `/cases/{id}/brief`, `/cases/{id}/replay`
- **Approvals & Ledger:** `/approvals`, `/approvals/{id}/decide`, `/ledger`, `/ledger/verify`
- **Workflows & Agents:** `/workflows`, `/workflows/{name}/run`, `/runs`, `/agents`
- **Memory & TI Re-Sweep:** `/memory/verdicts`, `/memory/recall`, `/threat-intel/iocs`, `/threat-intel/resweep`

### Inbound Frozen MCP Server (`POST /mcp`)
JSON-RPC 2.0 endpoint exposing stable tools pinned in [frozen_tools.snapshot.json](tools/mcp/frozen_tools.snapshot.json):
`list_findings`, `get_finding`, `list_cases`, `get_case`, `create_case`, `list_approvals`, `propose_response_action`, `recall_verdicts`, `verify_ledger`.
