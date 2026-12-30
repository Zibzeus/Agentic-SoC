# Agentic-Soc Architecture

**Agentic-Soc** is a standalone, **100% SIEM-agnostic**, open-source (**AGPL-3.0**) Agentic SOC Control Plane and Reasoning Engine. It separates **reasoning, orchestration, governance, FinOps routing, post-quantum provenance, and MCP tooling** from underlying SIEM, EDR, NDR, and cloud telemetry platforms.

## System Topology

```mermaid
flowchart TB
    subgraph External["External Telemetry & Response Planes"]
        SIEM["SIEM / EDR / NDR Pull & Syslog :5514<br/>(CrowdStrike · ExtraHop · Wazuh · Elastic · Splunk · Graylog)"]
        WH["HTTPS :7443 Multi-Mode Webhooks<br/>(URI-Path · X-API-Key · Bearer · Basic · HMAC)"]
        TI["Threat Intel<br/>CISA KEV · Abuse.ch Feodo · CINS · Blocklist.de · BYOK"]
    end

    subgraph Control["Agentic-Soc Control Plane (Python 3.12 · FastAPI)"]
        FED["Federation, Multi-Format Ingest<br/>& Source Health Judge"]
        TRI["Device Triage & 7-Stage<br/>Kill Chain Engine"]
        INV["Epistemic Cases, Deep Hunt<br/>& 3-Layer Forensic Exports"]
        GOV["4-Eyes Containment Gate<br/>& SHA-256 Hash-Chained Ledger"]
        MEM["Verdict Memory (pgvector)<br/>& Retrospective TI Re-Sweep"]
        FIN["FinOps Tenant Budget Policy<br/>& Ollama Auto-Fallback"]
        SEC["Security & Identity<br/>RBAC · TOTP 2FA · PQC CBOM"]
        MCP_IN["Frozen Inbound /mcp<br/>(JSON-RPC 2.0)"]
    end

    subgraph Runtime["Agent & MCP Execution Layer"]
        RT["agent-runtime<br/>(Python 3.12 Worker)"]
        RUNNER["mcp-runner<br/>(HTTP + Sandboxed Stdio · SSRF Guard)"]
        BIFROST["Bifrost LLM Gateway<br/>(Ollama / Cloud Providers)"]
    end

    subgraph Data["Persistence & Event Bus"]
        PG["PostgreSQL + pgvector<br/>31/31 FORCE RLS Tables"]
        NATS["NATS JetStream<br/>(SSE Fan-out)"]
        PQC["Docker Volume: pqc_keys<br/>(ML-KEM-768 + ML-DSA-65)"]
    end

    subgraph UI["Operator Console (clients/web)"]
        WEB["React 18 + Vite + Tailwind<br/>Apple HIG · Dark & Light Mode"]
    end

    SIEM --> FED
    WH --> FED
    TI --> MEM
    FED --> TRI --> INV
    INV --> GOV
    INV --> FIN --> BIFROST
    FED --> NATS --> RT --> BIFROST
    RT --> RUNNER
    RUNNER --> SIEM
    Control <--> PG
    Control <--> PQC
    NATS -->|SSE Bearer Stream| WEB
    Control <--> WEB
    MCP_IN <--> Control
```

## Core Design Principles

1. **100% SIEM-Agnostic:** No hardcoded vendor endpoints. `services/connectors/siem_generic.py` auto-detects and normalizes **OCSF**, **Elastic ECS**, **Wazuh**, **Splunk HEC**, and **Generic JSON**, plus configurable REST pull paths and containment dispatch endpoints.
2. **Defense-in-Depth & Multi-Tenancy:** Every tenant-scoped PostgreSQL table (`27/27`) enforces `FORCE ROW LEVEL SECURITY` via `app.tenant_id` bound from JWT claims or HMAC webhook tenant context.
3. **Human-First Epistemic Rigor:** Zero-fabrication policy (`Not recorded` for unmeasured metrics or omitted confidence), competing hypotheses with falsification criteria, and explicit *What It Cannot See* blind spots.
4. **4-Eyes Separation of Duties:** Destructive containment (`isolate_host`, `block_ip`, `disable_user`, `rtr_exec`) requires two distinct approvers; proposers can never self-approve regardless of role.
5. **Post-Quantum Ready:** OpenSSL 3.5+ native **ML-KEM-768 (FIPS 203)** hybrid secret envelopes (`enc:v2-pq`), **ML-DSA-65 (FIPS 204)** forensic bundle signatures, `SHA-256` + `SHA3-512` canonical digests, `HS512` JWTs, and optional `X25519MLKEM768` TLS 1.3 Nginx termination.
6. **Bounded Autonomy & FinOps:** Agents can demote autonomy tiers on anomaly, never promote. Deep Hunts enforce `max_rounds`, `max_tokens`, and `$` caps plus tenant daily/monthly quotas with automatic fallback to local Ollama (`$0`) or fail-closed HTTP `429`.

## Capability Matrix

| Capability | Source Pattern | Status |
|---|---|---|
| SIEM-Agnostic Multi-Format Ingest (OCSF/ECS/Wazuh/Splunk/JSON) | Agentic-Soc | Shipped |
| Dual-Mode HMAC-SHA256 Webhook Auth (±300s replay guard) | Agentic-Soc | Shipped |
| Alert Fusion & 7-Stage Kill Chain Device Triage | AiSOC (AGPL-3.0) | Shipped |
| Epistemic Investigation Brief & Interactive Case Actions | Agentic-Soc | Shipped |
| 4-Eyes Approval Gate & Idempotent Containment Dispatch | Agentic-Soc / AiSOC | Shipped |
| SHA-256 Hash-Chained Ledger & 3-Layer ML-DSA-65 Bundle Export | Agentic-Soc | Shipped |
| Live Telemetry SSE over NATS JetStream | Agentic-Soc | Shipped |
| Sandboxed Outbound MCP Hub + Frozen Inbound `/mcp` | Vigil SOC (Apache-2.0) | Shipped |
| Bounded Deep Hunt + FinOps Budget Policy & Ollama Fallback | Agentic-Soc / Wazuh-Autopilot | Shipped |
| RBAC, User Lifecycle, Encrypted TOTP 2FA & PQC CBOM | Agentic-Soc | Shipped |
| Verdict Memory (`pgvector`) & Retrospective TI/KEV Re-Sweep | Vigil SOC / AiSOC | Shipped |
| Autonomous Workflow Execution Engine & 4-Eyes HITL Resume | Agentic-Soc | Shipped |
| Interactive Entity & Attack Graph (Pure SVG, BFS Shortest Path) | Agentic-Soc | Shipped |
| Authenticated Prometheus `/metrics` & Structured JSON Logging | Agentic-Soc | Shipped |
| Encrypted Backup/Restore CLI (`tools/backup_restore.py`) | Agentic-Soc | Shipped |
| Custom Agents, Skills Library & Parallel Agent Swarms | Agentic-Soc | Shipped |
| Web Runtime Platform Config (Live Sync to `mcp-runner`) | Agentic-Soc | Shipped |
| LAN Gateway Publishing (`0.0.0.0:7100`, Internal Ports `127.0.0.1`) | Agentic-Soc | Shipped |
| `SKILL.md` Importer, Curated SOC Catalog & Skill Security Auditor | Agentic Awesome Skills (MIT) / Lauren Poteto Rules (MIT) | Shipped |
| Canonical Verification Feature Map (`docs/FEATURE_MAP.md`) | Lauren Poteto Rules (MIT) | Shipped |
| Hybrid Active + Passive STIX 2.1, TAXII 2.1 & CISA KEV | OASIS STIX/TAXII 2.1 / CISA | Shipped |
| Vendor-Agnostic `openai_compatible` Auto-Discover & Local SLM Profile | Agentic-Soc | Shipped |
| Proxied OpenAPI Docs (`/docs`, `/redoc`, `/openapi.json`) & `Docs & API` Page | Agentic-Soc | Shipped |
| Bifrost Dynamic Provider Sync & Real End-to-End LLM Runtime (`llm_runtime.py`) | Agentic-Soc / Bifrost v2.2.x | Shipped |
| Grounded Multi-Turn Copilot Chat (`POST /api/v1/copilot/chat`) | Agentic-Soc | Shipped |
| Always-On Scheduler & Encrypted Outbound Alerting (`Alerts & Schedules`) | Agentic-Soc | Shipped |
| Detection Engineering Studio (Sigma/YARA + AI Draft + Live Scanner) | Agentic-Soc | Shipped |
| Hybrid Syslog / CEF / LEEF HTTP Batch & LAN UDP/TCP `:5514` Listener | Agentic-Soc | Shipped |
| Auto-Case Correlation, AI Epistemic Brief & SLA Tracker (MTTA/MTTR) | Agentic-Soc | Shipped |

## Database Tables (All 27 Tenant Tables RLS-Enforced)

- `users`, `sources`, `cases`, `findings`, `device_triage_states`, `workflow_runs`, `approvals`, `decision_ledger`, `verdict_memory`, `iocs`, `ti_resweep_matches`, `taxii_feeds`, `deep_hunts`, `llm_usage_ledger`, `eval_runs`, `integrations`, `ai_provider_configs`, `finops_policies`, `agent_skills`, `custom_agents`, `agent_swarms`, `swarm_runs`, `platform_settings`, `notification_channels`, `notification_deliveries`, `scheduled_jobs`, `detection_rules`.

## Runtime Stack Constraints

- **Backend, API, Worker, MCP Runner, Agent Runtime:** 100% Python 3.12 (FastAPI, Pydantic v2, SQLAlchemy 2.0 async, OpenSSL 3.5+).
- **Frontend Console:** React 18 + Vite + Tailwind CSS + TypeScript (`clients/web`).
- **Timestamps:** Stored in UTC ISO-8601; presented to analysts in WIB (`Asia/Jakarta`, `UTC+7`) where appropriate.
- **Core Backend Modules (Sprint 6 / `v0.4.0`):** `services/api/core/workflows.py`, `services/api/core/graph.py`, `services/api/core/metrics.py`, `services/api/routers/metrics.py`, `packages/shared/logging_utils.py`, and `tools/backup_restore.py`.
