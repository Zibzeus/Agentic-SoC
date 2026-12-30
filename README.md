# Agentic-Soc

[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Release](https://img.shields.io/badge/Release-v1.2.0-0071EC)](https://github.com/Zibzeus/Agentic-SoC/releases/tag/v1.2.0)
[![React 18 + Vite](https://img.shields.io/badge/Frontend-React%20%2B%20Vite-646CFF?logo=vite&logoColor=white)](clients/web)
[![Post-Quantum Ready](https://img.shields.io/badge/PQC-FIPS%20203%20%2F%20204-0A7F5A)](packages/shared/pqc.py)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)

**Agentic-Soc** is a standalone, **100% SIEM-agnostic**, open-source Agentic SOC Control Plane and Reasoning Engine. It decouples autonomous alert triage, epistemic investigation, 4-Eyes containment governance, FinOps LLM routing, and post-quantum-ready forensic provenance from any specific SIEM, EDR, or data lake.

Connect **any** telemetry source—**CrowdStrike Falcon**, **ExtraHop Reveal(x)**, **Wazuh**, **Elastic ECS**, **OpenSearch**, **Splunk**, **Microsoft Sentinel**, **Graylog**, **OCSF**, **Syslog/CEF/LEEF (:5514)**, or **Generic JSON**—via native REST pull or HMAC-SHA256 webhooks with zero vendor lock-in.

---

## Architecture

```mermaid
flowchart LR
    subgraph Sources["Any SIEM / EDR / Telemetry Source"]
        OCSF["OCSF Events"]
        ECS["Elastic ECS"]
        WZ["Wazuh Alerts"]
        SPL["Splunk HEC"]
        GEN["Generic REST / JSON"]
    end

    subgraph Control["Agentic-Soc Control Plane (Python 3.12)"]
        ING["Multi-Format Ingest Hub<br/>HMAC-SHA256 + Anti-Replay"]
        API["FastAPI Control Plane<br/>RBAC · TOTP 2FA · HS512 JWT"]
        GOV["4-Eyes Approval Gate &<br/>Hash-Chained Ledger (ML-DSA-65)"]
        FIN["FinOps Budget Policy &<br/>Ollama Auto-Fallback"]
        MCP["Inbound Frozen /mcp<br/>& Sandboxed mcp-runner"]
    end

    subgraph Data["Data & Messaging"]
        PG["PostgreSQL + pgvector<br/>31/31 RLS Tables"]
        NATS["NATS JetStream<br/>Live SSE Telemetry"]
        BF["Bifrost LLM Gateway<br/>Ollama / Cloud Providers"]
    end

    subgraph UI["Operator Console (clients/web)"]
        WEB["React + Vite + Tailwind<br/>Apple HIG · Dark & Light"]
    end

    Sources -->|HMAC-SHA256 / REST| ING --> API
    API <--> PG
    API <--> NATS
    API <--> GOV
    API <--> FIN --> BF
    API <--> MCP
    NATS -->|SSE Bearer Stream| WEB
    API -->|HTTPS / REST| WEB
```

---

## Key Capabilities

| Capability | Details |
|---|---|
| **SIEM-Agnostic Multi-Format Ingest** | Auto-detects & normalizes **OCSF**, **Elastic ECS**, **Wazuh**, **Splunk HEC**, and **Generic JSON** via `POST /api/v1/ingest/webhook/{source_id}` (dual-mode HMAC-SHA256 + ±300s anti-replay or analyst/admin JWT Test Ingest). |
| **Epistemic Investigation Briefs** | Competing hypotheses with falsification criteria, claim-by-claim evidence verification, explicit *Would Settle It* & *What It Cannot See* blind spots, and zero-fabrication (`Not recorded`) verdicts. |
| **4-Eyes Containment & Ledger** | Strict separation of duties (proposer cannot self-approve, even as `admin`), quorum-based idempotent containment dispatch (`CONTAINMENT_DRY_RUN=true` default safe), and tamper-evident SHA-256 hash-chained decision ledger. |
| **Live Telemetry Streaming (SSE)** | Tenant-scoped NATS JetStream SSE (`GET /api/v1/stream/events`) with `Authorization: Bearer` header, exponential backoff, `AbortController` cleanup, unbuffered Nginx proxy, and 20s heartbeats. |
| **MCP Hub (Outbound + Frozen `/mcp`)** | Outbound HTTP JSON-RPC 2.0 & sandboxed stdio (`MCP_STDIO_ENABLED=false` default) with SSRF egress allowlist and circuit breakers, plus frozen inbound `/mcp` contract in `tools/mcp/frozen_tools.snapshot.json`. |
| **Bounded Deep Hunt & FinOps** | Hard `max_rounds`, `max_tokens`, and `$` budget caps per hunt, tenant daily/monthly quotas with 70%/90% SSE warnings, and **automatic fallback to local Ollama ($0)** at 100% (or fail-closed HTTP `429` if unavailable/disabled). |
| **Enterprise Identity & RLS** | RBAC (`admin`, `containment_approver`, `tier2_analyst`, `tier1_analyst`, `readonly`), full user lifecycle management, encrypted TOTP 2FA, and PostgreSQL **Row-Level Security (`FORCE ROW LEVEL SECURITY`) on 17/17 tenant tables**. |
| **3-Layer Forensic Bundle Export** | One-click JSON bundle (UTC ISO-8601), executive Markdown report (WIB / `UTC+7`), browser `@media print` CSS, and offline verification CLI (`tools/verify_bundle.py`). |
| **System of Learning & TI Re-Sweep** | Verdict memory upsert/supersede per `(tenant_id, case_id)` in `pgvector` and retrospective Threat Intel / CISA KEV re-sweep over historical findings. |
| **Autonomous Workflow Engine & HITL Gate** | Step-by-step `WORKFLOW.md` execution (`services/api/core/workflows.py` + `agent-runtime`), automatic `awaiting_approval` pause with linked 4-Eyes proposal, controlled `POST /api/v1/runs/{id}/resume`, and Live Run Timeline UI. |
| **Interactive Entity & Attack Graph** | Pure-SVG zero-dependency correlation graph inside **Investigations** (`GET /api/v1/cases/{id}/graph`): Blast Radius counters, zoom/pan, node-kind filters, BFS Shortest Hop Path tracer, and node inspector. |
| **Observability & Encrypted DR CLI** | Authenticated Prometheus `/metrics`, structured JSON logging (`LOG_FORMAT=json`), and AES-256-GCM encrypted backup/verify/restore CLI (`tools/backup_restore.py`) covering PostgreSQL + PQC keys. |
| **Custom Agents, Skills & Agent Swarm** | 4-tab **Agents & Swarms** console backed by PostgreSQL RLS: CRUD Custom Agents, reusable SOC Skills Library (attach/detach per agent), and parallel **Agent Swarms** (Coordinator + 2–6 specialists) with budget/round caps. |
| **Web Runtime Platform Config** | Admin-only **Platform Config** UI to flip 11 live flags (`CONTAINMENT_DRY_RUN`, `MCP_STDIO_ENABLED`, `PQC_HYBRID_ENVELOPE`, `MCP_ALLOWED_HOSTS`, `SWARM_MAX_AGENTS`, `CORS_ALLOWED_ORIGINS`, etc.) without editing code or restarting containers, synced instantly to `mcp-runner` and audited in the SHA-256 ledger. |
| **LAN Publishing Gateway** | Nginx gateway binds `0.0.0.0:7100` (`WEB_BIND_HOST`) for team LAN access while PostgreSQL, NATS, Bifrost, `mcp-runner`, and direct API stay isolated on `127.0.0.1`. |
| **Curated SOC Skills, `SKILL.md` Importer & Security Auditor** | 8 curated SOC skills (inspired by **Agentic Awesome Skills** & **Lauren Poteto Rules**), strict HTTPS GitHub-only `SKILL.md` importer with plan preview, automated prompt-injection / 4-Eyes-bypass / exfil / shell-pipe blocker, and repeatable [docs/FEATURE_MAP.md](docs/FEATURE_MAP.md). |
| **Hybrid STIX 2.1, TAXII 2.1 & Official CISA KEV** | Active TAXII 2.1 feed CRUD (keys encrypted `enc:v2-pq`, strict anti-SSRF), pinned official `cisa.gov` KEV sync, passive STIX 2.1 bundle push, STIX 2.1 export, and automatic Retrospective TI Re-Sweep. |
| **Vendor-Agnostic AI Hub & Local SLM Profile** | Generic `openai_compatible` router provider (works with 9Router, LiteLLM, vLLM) with automatic `/v1/models` discovery & searchable model picker per tier, plus optional Ollama `--profile local-slm` helper (`tools/setup_local_slm.sh`) for `Foundation-Sec-8B-Reasoning` Q4_K_M on L1. |
| **Proxied `Docs & API` Gateway** | 13th sidebar page (`Docs & API`) + Nginx proxy for `/docs` (Swagger UI), `/redoc`, and `/openapi.json` directly on `:7100` for LAN teammates. |
| **Real End-to-End Bifrost LLM Execution** | Dynamic provider & `enc:v2-pq` key sync into Bifrost v2.2.x (`bifrost_sync.py`), unified tenant runtime (`llm_runtime.py`) with CPU-safe `ollama/*` semaphore, strict fail-closed errors, and real LLM wiring across **Copilot Chat** (`POST /api/v1/copilot/chat`), **Bounded Deep Hunt** (`mock_mode=false` default), **Agent Swarms**, **Autonomous Workflows**, and **L1 Worker**. |
| **Always-On Scheduler & Outbound Alerting** | Background scheduler (`cisa_kev` 24h ON, `sla_watchdog` 5m ON, `taxii_sync` 6h OFF, `siem_poll` 15m OFF) + encrypted `enc:v2-pq` Telegram/Slack/Discord/Teams/Webhook channels with anti-SSRF and delivery audit log (**Alerts & Schedules**). |
| **Detection Engineering Studio** | Sigma YAML & YARA rule CRUD, live pure-Python scanner against PostgreSQL findings, `.yml`/`.yar` export, and AI drafting via Bifrost (**Detection Studio**). |
| **Hybrid Syslog / CEF / LEEF Ingest** | HTTP batch endpoint (`POST /api/v1/ingest/syslog/{source_id}`) + LAN UDP/TCP listener on port **`5514`** with CIDR allowlist and live Platform Config toggle. |
| **Auto-Case Correlation, AI Brief & SLA** | Automatic grouping of unlinked `critical`/`high` findings by host/IP, Bifrost Epistemic Brief generator (`POST /api/v1/cases/{id}/ai-brief`), and live **MTTA/MTTR** SLA tracking & breach watchdog. |

---

## Post-Quantum Cryptography (CBOM)

Agentic-Soc runs on **OpenSSL 3.5+** inside the container stack (`agentic-soc-api-1`) to provide NIST-standardized post-quantum readiness:

| Layer | Standard / Algorithm | Implementation |
|---|---|---|
| **Secrets-at-Rest Envelope** | **ML-KEM-768 (FIPS 203)** + HKDF-SHA-512 + AES-256-GCM + tenant AAD | `enc:v2-pq` in [packages/shared/crypto.py](packages/shared/crypto.py) (backward-compatible with `enc:v1`) |
| **Forensic Bundle Signatures** | **ML-DSA-65 (FIPS 204)** | Layer 3 signature in case exports verified offline by [tools/verify_bundle.py](tools/verify_bundle.py) |
| **Bundle Digests** | **Canonical `SHA-256` + `SHA3-512`** | Layer 1 payload integrity + Layer 2 ledger hash-chain verification |
| **TLS 1.3 Hybrid Profile** | **`X25519MLKEM768`** | Optional Nginx TLS profile in [infra/docker/nginx-pqc-tls.conf](infra/docker/nginx-pqc-tls.conf) |
| **JWT Signing** | **`HS512`** | Default `JWT_ALGORITHM=HS512` (transition flag `JWT_ALLOW_LEGACY_HS256`) |
| **CBOM Posture Endpoint** | `GET /api/v1/security/pqc-posture` | Live inspection in the **Security & Identity** console page |

> Private PQC keys are auto-provisioned into the persistent Docker volume `pqc_keys` (`/var/lib/agentic-soc/pqc-keys`, `0700` dir / `0600` key files) and are never tracked in Git.

---

## Quick Start (Docker Compose)

```bash
cp .env.example .env
# Edit .env with strong random secrets (JWT_SECRET_KEY, SECRETS_MASTER_KEY,
# AGENT_INTERNAL_TOKEN, POSTGRES_PASSWORD, POSTGRES_APP_PASSWORD, BOOTSTRAP_SETUP_CODE).

docker compose -f infra/docker/docker-compose.yml --env-file .env up -d --build
```

Apply database migrations (if bringing up against an existing database):

```bash
for f in infra/database/migrations/*.sql; do
  docker exec -i agentic-soc-postgres-1 psql -U agentic_soc -d agentic_soc < "$f"
done
```

### Service Ports & LAN Access

Only the **Nginx Web Gateway** binds to `0.0.0.0:7100` (`WEB_BIND_HOST=0.0.0.0`, `WEB_PORT=7100`) so teammates on your LAN can open **`http://<HOST_LAN_IP>:7100`**. All internal data/control ports remain strictly on `127.0.0.1`:

| Service | Binding / URL | Purpose |
|---|---|---|
| Web Console & Gateway (`web`) | `0.0.0.0:7100` (`http://<LAN_IP>:7100`) | React + Vite console & proxy for `/api`, `/api/v1/stream`, `/mcp`, `/metrics`, `/healthz` |
| Control Plane API (`api`) | `127.0.0.1:7101` | FastAPI backend (internal/local only) |
| MCP Runner (`mcp-runner`) | `127.0.0.1:7102` | Isolated outbound HTTP/stdio MCP execution |
| Bifrost LLM Gateway (`bifrost`) | `127.0.0.1:7108` | Multi-provider LLM router (Ollama / Cloud) |
| PostgreSQL (`postgres`) | `127.0.0.1:5439` | Relational store + `pgvector` + **22 RLS tables** |
| NATS JetStream (`nats`) | `127.0.0.1:4229` (`8229` monitor) | Event bus & SSE fan-out |

> **Security Note:** Never commit `.env`, `.local-admin-creds`, `pqc-keys/`, `*.key`, `*.pem`, or `*.pub`. Keep `CONTAINMENT_DRY_RUN=true` and `MCP_STDIO_ENABLED=false` unless explicitly enabling live execution.

---

## SIEM-Agnostic Webhook Ingest (HMAC-SHA256)

1. In the console, navigate to **Sources & MCP → Webhook Ingest** (or call `POST /api/v1/sources/{source_id}/webhook-secret`).
2. Rotate and copy the one-time HMAC-SHA256 secret (stored encrypted as `enc:v2-pq`).
3. Send any supported format to `POST /api/v1/ingest/webhook/{source_id}` (auto-detected, or pass `?format=ocsf|ecs|wazuh|splunk|generic`).

Signature formula: `sha256=HMAC_SHA256(secret, "<unix_ts>.<raw_json_body>")` with a ±300s `X-Webhook-Timestamp` anti-replay window.

### OCSF Example
```bash
TS=$(date +%s)
BODY='{"class_uid":2004,"category_uid":2,"severity_id":4,"uid":"ocsf-001","finding_info":{"title":"Suspicious PowerShell"},"device":{"hostname":"win-fin-04"},"src_endpoint":{"ip":"10.20.30.44"},"actor":{"user":{"name":"finance.user"}},"attacks":[{"technique":{"uid":"T1059.001"}}]}'
SIG="sha256=$(printf '%s.%s' "$TS" "$BODY" | openssl dgst -sha256 -hmac "$WEBHOOK_SECRET" -hex | awk '{print $2}')"
curl -sS -X POST "http://127.0.0.1:7100/api/v1/ingest/webhook/src-generic" \
  -H "Content-Type: application/json" \
  -H "X-Webhook-Timestamp: $TS" \
  -H "X-Webhook-Signature: $SIG" \
  -d "$BODY"
```

### Elastic ECS Example
```bash
TS=$(date +%s)
BODY='{"ecs":{"version":"8.11.0"},"event":{"id":"ecs-001","severity":75},"rule":{"name":"LSASS Memory Read"},"host":{"name":"srv-app-02"},"source":{"ip":"10.20.40.15"},"user":{"name":"svc_deploy"},"threat":{"technique":{"id":["T1003.001"]}}}'
SIG="sha256=$(printf '%s.%s' "$TS" "$BODY" | openssl dgst -sha256 -hmac "$WEBHOOK_SECRET" -hex | awk '{print $2}')"
curl -sS -X POST "http://127.0.0.1:7100/api/v1/ingest/webhook/src-generic" \
  -H "Content-Type: application/json" -H "X-Webhook-Timestamp: $TS" -H "X-Webhook-Signature: $SIG" -d "$BODY"
```

### Wazuh Alert Example
```bash
TS=$(date +%s)
BODY='{"id":"wz-001","agent":{"name":"lin-web-01","ip":"10.20.10.21"},"rule":{"id":"92051","level":12,"description":"Reverse shell detected","mitre":{"id":["T1059.004"]}},"data":{"srcip":"203.0.113.55","srcuser":"www-data"}}'
SIG="sha256=$(printf '%s.%s' "$TS" "$BODY" | openssl dgst -sha256 -hmac "$WEBHOOK_SECRET" -hex | awk '{print $2}')"
curl -sS -X POST "http://127.0.0.1:7100/api/v1/ingest/webhook/src-generic" \
  -H "Content-Type: application/json" -H "X-Webhook-Timestamp: $TS" -H "X-Webhook-Signature: $SIG" -d "$BODY"
```

### Splunk HEC / Notable Example
```bash
TS=$(date +%s)
BODY='{"search_name":"Brute Force Success","sid":"spl-001","sourcetype":"splunk:notable","urgency":"high","event":{"dest":"idp-gw-01","src":"198.51.100.77","user":"admin.ops","mitre_techniques":["T1110.001"]}}'
SIG="sha256=$(printf '%s.%s' "$TS" "$BODY" | openssl dgst -sha256 -hmac "$WEBHOOK_SECRET" -hex | awk '{print $2}')"
curl -sS -X POST "http://127.0.0.1:7100/api/v1/ingest/webhook/src-generic" \
  -H "Content-Type: application/json" -H "X-Webhook-Timestamp: $TS" -H "X-Webhook-Signature: $SIG" -d "$BODY"
```

---

## Offline 3-Layer Forensic Bundle Verification

Export any case bundle as JSON from **Investigations → Export JSON** (or `GET /api/v1/cases/{case_id}/export?format=json`) and verify it completely offline:

```bash
python3 tools/verify_bundle.py case-bundle.json
```

Verification layers executed:
1. **Layer 1 — Canonical Payload Digest:** Recomputes canonical `SHA-256` and `SHA3-512` over the payload (excluding signature/digest fields).
2. **Layer 2 — Decision Ledger Chain:** Re-verifies `prev_hash -> entry_hash` sequentially across every audit ledger entry.
3. **Layer 3 — Post-Quantum Signature:** Verifies the **ML-DSA-65 (FIPS 204)** signature using OpenSSL 3.5+.

---

## FinOps Tenant Budget Policy & Ollama Fallback

Configure daily/monthly USD and daily token quotas per tenant under **AI Models → FinOps Tenant Budget Policy** (or `GET/PUT /api/v1/finops/policy`, `admin` role required for mutations):
- **70% / 90% utilization:** Emits `finops.budget_warning` SSE alerts and records a ledger event.
- **100% cap reached:** Automatically routes requests to local Ollama (`ollama_fallback_model`, `$0`) when enabled and reachable, tagging hunts with `budget_auto_fallback_ollama:<model>`. Fails closed with **HTTP `429`** if fallback is disabled or Ollama is unavailable.

---

## Autonomous Workflow Execution & HITL Pause/Resume

Execute declarative `workflows/*/WORKFLOW.md` playbooks from **Workflows & Agents → Run Workflow** or `POST /api/v1/workflows/{workflow_name}/run`:
- Phases execute sequentially with real case/finding telemetry and zero-fabrication (`Not recorded`) summaries recorded in the SHA-256 ledger.
- When a phase has `approval_required: true`, the engine **auto-pauses** with status `awaiting_approval` and automatically queues a 4-Eyes proposal in **Approvals** linked to `run_id`.
- Calling `POST /api/v1/runs/{run_id}/resume` before quorum is approved returns **HTTP `409`**; once 2 distinct approvers approve, resuming completes the remaining phases.

---

## Interactive Entity & Attack Graph

Open any case under **Investigations → Attack Graph** (or `GET /api/v1/cases/{case_id}/graph?from_node=...&to_node=...`):
- Maps tenant-isolated relations across `case`, `finding`, `host`, `ip`, `user`, `mitre`, `ioc`, and `related_case` overlaps.
- Computes live **Blast Radius** counts and **BFS Shortest Hop Paths** using pure SVG (zero heavy graph libraries).

---

## Observability: Prometheus `/metrics` & Structured JSON Logging

Set `LOG_FORMAT=json` (default in Docker Compose) for single-line structured JSON logs across `api` and `agent-runtime`.

The Prometheus endpoint `GET /metrics` is **fail-closed** (HTTP `401` without credentials) and accepts `X-Metrics-Token` (matching `METRICS_SCRAPE_TOKEN`), `X-Agent-Internal-Token`, or a valid `Authorization: Bearer <JWT>`:

```bash
curl -sS -H "X-Metrics-Token: $METRICS_SCRAPE_TOKEN" http://127.0.0.1:7101/metrics | head -n 25
```

Exposed metrics include `agentic_soc_http_requests_total`, `agentic_soc_http_request_duration_seconds`, `agentic_soc_sse_active_connections`, `agentic_soc_pqc_enabled{alg=...}`, `agentic_soc_findings_total`, `agentic_soc_approvals_pending`, and `agentic_soc_workflow_runs_total{status=...}`.

---

## Encrypted Backup & Disaster Recovery (`tools/backup_restore.py`)

Archives bundle `pg_dump` + PQC keys (`ML-KEM-768` & `ML-DSA-65`) + a `SHA-256` manifest inside an **AES-256-GCM + PBKDF2-HMAC-SHA512** (310,000 iterations) `.asocbak` file:

```bash
# Backup (passphrase via BACKUP_PASSPHRASE env or interactive prompt)
BACKUP_PASSPHRASE='...' python3 tools/backup_restore.py backup \
  --output backups/agentic-soc-$(date +%F).asocbak \
  --pg-container agentic-soc-postgres-1

# Verify AES-GCM tag and SHA-256 manifest integrity
BACKUP_PASSPHRASE='...' python3 tools/backup_restore.py verify \
  --input backups/agentic-soc-$(date +%F).asocbak

# Restore preview (dry-run by default) & confirmed restore
BACKUP_PASSPHRASE='...' python3 tools/backup_restore.py restore \
  --input backups/agentic-soc-$(date +%F).asocbak --dry-run
BACKUP_PASSPHRASE='...' python3 tools/backup_restore.py restore \
  --input backups/agentic-soc-$(date +%F).asocbak --pg-container agentic-soc-postgres-1 --confirm
```

---

## Custom Agents, Skills Library & Agent Swarms

Navigate to **Agents & Swarms** (4 tabs, backed by PostgreSQL RLS):
1. **Workflows & Runs:** Execute declarative `WORKFLOW.md` playbooks with 4-Eyes HITL pause/resume and Live Run Timeline.
2. **Custom Agents:** Auto-seeds the 6 built-in SOC agents; create/edit/delete custom agents (`L1`/`L2`/`L3`, autonomy cap, model override, tools, system prompt) and attach/detach reusable **Skills** per agent (`PUT /api/v1/agents/custom/{id}/skills`).
3. **Skills Library:** Auto-seeds 6 starter SOC skills plus **8 Curated SOC Skills** (`evidence-first-verification`, `ai-agent-security`, `agent-skill-security-audit`, `api-security-triage`, `incident-response-commander`, `sigma-yara-rule-drafter`, `active-directory-defense`, `cloud-iam-forensics`). Supports importing `SKILL.md` via paste or HTTPS GitHub URL (`POST /api/v1/skills/preview` → `/import`) with an automated **Skill Security Auditor** blocking prompt injection, 4-Eyes bypasses, secret exfiltration, and `curl|sh`. See [docs/FEATURE_MAP.md](docs/FEATURE_MAP.md) for the canonical UI ↔ API ↔ RLS verification map.
4. **Agent Swarms:** Assemble a **Coordinator** plus 2–6 specialist agents (`/api/v1/swarms`), launch parallel runs against any Case or Finding (`POST /api/v1/swarms/{id}/run`), and inspect each specialist's output, applied skills, and the Coordinator's epistemic synthesis.

---

## No-Code Web Runtime Platform Config

Administrators can toggle runtime flags directly under **Platform Config** (`GET/PUT /api/v1/settings`, `POST /api/v1/settings/reset`) — **no code edits or container restarts required**. Changes persist per tenant in `platform_settings`, sync live to `mcp-runner` via `POST /settings/sync`, and are logged to the SHA-256 Decision Ledger.

| Setting Key | Env Fallback | Default | Risk / Guardrail |
|---|---|---|---|
| `containment_dry_run` | `CONTAINMENT_DRY_RUN` | `true` | Confirmation dialog when setting `false` |
| `mcp_stdio_enabled` | `MCP_STDIO_ENABLED` | `false` | Confirmation dialog when setting `true` |
| `mcp_stdio_allowed_commands` | `MCP_STDIO_ALLOWED_COMMANDS` | `python3,uvx` | Strict executable allowlist |
| `mcp_allowed_hosts` | `MCP_ALLOWED_HOSTS` | `127.0.0.1,localhost,...` | Wildcard `*` rejected in production |
| `pqc_hybrid_envelope` | `PQC_HYBRID_ENVELOPE` | `true` | Confirmation dialog when disabling |
| `jwt_allow_legacy_hs256` | `JWT_ALLOW_LEGACY_HS256` | `true` | Transition flag (`HS512` default signer) |
| `bifrost_offline_fallback` | `BIFROST_OFFLINE_FALLBACK` | `false` | Dev fallback only (prod fail-closed) |
| `log_format` | `LOG_FORMAT` | `json` | `json` or `text` |
| `swarm_max_agents` | `SWARM_MAX_AGENTS` | `6` | Bounded `2..10` |
| `swarm_default_budget_usd` | `SWARM_DEFAULT_BUDGET_USD` | `1.0` | Bounded `0.1..50.0` |
| `cors_allowed_origins` | `CORS_ALLOWED_ORIGINS` | `[]` | Extra LAN origins (e.g. `http://10.100.31.12:7100`) |

---

## Production Deployment & Go-Live Runbook

1. **Secrets & Environment:** Populate `.env` with strong random values for `JWT_SECRET_KEY`, `SECRETS_MASTER_KEY`, `AGENT_INTERNAL_TOKEN`, `POSTGRES_PASSWORD`, `POSTGRES_APP_PASSWORD`, `BOOTSTRAP_SETUP_CODE`, and `METRICS_SCRAPE_TOKEN`. Keep `ENV=production`, `DEV_MODE=false`, `CONTAINMENT_DRY_RUN=true`, and `MCP_STDIO_ENABLED=false` initially.
2. **TLS 1.3 Hybrid PQC:** Mount certificates and enable [infra/docker/nginx-pqc-tls.conf](infra/docker/nginx-pqc-tls.conf) (`X25519MLKEM768`) behind your ingress firewall.
3. **Database & RLS Verification:** Apply all migrations in `infra/database/migrations/` and confirm all `17/17` tenant tables enforce `FORCE ROW LEVEL SECURITY`.
4. **Key Rotation & Backups:** Rotate integration secrets via `POST /api/v1/admin/secrets/rotate` (`enc:v2-pq`), rotate HMAC webhook secrets per source, and schedule daily encrypted `.asocbak` backups off-host (plus periodic `verify` drills).
5. **Health & Monitoring:** Alert on `/healthz` non-200, container health checks (`7/7 healthy`), elevated `5xx` rates, `agentic_soc_approvals_pending`, and `finops.budget_warning` SSE events.

---

## Verification & Quality Gates

```bash
ruff check .
docker exec -e RUN_LIVE_INTEGRATION=1 agentic-soc-api-1 pytest -v
cd clients/web && npm run build
```

---

## Open-Source Attributions

Agentic-Soc is licensed under **AGPL-3.0** and builds on patterns from the following open-source projects (full details in [NOTICE.md](NOTICE.md)):

| Project | License | Adopted Concepts |
|---|---|---|
| **Vigil SOC** | Apache-2.0 | Declarative `WORKFLOW.md` & YAML agents, prompt-injection delimiters, Source Health state machine, Install Readiness, Autonomy Demotion invariant, Integrations/MCP Hub UX & 19 vendor logos, Bifrost gateway pattern. |
| **AiSOC** | AGPL-3.0 | Entity-centric alert fusion, replayable decision ledger, retrospective Threat Intel / CISA KEV re-sweep. |
| **Wazuh-Autopilot** | MIT | Tiered autonomy policies, air-gapped Ollama/cloud flexibility, structured agent evaluation design. |
| **Tracecat** | AGPL-3.0 | Sandboxed playbook execution & workflow orchestration concepts. |
