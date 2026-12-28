# Agentic-Soc

**Standalone, SIEM-agnostic, AGPL-3.0 open-source Agentic SOC Platform** synthesizing the strongest patterns from **RastroSOC**, **Vigil SOC**, **AiSOC**, **Wazuh-Autopilot**, and **Tracecat**.

- **License:** [AGPL-3.0](LICENSE) — see [NOTICE.md](NOTICE.md) for full open-source attribution.
- **Architecture:** [ARCHITECTURE.md](ARCHITECTURE.md)
- **Timezone Default:** **WIB (`Asia/Jakarta`, UTC+7)**
- **Honesty Policy:** Unavailable metrics strictly report **`Not recorded`** (zero fabricated data).

## Key Phase 1 Capabilities

1. **Federation & Source Health Judge** — First-class connector for **RastroSOC (`/home/aiadmin/SIEM`)** plus generic webhooks, health state machine (`healthy` / `failing_once` / `unhealthy` / `no_attempt_yet` / `switched_off`), and Install Readiness checks.
2. **Alert Fusion & Human-First Device Triage** — Groups findings by device/IP with a **7-stage Kill Chain** bar, entity risk rollup, and 5 analyst buckets (`recommended`, `needs_look`, `watching`, `not_a_concern`, `investigating`).
3. **Declarative `WORKFLOW.md` & YAML Agent Manifests** — Editable L1–L3 specialist agents wrapped with `<agentic_soc:tool_result>` prompt-injection delimiters.
4. **MCP Hub (Outbound + Frozen Inbound `/mcp`)** — Supervised `mcp-runner` for RastroSOC & Threat Intel slices, plus a JSON-RPC 2.0 `/mcp` server pinned in `tools/mcp/frozen_tools.snapshot.json`.
5. **Epistemic Investigation Workspace** — Structured hypotheses, falsification criteria, claim verification, and explicit `Would Settle It` missing-evidence panels.
6. **Hybrid Tiered Autonomy, 4-Eyes HITL & SHA-256 Hash-Chained Ledger** — Automated systems can only *demote* autonomy; destructive actions require **2 distinct approvers**; every event is hash-chained and tamper-verifiable.
7. **System of Learning (`pgvector`) & Retrospective TI Re-Sweep** — Recalls past verdicts via vector similarity and automatically sweeps historical findings whenever a new IOC or CISA KEV entry is added.

## Quick Start (Docker Compose)

All host ports bind strictly to `127.0.0.1` on non-colliding ports so Agentic-Soc can run side-by-side with RastroSOC and Vigil:

```bash
cp .env.example .env
docker compose --env-file .env -f infra/docker/docker-compose.yml up -d --build
```

| Service | Local URL |
|---|---|
| React Web Console | http://127.0.0.1:7100 |
| FastAPI Control Plane | http://127.0.0.1:7101/docs |
| Inbound MCP Server | http://127.0.0.1:7101/mcp |
| Supervised MCP Runner | http://127.0.0.1:7102/health |
| Bifrost LLM Gateway | http://127.0.0.1:7108 |
| NATS Monitoring | http://127.0.0.1:8229 |
| PostgreSQL 16 + `pgvector` | `127.0.0.1:5439` |

## Connecting RastroSOC (`/home/aiadmin/SIEM`)

In the console under **Sources & MCP**, add a source of kind `rastrosoc`:
- `base_url`: e.g. `https://<rastrosoc-host>` (or `http://host.docker.internal:<port>` for local dev)
- `api_token`: RastroSOC API/session token (never committed to Git)
- Click **Sync Now** to pull advisories and correlated incidents into the Agentic-Soc triage pipeline.

## Local Development & Verification

```bash
uv venv .venv
uv pip install --python .venv/bin/python -e ".[dev]"

# Lint & tests
.venv/bin/ruff check packages/ services/ tests/
.venv/bin/pytest -v

# Frontend build
cd clients/web && npm install && npm run build

# Validate compose config
docker compose --env-file .env.example -f infra/docker/docker-compose.yml config -q
```
