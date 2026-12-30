# Agentic-Soc Feature Map

Canonical repeatable verification map following **Lauren Poteto Rules (#3: Make verification repeatable)**.
Every user-visible page links directly to its API surface, backend module, RLS database tables, and verification gate.

| UI Page (`clients/web`) | Primary API Endpoints | Core Backend Module(s) | PostgreSQL RLS Tables | Primary Test / Check |
|---|---|---|---|---|
| **Mission Control** | `GET /api/v1/sources`, `/findings`, `/cases`, `/approvals`, `/integration-health`, `/install-readiness`, `/onboarding/checklist`, `/sla/summary` | `services/api/core/federation.py`, `ops_automation.py` | `sources`, `findings`, `cases`, `approvals` | `test_api_and_mcp.py`, `test_v1_real_soc.py`, CDP `Mission Control` |
| **Triage** (+ **Active Evidence Crawl**) | `GET /api/v1/triage/devices`, `/triage/queue`, `POST /api/v1/triage/action`, `POST /api/v1/findings/{id}/crawl` | `services/api/core/triage.py`, `evidence_crawler.py` | `findings`, `device_triage_states`, `evidence_crawls` | `test_triage_epistemic.py`, `test_v1_1_passive_active_crawl.py` |
| **Investigations** (Brief + **Attack Graph** + **Evidence Crawl Trail**) | `GET/POST/PATCH /api/v1/cases`, `/brief`, `/claims`, `/hypotheses/{idx}`, `/verdict`, `/containment`, `/export`, `/replay`, `/graph`, `POST /api/v1/cases/{id}/crawl`, `GET /api/v1/evidence-crawls` | `services/api/core/cases.py`, `graph.py`, `evidence_crawler.py` | `cases`, `findings`, `decision_ledger`, `verdict_memory`, `approvals`, `evidence_crawls` | `test_sprint2_ops.py`, `test_sprint4_pqc_identity.py`, `test_sprint6_workflow_graph_ops.py`, `test_v1_1_passive_active_crawl.py` |
| **Approvals (4-Eyes)** | `GET/POST /api/v1/approvals`, `POST /{id}/decide`, `POST /{id}/dispatch` | `services/api/core/governance.py` | `approvals`, `decision_ledger` | `test_governance.py`, `test_sprint3_security_exec.py` |
| **Deep Hunt & FinOps** | `GET/POST /api/v1/hunts/deep`, `POST /api/v1/copilot/chat`, `GET /api/v1/finops/summary`, `GET/PUT /api/v1/finops/policy` | `services/api/core/deep_hunt.py`, `copilot.py`, `llm_runtime.py` | `deep_hunts`, `llm_usage_ledger`, `finops_policies`, `ai_provider_configs` | `test_phase2_hunt_evals.py`, `test_sprint5_agnostic_finops.py`, `test_sprint10_real_bifrost_llm.py` |
| **Detection Studio** | `GET/POST/PUT/DELETE /api/v1/detections/rules`, `POST /rules/{id}/scan`, `GET /rules/{id}/export`, `POST /rules/ai-generate` | `services/api/core/detections.py`, `services/api/routers/detections.py` | `detection_rules`, `findings`, `cases` | `test_sprint11_autonomous_ops.py` |
| **Learning & TI** (+ **STIX 2.1 / TAXII 2.1 / CISA KEV / Public Feeds / BYOK Enrichment**) | `GET /api/v1/memory/recall`, `GET/POST /api/v1/threat-intel/iocs`, `POST /api/v1/threat-intel/resweep`, `POST /api/v1/threat-intel/stix/bundle`, `GET /api/v1/threat-intel/stix/export`, `GET/POST/DELETE /api/v1/threat-intel/taxii/feeds`, `POST /{id}/sync`, `POST /api/v1/threat-intel/feeds/cisa-kev/sync`, `POST /api/v1/threat-intel/feeds/public/sync`, `POST /api/v1/threat-intel/enrich` | `services/api/core/memory.py`, `threat_intel.py`, `stix_taxii.py`, `enrichment.py` | `verdict_memory`, `iocs`, `ti_resweep_matches`, `taxii_feeds`, `ioc_enrichment_cache` | `test_memory_and_resweep.py`, `test_sprint9_stix_taxii_ai_docs.py`, `test_v1_real_soc.py` |
| **Integrations & MCP** (+ **HTTPS :7443 Webhooks**, **Delivery Inspector**, **CrowdStrike Event Streams**, **Passive Datafeed**, **Native Pull**) | `GET/POST/PUT/DELETE /api/v1/integrations`, `/test`, `/pull`, `/discover`, `/call`, `POST /api/v1/sources/{id}/ingest-token`, `POST /api/v1/ingest/hook/{id}/{token}`, `POST /api/v1/ingest/webhook/{source_id}`, `GET /api/v1/webhooks/deliveries`, `GET /api/v1/streams/status`, `POST /api/v1/streams/{id}/toggle`, `POST /api/v1/ingest/syslog/{source_id}`, `GET /api/v1/datafeed/status`, `/mcp` | `services/api/core/integrations.py`, `evidence_crawler.py`, `services/agent_runtime/event_streams.py`, `services/connectors/pull_adapters.py`, `siem_generic.py`, `syslog_parser.py`, `services/mcp_runner/main.py` | `integrations`, `sources`, `findings`, `evidence_crawls`, `webhook_deliveries`, `event_stream_states` | `test_integrations_hub.py`, `test_sprint3_security_exec.py`, `test_sprint5_agnostic_finops.py`, `test_v1_real_soc.py`, `test_v1_1_passive_active_crawl.py`, `test_v1_2_https_webhooks_streams.py` |
| **AI Models (Bifrost)** (+ **Auto-Fetch & Live Sync**) | `GET/PUT /api/v1/ai/providers`, `POST /api/v1/ai/providers/{name}/discover`, `POST /api/v1/ai/providers/sync-bifrost`, `GET /api/v1/ai/bifrost/models`, `GET/PUT /api/v1/finops/policy` | `services/api/core/integrations.py`, `bifrost_sync.py`, `llm_runtime.py` | `ai_provider_configs`, `finops_policies`, `llm_usage_ledger` | `test_integrations_hub.py`, `test_sprint5_agnostic_finops.py`, `test_sprint9_stix_taxii_ai_docs.py`, `test_sprint10_real_bifrost_llm.py` |
| **Security & Identity** | `GET /api/v1/security/pqc-posture`, `GET/POST/PATCH/DELETE /api/v1/auth/users`, `/totp/*` | `services/api/routers/security.py`, `auth.py`, `packages/shared/pqc.py`, `crypto.py` | `users`, `integrations`, `ai_provider_configs` | `test_sprint4_pqc_identity.py` |
| **Agents & Swarms** (4 tabs + **Skills Catalog / `SKILL.md` Importer**) | `GET/POST /api/v1/workflows/*`, `/runs/*`, `/agents/custom/*`, `/skills/*`, `/skills/catalog`, `/skills/preview`, `/skills/import`, `/skills/{id}/audit`, `/swarms/*` | `services/api/core/workflows.py`, `agents_swarm.py`, `skill_supply_chain.py`, `services/agent_runtime/worker.py` | `workflow_runs`, `agent_skills`, `custom_agents`, `agent_swarms`, `swarm_runs`, `approvals` | `test_sprint6_workflow_graph_ops.py`, `test_sprint7_agents_swarm_config.py`, `test_sprint8_skills_supply_chain.py` |
| **Platform Config** | `GET/PUT /api/v1/settings`, `POST /api/v1/settings/reset`, `GET /api/v1/settings/runtime-effective` | `services/api/core/settings.py`, `packages/shared/runtime_config.py` | `platform_settings`, `decision_ledger` | `test_sprint7_agents_swarm_config.py` |
| **Alerts & Schedules** | `GET/POST/DELETE /api/v1/alerting/channels`, `POST /channels/{id}/test`, `GET /deliveries`, `GET/PATCH /scheduler/jobs`, `POST /jobs/{id}/run`, `GET /sla/summary` | `services/api/core/alerting.py`, `scheduler.py`, `correlation.py` | `notification_channels`, `notification_deliveries`, `scheduled_jobs`, `cases` | `test_sprint11_autonomous_ops.py` |
| **Agent Evals** (Ledger Replay + Real Data Audit) | `GET /api/v1/evals/scenarios`, `POST /api/v1/evals/run`, `GET /api/v1/evals/runs`, `POST /api/v1/evals/mock-siem/seed` (gated by `enable_mock_siem_tools`) | `services/api/core/evals.py` | `eval_runs`, `sources`, `findings`, `cases`, `iocs` | `test_phase2_hunt_evals.py`, `test_v1_real_soc.py` |
| **Docs & API** | `GET /docs`, `GET /redoc`, `GET /openapi.json`, `GET /healthz` (proxied on `:7100`) | `infra/docker/nginx.conf`, `clients/web/src/pages/DocsAndApi.tsx` | — | `test_sprint9_stix_taxii_ai_docs.py` |

## Cross-Cutting Endpoints & CLI Tools

- **SSE Stream:** `GET /api/v1/stream/events` (Bearer JWT, unbuffered Nginx proxy `/api/v1/stream/`)
- **Prometheus Metrics:** `GET /metrics` (fail-closed HTTP `401`; accepts `X-Metrics-Token`, `X-Agent-Internal-Token`, or Bearer JWT)
- **Health:** `GET /healthz` (`http://10.100.31.12:7100/healthz` on LAN, `http://127.0.0.1:7101/healthz` local)
- **Offline Bundle Verifier:** `python3 tools/verify_bundle.py <case-bundle.json>` (3 layers: canonical SHA-256/SHA3-512, ledger chain, ML-DSA-65)
- **Encrypted Backup/Restore:** `python3 tools/backup_restore.py backup|verify|restore` (`.asocbak`, AES-256-GCM + PBKDF2-HMAC-SHA512)

## Repeatable Verification Suite

```bash
.venv/bin/ruff check .
docker exec -e RUN_LIVE_INTEGRATION=1 agentic-soc-api-1 pytest -v
cd clients/web && npm run build
npx -y github:dabit3/deslop --base main -v
curl -sS http://10.100.31.12:7100/healthz
```
