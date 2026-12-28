# NOTICE & Open-Source Attribution

**Agentic-Soc** is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**.
See [LICENSE](LICENSE) for details.

This greenfield modular platform synthesizes architectural patterns, workflows, and security
governance invariants from the following open-source projects:

| Project | Repository / Origin | License | Patterns & Ideas Adopted |
|---|---|---|---|
| **RastroSOC (SIEM)** | `https://github.com/Zibzeus/SIEM` (`/home/aiadmin/SIEM`) | MIT | Human-first device triage with 7-stage kill chain progress, epistemic investigation briefs (`Hypotheses`, `Falsification Criteria`, `Would Settle It`), 4-Eyes approval gate, SHA-256 hash-chained audit ledger, WIB (`Asia/Jakarta`) default timezone, zero-fabrication `Not recorded` policy, first-class `/rastro-api/*` connector. |
| **Vigil SOC** | `https://github.com/Vigil-SOC/vigil` (`/home/aiadmin/vigil`) | Apache-2.0 | Declarative `WORKFLOW.md` & YAML agent manifests, prompt-injection delimiters around tool results, Federation & Source Health state machine, Install Readiness checks, Autonomy Demotion invariant ("only humans can promote"), System of Learning verdict memory, Bifrost LLM gateway integration, frozen inbound `/mcp` contract, **19 vendor SVG logos (`clients/web/src/assets/vendors/`), Integrations & MCP Hub catalog/wizard UX, Custom MCP Builder, MCP Surface panel, and AI Models/Providers UI patterns**. |
| **AiSOC** | `https://github.com/beenuar/AiSOC` | AGPL-3.0 | Alert fusion into entity-centric incidents, replayable decision ledger, retrospective Threat Intel / CISA KEV re-sweep over historical findings. |
| **Wazuh-Autopilot** | `https://github.com/alokemajumder/Wazuh-Autopilot` | MIT | Tiered autonomy policies, air-gapped Ollama/cloud provider flexibility, structured agent evaluation & mock-mode design (Phase 2). |
| **Tracecat** | `https://github.com/TracecatHQ/tracecat` | AGPL-3.0 | Sandboxed playbook execution & visual workflow builder roadmap concepts (Phase 2). |

## Third-Party Runtime Dependencies

- **FastAPI / Pydantic / Uvicorn** (MIT / BSD-3-Clause)
- **SQLAlchemy / asyncpg / aiosqlite / pgvector** (MIT / Apache-2.0 / PostgreSQL)
- **NATS Server & `nats-py`** (Apache-2.0)
- **Bifrost (`maximhq/bifrost`)** (Apache-2.0)
- **React / Vite / Tailwind CSS / TypeScript** (MIT / Apache-2.0)
- **Plus Jakarta Sans & Roboto Mono** (SIL Open Font License 1.1, self-hosted WOFF2)

No proprietary code or vendor secrets are included in this repository.
