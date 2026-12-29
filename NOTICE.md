# NOTICE & Open-Source Attribution

**Agentic-Soc** is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**.
See [LICENSE](LICENSE) for details.

This standalone, SIEM-agnostic platform synthesizes architectural patterns, workflows, and security
governance invariants from the following open-source projects:

| Project | Repository / Origin | License | Patterns & Ideas Adopted |
|---|---|---|---|
| **Vigil SOC** | `https://github.com/Vigil-SOC/vigil` | Apache-2.0 | Declarative `WORKFLOW.md` & YAML agent manifests, prompt-injection delimiters around tool results, Federation & Source Health state machine, Install Readiness checks, Autonomy Demotion invariant ("only humans can promote"), System of Learning verdict memory, Bifrost LLM gateway integration, frozen inbound `/mcp` contract, **19 vendor SVG logos (`clients/web/src/assets/vendors/`), Integrations & MCP Hub catalog/wizard UX, Custom MCP Builder, MCP Surface panel, and AI Models/Providers UI patterns**. |
| **AiSOC** | `https://github.com/beenuar/AiSOC` | AGPL-3.0 | Alert fusion into entity-centric incidents, replayable decision ledger, retrospective Threat Intel / CISA KEV re-sweep over historical findings. |
| **Wazuh-Autopilot** | `https://github.com/alokemajumder/Wazuh-Autopilot` | MIT | Tiered autonomy policies, air-gapped Ollama/cloud provider flexibility, structured agent evaluation & mock-mode design. |
| **Tracecat** | `https://github.com/TracecatHQ/tracecat` | AGPL-3.0 | Sandboxed playbook execution & visual workflow orchestration concepts. |
| **Agentic Awesome Skills (AAS)** | `https://github.com/sickn33/agentic-awesome-skills` | MIT (code) / CC BY 4.0 (docs) | `SKILL.md` frontmatter convention, plan-preview-before-install pattern, and curated SOC skill catalog inspiration. |
| **Lauren Poteto Rules** | `https://github.com/unicodef1wn/lauren-poteto-rules` | MIT | Engineering discipline for coding agents: evidence-first verification, repeatable Feature Map (`docs/FEATURE_MAP.md`), durable constraints, and skill evaluation. |

## Third-Party Runtime Dependencies

- **FastAPI / Pydantic / Uvicorn** (MIT / BSD-3-Clause)
- **SQLAlchemy / asyncpg / aiosqlite / pgvector** (MIT / Apache-2.0 / PostgreSQL)
- **OpenSSL 3.5+ & `cryptography`** (Apache-2.0 / BSD-3-Clause) — ML-KEM-768 (FIPS 203) & ML-DSA-65 (FIPS 204)
- **NATS Server & `nats-py`** (Apache-2.0)
- **Bifrost (`maximhq/bifrost`)** (Apache-2.0)
- **React / Vite / Tailwind CSS / TypeScript** (MIT / Apache-2.0)
- **Plus Jakarta Sans & Roboto Mono** (SIL Open Font License 1.1, self-hosted WOFF2)

No proprietary code or vendor secrets are included in this repository.
