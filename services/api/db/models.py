"""SQLAlchemy 2.0 async ORM models mirroring infra/database/migrations/0001_init.sql."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from packages.shared.time_utils import utc_now


class Base(DeclarativeBase):
    pass


class UserModel(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default-soc", index=True)
    username: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(Text)
    role: Mapped[str] = mapped_column(String(40), default="tier1_analyst")
    totp_secret: Mapped[str | None] = mapped_column(String(120), nullable=True)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class SourceModel(Base):
    __tablename__ = "sources"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default-soc", index=True)
    name: Mapped[str] = mapped_column(String(200))
    kind: Mapped[str] = mapped_column(String(40))
    config_json: Mapped[dict] = mapped_column(JSON, default=dict)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    autonomy_tier: Mapped[str] = mapped_column(String(40), default="enrich_triage")
    health_state: Mapped[str] = mapped_column(String(40), default="no_attempt_yet")
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)
    dropped_total: Mapped[int] = mapped_column(Integer, default=0)
    last_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_data_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class CaseModel(Base):
    __tablename__ = "cases"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default-soc", index=True)
    title: Mapped[str] = mapped_column(String(300))
    status: Mapped[str] = mapped_column(String(40), default="planned", index=True)
    severity: Mapped[str] = mapped_column(String(20), default="medium")
    verdict: Mapped[str] = mapped_column(String(60), default="inconclusive")
    confidence_pct: Mapped[int | None] = mapped_column(Integer, nullable=True)
    epistemic_brief_json: Mapped[dict] = mapped_column(JSON, default=dict)
    assigned_to: Mapped[str | None] = mapped_column(String(120), nullable=True)
    sla_ack_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    sla_resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    sla_breached: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class FindingModel(Base):
    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default-soc", index=True)
    source_id: Mapped[str] = mapped_column(String(64), ForeignKey("sources.id", ondelete="CASCADE"))
    external_id: Mapped[str | None] = mapped_column(String(180), nullable=True)
    title: Mapped[str] = mapped_column(String(500))
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(20), default="medium")
    entity_host: Mapped[str] = mapped_column(String(200), default="", index=True)
    entity_ip: Mapped[str] = mapped_column(String(80), default="", index=True)
    entity_user: Mapped[str] = mapped_column(String(160), default="")
    kill_chain_stage: Mapped[str] = mapped_column(String(40), default="execution")
    mitre_techniques_json: Mapped[list] = mapped_column(JSON, default=list)
    iocs_json: Mapped[list] = mapped_column(JSON, default=list)
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    triage_bucket: Mapped[str] = mapped_column(String(40), default="needs_look")
    case_id: Mapped[str | None] = mapped_column(String(64), ForeignKey("cases.id", ondelete="SET NULL"), nullable=True)
    raw_payload_json: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class DeviceTriageStateModel(Base):
    __tablename__ = "device_triage_states"

    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True, default="default-soc")
    entity_key: Mapped[str] = mapped_column(String(255), primary_key=True)
    bucket: Mapped[str] = mapped_column(String(40), default="needs_look")
    snooze_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    note: Mapped[str] = mapped_column(Text, default="")
    updated_by: Mapped[str] = mapped_column(String(120), default="system")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class WorkflowRunModel(Base):
    __tablename__ = "workflow_runs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default-soc", index=True)
    workflow_name: Mapped[str] = mapped_column(String(120))
    run_kind: Mapped[str] = mapped_column(String(40))
    target_type: Mapped[str] = mapped_column(String(40), default="finding")
    target_id: Mapped[str] = mapped_column(String(120))
    status: Mapped[str] = mapped_column(String(40), default="queued")
    autonomy_tier: Mapped[str] = mapped_column(String(40), default="enrich_triage")
    demoted_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    result_json: Mapped[dict] = mapped_column(JSON, default=dict)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ApprovalModel(Base):
    __tablename__ = "approvals"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default-soc", index=True)
    case_id: Mapped[str | None] = mapped_column(String(64), ForeignKey("cases.id", ondelete="SET NULL"), nullable=True)
    run_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("workflow_runs.id", ondelete="SET NULL"), nullable=True
    )
    action_type: Mapped[str] = mapped_column(String(120))
    target_connector: Mapped[str] = mapped_column(String(80), default="generic_siem")
    parameters_json: Mapped[dict] = mapped_column(JSON, default=dict)
    destructive: Mapped[bool] = mapped_column(Boolean, default=False)
    required_approvals: Mapped[int] = mapped_column(Integer, default=1)
    status: Mapped[str] = mapped_column(String(30), default="pending", index=True)
    requested_by: Mapped[str] = mapped_column(String(120))
    proposer_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    approvers_json: Mapped[list] = mapped_column(JSON, default=list)
    rejected_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    reason: Mapped[str] = mapped_column(Text, default="")
    executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    execution_result_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class DecisionLedgerModel(Base):
    __tablename__ = "decision_ledger"

    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    id: Mapped[str] = mapped_column(String(64), unique=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default-soc", index=True)
    run_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    case_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    event_type: Mapped[str] = mapped_column(String(80))
    actor: Mapped[str] = mapped_column(String(120))
    payload_json: Mapped[dict] = mapped_column(JSON, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64))
    entry_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class VerdictMemoryModel(Base):
    __tablename__ = "verdict_memory"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default-soc", index=True)
    case_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    entity_key: Mapped[str] = mapped_column(String(255), index=True)
    mitre_techniques_json: Mapped[list] = mapped_column(JSON, default=list)
    verdict: Mapped[str] = mapped_column(String(60))
    confidence_pct: Mapped[int | None] = mapped_column(Integer, nullable=True)
    summary: Mapped[str] = mapped_column(Text)
    embedding_json: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class IOCModel(Base):
    __tablename__ = "iocs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default-soc", index=True)
    ioc_type: Mapped[str] = mapped_column(String(20))
    value: Mapped[str] = mapped_column(String(500), index=True)
    source: Mapped[str] = mapped_column(String(100), default="manual")
    severity: Mapped[str] = mapped_column(String(20), default="high")
    cve_id: Mapped[str | None] = mapped_column(String(40), nullable=True)
    description: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class TIResweepMatchModel(Base):
    __tablename__ = "ti_resweep_matches"
    __table_args__ = (
        UniqueConstraint("tenant_id", "ioc_id", "finding_id", "matched_field", name="uq_resweep_match"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default-soc", index=True)
    ioc_id: Mapped[str] = mapped_column(String(64), ForeignKey("iocs.id", ondelete="CASCADE"))
    finding_id: Mapped[str] = mapped_column(String(64), ForeignKey("findings.id", ondelete="CASCADE"))
    case_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    matched_field: Mapped[str] = mapped_column(String(80))
    matched_value: Mapped[str] = mapped_column(String(500))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class DeepHuntModel(Base):
    __tablename__ = "deep_hunts"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default-soc", index=True)
    case_id: Mapped[str | None] = mapped_column(String(64), ForeignKey("cases.id", ondelete="SET NULL"), nullable=True)
    hypothesis: Mapped[str] = mapped_column(Text)
    model: Mapped[str] = mapped_column(String(120))
    status: Mapped[str] = mapped_column(String(40), default="completed")
    stop_reason: Mapped[str] = mapped_column(String(60), default="max_rounds_reached")
    rounds_completed: Mapped[int] = mapped_column(Integer, default=0)
    max_rounds: Mapped[int] = mapped_column(Integer, default=3)
    tokens_used: Mapped[int] = mapped_column(Integer, default=0)
    max_tokens: Mapped[int] = mapped_column(Integer, default=4000)
    spent_usd: Mapped[float] = mapped_column(Float, default=0.0)
    budget_usd: Mapped[float] = mapped_column(Float, default=1.0)
    what_this_checks_json: Mapped[list] = mapped_column(JSON, default=list)
    what_it_cannot_see_json: Mapped[list] = mapped_column(JSON, default=list)
    rounds_json: Mapped[list] = mapped_column(JSON, default=list)
    routing_note: Mapped[str] = mapped_column(String(200), default="")
    created_by: Mapped[str] = mapped_column(String(120), default="analyst")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class LLMUsageLedgerModel(Base):
    __tablename__ = "llm_usage_ledger"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default-soc", index=True)
    hunt_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    model: Mapped[str] = mapped_column(String(120))
    mode: Mapped[str] = mapped_column(String(40), default="bifrost")
    prompt_tokens: Mapped[int] = mapped_column(Integer, default=0)
    completion_tokens: Mapped[int] = mapped_column(Integer, default=0)
    total_tokens: Mapped[int] = mapped_column(Integer, default=0)
    estimated_usd: Mapped[float] = mapped_column(Float, default=0.0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class EvalRunModel(Base):
    __tablename__ = "eval_runs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default-soc", index=True)
    scenario_id: Mapped[str] = mapped_column(String(120))
    status: Mapped[str] = mapped_column(String(40), default="completed")
    passed: Mapped[bool] = mapped_column(Boolean, default=False)
    model: Mapped[str] = mapped_column(String(120), default="ollama/qwen2.5:7b")
    assertions_json: Mapped[list] = mapped_column(JSON, default=list)
    summary: Mapped[str] = mapped_column(Text, default="")
    created_by: Mapped[str] = mapped_column(String(120), default="analyst")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class IntegrationModel(Base):
    __tablename__ = "integrations"

    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True, default="default-soc")
    id: Mapped[str] = mapped_column(String(120), primary_key=True)
    base_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    name: Mapped[str] = mapped_column(String(200))
    category: Mapped[str] = mapped_column(String(100), default="Custom")
    transport: Mapped[str] = mapped_column(String(32), default="vendor_slice")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    config_json: Mapped[dict] = mapped_column(JSON, default=dict)
    secrets_json: Mapped[dict] = mapped_column(JSON, default=dict)
    health_state: Mapped[str] = mapped_column(String(40), default="no_attempt_yet")
    last_test_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class AIProviderConfigModel(Base):
    __tablename__ = "ai_provider_configs"

    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True, default="default-soc")
    default_model: Mapped[str] = mapped_column(String(160), default="ollama/qwen2.5:7b")
    tier_models_json: Mapped[dict] = mapped_column(JSON, default=dict)
    providers_json: Mapped[dict] = mapped_column(JSON, default=dict)
    updated_by: Mapped[str] = mapped_column(String(120), default="system")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class FinOpsPolicyModel(Base):
    __tablename__ = "finops_policies"

    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True, default="default-soc")
    daily_budget_usd: Mapped[float] = mapped_column(Float, default=5.0)
    monthly_budget_usd: Mapped[float] = mapped_column(Float, default=100.0)
    daily_token_limit: Mapped[int] = mapped_column(Integer, default=200000)
    warn_pct: Mapped[int] = mapped_column(Integer, default=70)
    critical_pct: Mapped[int] = mapped_column(Integer, default=90)
    ollama_fallback_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    ollama_fallback_model: Mapped[str] = mapped_column(String(160), default="ollama/llama3.1:8b")
    updated_by: Mapped[str] = mapped_column(String(120), default="system")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class AgentSkillModel(Base):
    __tablename__ = "agent_skills"

    id: Mapped[str] = mapped_column(String(120), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default-soc", index=True)
    name: Mapped[str] = mapped_column(String(160))
    category: Mapped[str] = mapped_column(String(80), default="general")
    description: Mapped[str] = mapped_column(Text, default="")
    instructions: Mapped[str] = mapped_column(Text, default="")
    required_tools_json: Mapped[list] = mapped_column(JSON, default=list)
    is_builtin: Mapped[bool] = mapped_column(Boolean, default=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str] = mapped_column(String(120), default="system")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class CustomAgentModel(Base):
    __tablename__ = "custom_agents"

    id: Mapped[str] = mapped_column(String(120), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default-soc", index=True)
    name: Mapped[str] = mapped_column(String(160))
    tier: Mapped[str] = mapped_column(String(20), default="L2")
    description: Mapped[str] = mapped_column(Text, default="")
    system_prompt: Mapped[str] = mapped_column(Text, default="")
    autonomy_cap: Mapped[str] = mapped_column(String(40), default="enrich_triage")
    max_steps: Mapped[int] = mapped_column(Integer, default=6)
    model_override: Mapped[str] = mapped_column(String(160), default="")
    tools_json: Mapped[list] = mapped_column(JSON, default=list)
    skill_ids_json: Mapped[list] = mapped_column(JSON, default=list)
    is_builtin: Mapped[bool] = mapped_column(Boolean, default=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str] = mapped_column(String(120), default="system")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class AgentSwarmModel(Base):
    __tablename__ = "agent_swarms"

    id: Mapped[str] = mapped_column(String(120), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default-soc", index=True)
    name: Mapped[str] = mapped_column(String(160))
    description: Mapped[str] = mapped_column(Text, default="")
    coordinator_agent_id: Mapped[str] = mapped_column(String(120))
    member_agent_ids_json: Mapped[list] = mapped_column(JSON, default=list)
    max_rounds: Mapped[int] = mapped_column(Integer, default=2)
    budget_usd: Mapped[float] = mapped_column(Float, default=1.0)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str] = mapped_column(String(120), default="system")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class SwarmRunModel(Base):
    __tablename__ = "swarm_runs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default-soc", index=True)
    swarm_id: Mapped[str] = mapped_column(String(120))
    swarm_name: Mapped[str] = mapped_column(String(160), default="")
    target_type: Mapped[str] = mapped_column(String(40), default="case")
    target_id: Mapped[str] = mapped_column(String(120))
    objective: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(40), default="completed")
    rounds_completed: Mapped[int] = mapped_column(Integer, default=1)
    spent_usd: Mapped[float] = mapped_column(Float, default=0.0)
    member_outputs_json: Mapped[list] = mapped_column(JSON, default=list)
    synthesis: Mapped[str] = mapped_column(Text, default="")
    created_by: Mapped[str] = mapped_column(String(120), default="analyst")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class PlatformSettingsModel(Base):
    __tablename__ = "platform_settings"

    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True, default="default-soc")
    settings_json: Mapped[dict] = mapped_column(JSON, default=dict)
    updated_by: Mapped[str] = mapped_column(String(120), default="system")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class TaxiiFeedModel(Base):
    __tablename__ = "taxii_feeds"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default-soc", index=True)
    name: Mapped[str] = mapped_column(String(200))
    discovery_url: Mapped[str] = mapped_column(Text)
    api_root: Mapped[str] = mapped_column(Text, default="")
    collection_id: Mapped[str] = mapped_column(String(180), default="")
    auth_type: Mapped[str] = mapped_column(String(32), default="none")
    api_key_enc: Mapped[str] = mapped_column(Text, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_sync_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_status: Mapped[str] = mapped_column(String(64), default="never")
    last_ingested_count: Mapped[int] = mapped_column(Integer, default=0)
    created_by: Mapped[str] = mapped_column(String(120), default="system")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class NotificationChannelModel(Base):
    __tablename__ = "notification_channels"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default-soc", index=True)
    name: Mapped[str] = mapped_column(String(200))
    channel_type: Mapped[str] = mapped_column(String(32))
    target_url_enc: Mapped[str] = mapped_column(Text, default="")
    secret_enc: Mapped[str] = mapped_column(Text, default="")
    chat_id: Mapped[str] = mapped_column(String(160), default="")
    events_json: Mapped[list] = mapped_column(JSON, default=list)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_status: Mapped[str] = mapped_column(String(64), default="never")
    created_by: Mapped[str] = mapped_column(String(120), default="system")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class NotificationDeliveryModel(Base):
    __tablename__ = "notification_deliveries"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default-soc", index=True)
    channel_id: Mapped[str] = mapped_column(String(64))
    channel_name: Mapped[str] = mapped_column(String(200), default="")
    event_type: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(32))
    detail: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class ScheduledJobModel(Base):
    __tablename__ = "scheduled_jobs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default-soc", index=True)
    job_kind: Mapped[str] = mapped_column(String(48))
    name: Mapped[str] = mapped_column(String(200))
    interval_minutes: Mapped[int] = mapped_column(Integer, default=60)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    config_json: Mapped[dict] = mapped_column(JSON, default=dict)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_status: Mapped[str] = mapped_column(String(64), default="never")
    last_summary: Mapped[str] = mapped_column(Text, default="")
    updated_by: Mapped[str] = mapped_column(String(120), default="system")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class DetectionRuleModel(Base):
    __tablename__ = "detection_rules"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default-soc", index=True)
    name: Mapped[str] = mapped_column(String(200))
    rule_type: Mapped[str] = mapped_column(String(24), default="sigma")
    severity: Mapped[str] = mapped_column(String(24), default="high")
    description: Mapped[str] = mapped_column(Text, default="")
    rule_content: Mapped[str] = mapped_column(Text)
    mitre_techniques_json: Mapped[list] = mapped_column(JSON, default=list)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    match_count: Mapped[int] = mapped_column(Integer, default=0)
    last_matched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[str] = mapped_column(String(120), default="system")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class IOCEnrichmentCacheModel(Base):
    __tablename__ = "ioc_enrichment_cache"
    __table_args__ = (
        UniqueConstraint("tenant_id", "ioc_type", "ioc_value", "provider", name="uq_ioc_enrich_cache"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default-soc", index=True)
    ioc_type: Mapped[str] = mapped_column(String(24))
    ioc_value: Mapped[str] = mapped_column(String(500), index=True)
    provider: Mapped[str] = mapped_column(String(48))
    verdict: Mapped[str] = mapped_column(String(32), default="unknown")
    score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    summary: Mapped[str] = mapped_column(Text, default="")
    raw_json: Mapped[dict] = mapped_column(JSON, default=dict)
    enriched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class EvidenceCrawlModel(Base):
    __tablename__ = "evidence_crawls"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default-soc", index=True)
    finding_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    case_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    trigger_mode: Mapped[str] = mapped_column(String(24), default="manual")
    status: Mapped[str] = mapped_column(String(32), default="completed")
    evidence_count: Mapped[int] = mapped_column(Integer, default=0)
    mcp_calls: Mapped[int] = mapped_column(Integer, default=0)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)
    stages_json: Mapped[list] = mapped_column(JSON, default=list)
    blind_spots_json: Mapped[list] = mapped_column(JSON, default=list)
    ai_summary: Mapped[str] = mapped_column(Text, default="")
    triggered_by: Mapped[str] = mapped_column(String(120), default="system")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class WebhookDeliveryModel(Base):
    __tablename__ = "webhook_deliveries"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default-soc", index=True)
    source_id: Mapped[str] = mapped_column(String(64), index=True)
    auth_mode: Mapped[str] = mapped_column(String(32), default="none")
    http_status: Mapped[int] = mapped_column(Integer, default=200)
    outcome: Mapped[str] = mapped_column(String(32), default="ingested")
    detected_format: Mapped[str] = mapped_column(String(32), default="generic")
    remote_ip: Mapped[str] = mapped_column(String(64), default="")
    finding_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    error_detail: Mapped[str] = mapped_column(Text, default="")
    payload_preview_json: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class EventStreamStateModel(Base):
    __tablename__ = "event_stream_states"
    __table_args__ = (
        UniqueConstraint("tenant_id", "integration_id", name="uq_event_stream_tenant_int"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default-soc", index=True)
    integration_id: Mapped[str] = mapped_column(String(80))
    adapter_id: Mapped[str] = mapped_column(String(48))
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(32), default="stopped")
    last_offset: Mapped[int] = mapped_column(BigInteger, default=0)
    events_received: Mapped[int] = mapped_column(Integer, default=0)
    detections_ingested: Mapped[int] = mapped_column(Integer, default=0)
    last_error: Mapped[str] = mapped_column(Text, default="")
    last_event_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
