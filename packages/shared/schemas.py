"""Canonical Pydantic v2 schemas shared across Control Plane, Agent Runtime, and MCP Runner."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

from packages.shared.time_utils import NOT_RECORDED


class Role(StrEnum):
    ADMIN = "admin"
    CONTAINMENT_APPROVER = "containment_approver"
    TIER2_ANALYST = "tier2_analyst"
    TIER1_ANALYST = "tier1_analyst"
    READONLY = "readonly"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class KillChainStage(StrEnum):
    RECON = "recon"
    INITIAL_ACCESS = "initial_access"
    EXECUTION = "execution"
    PERSISTENCE_PRIVESC = "persistence_privesc"
    DEFENSE_EVASION_CRED = "defense_evasion_cred"
    LATERAL_MOVEMENT = "lateral_movement"
    EXFIL_IMPACT = "exfil_impact"


KILL_CHAIN_ORDER: list[KillChainStage] = [
    KillChainStage.RECON,
    KillChainStage.INITIAL_ACCESS,
    KillChainStage.EXECUTION,
    KillChainStage.PERSISTENCE_PRIVESC,
    KillChainStage.DEFENSE_EVASION_CRED,
    KillChainStage.LATERAL_MOVEMENT,
    KillChainStage.EXFIL_IMPACT,
]


class DeviceTriageBucket(StrEnum):
    RECOMMENDED = "recommended"
    NEEDS_LOOK = "needs_look"
    WATCHING = "watching"
    NOT_A_CONCERN = "not_a_concern"
    INVESTIGATING = "investigating"


class AutonomyTier(StrEnum):
    OBSERVE = "observe"
    ENRICH_TRIAGE = "enrich_triage"
    PROPOSE_RESPONSE = "propose_response"
    FOUR_EYES_DESTRUCTIVE = "four_eyes_destructive"


AUTONOMY_ORDER: dict[AutonomyTier, int] = {
    AutonomyTier.OBSERVE: 0,
    AutonomyTier.ENRICH_TRIAGE: 1,
    AutonomyTier.PROPOSE_RESPONSE: 2,
    AutonomyTier.FOUR_EYES_DESTRUCTIVE: 3,
}

DESTRUCTIVE_ACTIONS: frozenset[str] = frozenset(
    {"isolate_host", "block_ip", "disable_user", "rtr_exec", "quarantine_file"}
)


class SourceKind(StrEnum):
    GENERIC_SIEM = "generic_siem"
    WEBHOOK = "webhook"
    WAZUH = "wazuh"
    ELASTIC = "elastic"
    MCP = "mcp"


class SourceHealthState(StrEnum):
    HEALTHY = "healthy"
    NO_ATTEMPT_YET = "no_attempt_yet"
    FAILING_ONCE = "failing_once"
    UNHEALTHY = "unhealthy"
    SWITCHED_OFF = "switched_off"
    UNKNOWN = "unknown"


class CaseStatus(StrEnum):
    PLANNED = "planned"
    INVESTIGATING = "investigating"
    VERDICT = "verdict"
    CLOSED = "closed"


class ApprovalStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXECUTED = "executed"
    FAILED = "failed"


# --- Findings & Triage ---


class FindingCreate(BaseModel):
    tenant_id: str = "default-soc"
    source_id: str
    external_id: str | None = None
    title: str = Field(min_length=1, max_length=500)
    description: str = ""
    severity: Severity = Severity.MEDIUM
    entity_host: str = ""
    entity_ip: str = ""
    entity_user: str = ""
    mitre_techniques: list[str] = Field(default_factory=list)
    iocs: list[str] = Field(default_factory=list)
    raw_payload: dict[str, Any] = Field(default_factory=dict)


class FindingRead(BaseModel):
    id: str
    tenant_id: str
    source_id: str
    external_id: str | None = None
    title: str
    description: str
    severity: Severity
    entity_host: str
    entity_ip: str
    entity_user: str
    kill_chain_stage: KillChainStage
    mitre_techniques: list[str]
    iocs: list[str]
    risk_score: int
    triage_bucket: DeviceTriageBucket
    case_id: str | None = None
    created_at: datetime
    created_at_wib: str


class DeviceTriageRow(BaseModel):
    entity_key: str
    entity_host: str
    entity_ip: str
    bucket: DeviceTriageBucket
    finding_count: int
    max_risk_score: int
    max_severity: Severity
    kill_chain_stages: list[KillChainStage]
    kill_chain_progress_pct: int
    mitre_techniques: list[str]
    what_is_new: str
    snooze_until_wib: str = NOT_RECORDED
    latest_finding_wib: str = NOT_RECORDED


class TriageActionRequest(BaseModel):
    entity_key: str
    action: str = Field(pattern="^(investigate|watch|snooze|dismiss)$")
    note: str = ""
    days: int = Field(default=30, ge=1, le=365)


# --- Epistemic Brief & Cases ---


class HypothesisItem(BaseModel):
    statement: str
    falsification_criteria: str
    status: str = Field(
        default="open",
        pattern="^(open|confirmed|falsified|supported|refuted|inconclusive)$",
    )
    reason: str = ""
    supporting_evidence: list[str] = Field(default_factory=list)
    contradicting_evidence: list[str] = Field(default_factory=list)


class ClaimVerification(BaseModel):
    claim: str
    status: str = Field(default="unverified", pattern="^(verified|disputed|contradicted|unverified)$")
    evidence_ref: str = NOT_RECORDED


class EpistemicBrief(BaseModel):
    verdict: str = "inconclusive"
    confidence_pct: int | None = Field(default=None, ge=0, le=100)
    summary: str = ""
    hypotheses: list[HypothesisItem] = Field(default_factory=list)
    claims: list[ClaimVerification] = Field(default_factory=list)
    would_settle_it: list[str] = Field(default_factory=list)
    what_it_cannot_see: list[str] = Field(default_factory=list)
    measured_telemetry: dict[str, str | int | float] = Field(
        default_factory=lambda: {
            "alerts_correlated": 0,
            "edr_process_tree": NOT_RECORDED,
            "network_pcap": NOT_RECORDED,
            "identity_signin_logs": NOT_RECORDED,
        }
    )
    next_steps: list[str] = Field(default_factory=list)


class CaseCreate(BaseModel):
    tenant_id: str = "default-soc"
    title: str = Field(min_length=1, max_length=300)
    severity: Severity = Severity.MEDIUM
    finding_ids: list[str] = Field(default_factory=list)
    assigned_to: str | None = None


class CaseUpdate(BaseModel):
    title: str | None = None
    status: CaseStatus | None = None
    severity: Severity | None = None
    assigned_to: str | None = None


class CaseEvidenceClaimCreate(BaseModel):
    claim: str = Field(min_length=1, max_length=1000)
    evidence_ref: str = Field(min_length=1, max_length=500)
    status: str = Field(default="verified", pattern="^(verified|disputed|unverified)$")


class CaseHypothesisUpdate(BaseModel):
    status: str = Field(pattern="^(open|confirmed|falsified)$")
    reason: str = Field(default="", max_length=500)


class CaseVerdictSubmit(BaseModel):
    verdict: str = Field(pattern="^(true_positive|false_positive|benign_true_positive|inconclusive)$")
    confidence_pct: int | None = Field(default=None, ge=0, le=100)
    summary: str = Field(min_length=1, max_length=4000)
    close_case: bool = False
    entity_key: str | None = None
    mitre_techniques: list[str] = Field(default_factory=list)


class CaseContainmentPropose(BaseModel):
    action_type: str = Field(pattern="^(isolate_host|block_ip|disable_user|rtr_exec)$")
    target_connector: str = "generic_siem"
    parameters: dict[str, Any] = Field(default_factory=dict)
    reason: str = Field(min_length=1, max_length=1000)


class CaseRead(BaseModel):
    id: str
    tenant_id: str
    title: str
    status: CaseStatus
    severity: Severity
    verdict: str
    confidence_pct: int | None = None
    epistemic_brief: EpistemicBrief
    assigned_to: str | None = None
    finding_count: int = 0
    created_at: datetime
    created_at_wib: str
    updated_at: datetime
    updated_at_wib: str


# --- Autonomy, Approvals & Ledger ---


class AutonomyUpdateRequest(BaseModel):
    target_tier: AutonomyTier
    reason: str = Field(min_length=1, max_length=500)
    actor_type: str = Field(default="human", pattern="^(human|agent|system)$")


class ApprovalRequestCreate(BaseModel):
    case_id: str | None = None
    run_id: str | None = None
    action_type: str = Field(min_length=1, max_length=120)
    target_connector: str = "generic_siem"
    parameters: dict[str, Any] = Field(default_factory=dict)
    reason: str = ""
    requested_by: str = "agent:responder"


class ApprovalDecisionRequest(BaseModel):
    decision: str = Field(pattern="^(approve|reject)$")
    comment: str = ""


class ApprovalRead(BaseModel):
    id: str
    tenant_id: str
    case_id: str | None = None
    run_id: str | None = None
    action_type: str
    target_connector: str
    parameters: dict[str, Any]
    destructive: bool
    required_approvals: int
    status: ApprovalStatus
    requested_by: str
    proposer_id: str | None = None
    approvers: list[str]
    rejected_by: str | None = None
    reason: str
    execution_result: dict[str, Any] | None = None
    created_at_wib: str
    executed_at_wib: str = NOT_RECORDED


class LedgerEntryRead(BaseModel):
    seq: int
    id: str
    tenant_id: str
    run_id: str | None = None
    case_id: str | None = None
    event_type: str
    actor: str
    payload: dict[str, Any]
    prev_hash: str
    entry_hash: str
    created_at_wib: str


class LedgerVerificationResult(BaseModel):
    valid: bool
    checked_entries: int
    broken_seq: int | None = None
    message: str


# --- Federation & Sources ---


class SourceConfigCreate(BaseModel):
    id: str | None = None
    name: str = Field(min_length=1, max_length=200)
    kind: SourceKind
    config: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True
    autonomy_tier: AutonomyTier = AutonomyTier.ENRICH_TRIAGE


class SourceHealthRead(BaseModel):
    id: str
    tenant_id: str
    name: str
    kind: SourceKind
    enabled: bool
    autonomy_tier: AutonomyTier
    health_state: SourceHealthState
    consecutive_failures: int
    dropped_total: int
    last_attempt_wib: str = NOT_RECORDED
    last_data_wib: str = NOT_RECORDED
    last_error: str = NOT_RECORDED


class InstallReadinessRead(BaseModel):
    ready: bool
    checks: dict[str, dict[str, Any]]
    summary: str


# --- System of Learning & Retrospective TI Re-Sweep ---


class VerdictMemoryCreate(BaseModel):
    case_id: str | None = None
    entity_key: str
    mitre_techniques: list[str] = Field(default_factory=list)
    verdict: str
    confidence_pct: int | None = Field(default=None, ge=0, le=100)
    summary: str


class VerdictMemoryMatch(BaseModel):
    id: str
    case_id: str | None = None
    entity_key: str
    mitre_techniques: list[str]
    verdict: str
    confidence_pct: int | None = None
    summary: str
    similarity: float
    created_at_wib: str


class IOCItemCreate(BaseModel):
    ioc_type: str = Field(pattern="^(ip|domain|hash|cve|url)$")
    value: str = Field(min_length=1, max_length=500)
    source: str = "manual"
    severity: Severity = Severity.HIGH
    cve_id: str | None = None
    description: str = ""
    auto_resweep: bool = True


class IOCItemRead(BaseModel):
    id: str
    tenant_id: str
    ioc_type: str
    value: str
    source: str
    severity: Severity
    cve_id: str | None = None
    description: str
    created_at_wib: str


class TIResweepMatchRead(BaseModel):
    id: str
    ioc_id: str
    ioc_value: str
    finding_id: str
    case_id: str | None = None
    matched_field: str
    matched_value: str
    created_at_wib: str


class TIResweepResult(BaseModel):
    swept_findings: int
    new_matches: int
    matches: list[TIResweepMatchRead]


# --- Phase 2 Sprint 1: Bounded Deep Hunt, FinOps & Agent Evals ---


class DeepHuntCreate(BaseModel):
    hypothesis: str = Field(min_length=3, max_length=500)
    case_id: str | None = None
    max_rounds: int = Field(default=3, ge=1, le=10)
    max_tokens: int = Field(default=4000, ge=256, le=32000)
    budget_usd: float = Field(default=1.0, ge=0.0, le=50.0)
    model: str | None = None
    mock_mode: bool = False


class DeepHuntRoundRead(BaseModel):
    round: int
    query: str
    matched_findings: int
    matched_iocs: int
    recalled_verdicts: int
    tokens_used: int
    estimated_usd: float
    synthesis: str


class DeepHuntRead(BaseModel):
    id: str
    tenant_id: str
    case_id: str | None = None
    hypothesis: str
    model: str
    status: str
    stop_reason: str
    rounds_completed: int
    max_rounds: int
    tokens_used: int
    max_tokens: int
    spent_usd: float
    budget_usd: float
    what_this_checks: list[str]
    what_it_cannot_see: list[str]
    rounds: list[DeepHuntRoundRead]
    routing_note: str = ""
    created_by: str
    created_at_wib: str


class FinOpsSummaryRead(BaseModel):
    total_calls: int
    total_tokens: int
    total_spent_usd: float | str
    by_model: dict[str, dict[str, Any]]
    zero_cost_share_pct: float | str


class FinOpsPolicyUpdate(BaseModel):
    daily_budget_usd: float = Field(default=5.0, gt=0.0, le=100000.0)
    monthly_budget_usd: float = Field(default=100.0, gt=0.0, le=1000000.0)
    daily_token_limit: int = Field(default=200000, ge=1000, le=500000000)
    warn_pct: int = Field(default=70, ge=1, le=99)
    critical_pct: int = Field(default=90, ge=2, le=100)
    ollama_fallback_enabled: bool = True
    ollama_fallback_model: str = Field(default="ollama/llama3.1:8b", min_length=1, max_length=160)


class FinOpsPolicyRead(BaseModel):
    tenant_id: str
    daily_budget_usd: float
    monthly_budget_usd: float
    daily_token_limit: int
    warn_pct: int
    critical_pct: int
    ollama_fallback_enabled: bool
    ollama_fallback_model: str
    updated_by: str
    updated_at_wib: str


class FinOpsUsageStatusRead(BaseModel):
    policy: FinOpsPolicyRead
    daily_spent_usd: float
    monthly_spent_usd: float
    daily_tokens_used: int
    daily_pct: float
    monthly_pct: float
    token_pct: float
    max_pct: float
    status: str


class WebhookSecretRotateRead(BaseModel):
    source_id: str
    webhook_secret: str
    signature_header: str = "X-Webhook-Signature"
    timestamp_header: str = "X-Webhook-Timestamp"
    algorithm: str = "HMAC-SHA256"
    note: str = "Save this secret now; it is encrypted at rest (ML-KEM-768 enc:v2-pq) and shown only once."


class EvalScenarioRead(BaseModel):
    id: str
    name: str
    description: str
    airgapped_compatible: bool


class EvalRunRequest(BaseModel):
    scenario_id: str
    case_id: str | None = None
    model: str | None = None
    airgapped_ollama: bool = False


class EvalAssertionRead(BaseModel):
    name: str
    passed: bool
    detail: str


class EvalRunRead(BaseModel):
    id: str
    tenant_id: str
    scenario_id: str
    status: str
    passed: bool
    model: str
    assertions: list[EvalAssertionRead]
    summary: str
    created_by: str
    created_at_wib: str


# --- Integrations & MCP Hub (Vigil 1:1 style) + AI Models ---


class IntegrationSaveRequest(BaseModel):
    base_id: str | None = None
    name: str = Field(min_length=1, max_length=200)
    category: str = "Custom"
    transport: str = Field(default="vendor_slice", pattern="^(vendor_slice|http|stdio|webhook)$")
    enabled: bool = True
    config: dict[str, Any] = Field(default_factory=dict)


class IntegrationRead(BaseModel):
    id: str
    tenant_id: str
    base_id: str | None = None
    name: str
    category: str
    transport: str
    enabled: bool
    config: dict[str, Any]
    secrets_set: dict[str, bool]
    health_state: str
    last_test_wib: str = NOT_RECORDED
    last_error: str = NOT_RECORDED
    updated_at_wib: str


class IntegrationTestResult(BaseModel):
    id: str
    success: bool
    health_state: str
    message: str
    latency_ms: int | None = None
    tested_at_wib: str


class McpJsonImportRequest(BaseModel):
    raw_json: str = Field(min_length=2)


class AIProviderSaveRequest(BaseModel):
    default_model: str = "ollama/qwen2.5:7b"
    tier_models: dict[str, str] = Field(default_factory=dict)
    providers: dict[str, dict[str, Any]] = Field(default_factory=dict)


class AIProviderConfigRead(BaseModel):
    tenant_id: str
    default_model: str
    tier_models: dict[str, str]
    providers: dict[str, dict[str, Any]]
    updated_by: str
    updated_at_wib: str
