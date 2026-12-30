const API_BASE = import.meta.env.VITE_API_BASE ?? ''

export function getToken(): string | null {
  return localStorage.getItem('agentic_soc_token')
}

export function setToken(token: string | null): void {
  if (token) localStorage.setItem('agentic_soc_token', token)
  else localStorage.removeItem('agentic_soc_token')
}

export function formatError(err: unknown): string {
  return err instanceof Error ? err.message : `${err}`
}

export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getToken()
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...((init.headers as Record<string, string>) || {})
  }
  if (token) headers['Authorization'] = `Bearer ${token}`
  const res = await fetch(`${API_BASE}${path}`, { ...init, headers })
  if (!res.ok) {
    const text = await res.text()
    throw new Error(`${res.status}: ${text}`)
  }
  if (res.status === 204) return undefined as T
  return res.json() as Promise<T>
}

export async function downloadFile(path: string, filename: string): Promise<void> {
  const token = getToken()
  const headers: Record<string, string> = {}
  if (token) headers['Authorization'] = `Bearer ${token}`
  const res = await fetch(`${API_BASE}${path}`, { headers })
  if (!res.ok) {
    const text = await res.text()
    throw new Error(`${res.status}: ${text}`)
  }
  const blob = await res.blob()
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  URL.revokeObjectURL(url)
}

export interface AuthUser {
  user_id?: string
  id?: string
  username: string
  role: string
  tenant_id: string
  totp_enabled?: boolean
}

export interface SourceHealth {
  id: string
  name: string
  kind: string
  enabled: boolean
  autonomy_tier: string
  health_state: string
  consecutive_failures: number
  last_attempt_wib: string
  last_data_wib: string
  last_error: string
}

export interface InstallReadiness {
  ready: boolean
  checks: Record<string, { ok: boolean; detail: string }>
  summary: string
}

export interface Finding {
  id: string
  source_id: string
  title: string
  description: string
  severity: string
  entity_host: string
  entity_ip: string
  entity_user: string
  kill_chain_stage: string
  mitre_techniques: string[]
  iocs: string[]
  risk_score: number
  triage_bucket: string
  case_id: string | null
  created_at_wib: string
}

export interface DeviceTriageRow {
  entity_key: string
  entity_host: string
  entity_ip: string
  bucket: string
  finding_count: number
  max_risk_score: number
  max_severity: string
  kill_chain_stages: string[]
  kill_chain_progress_pct: number
  mitre_techniques: string[]
  what_is_new: string
  snooze_until_wib: string
  latest_finding_wib: string
}

export interface CaseItem {
  id: string
  title: string
  status: string
  severity: string
  verdict: string
  confidence_pct: number | null
  finding_count: number
  created_at_wib: string
  updated_at_wib: string
  epistemic_brief: {
    verdict: string
    confidence_pct: number | null
    summary: string
    hypotheses: Array<{
      statement: string
      falsification_criteria: string
      status: string
      reason?: string
    }>
    claims: Array<{ claim: string; status: string; evidence_ref: string }>
    would_settle_it: string[]
    what_it_cannot_see: string[]
    measured_telemetry: Record<string, string | number>
    next_steps: string[]
  }
}

export interface LedgerEntry {
  seq: number
  id: string
  event_type: string
  actor: string
  payload: Record<string, unknown>
  entry_hash: string
  created_at_wib: string
}

export interface ApprovalItem {
  id: string
  case_id: string | null
  action_type: string
  target_connector: string
  destructive: boolean
  required_approvals: number
  status: string
  requested_by: string
  proposer_id?: string | null
  approvers: string[]
  reason: string
  execution_result?: Record<string, unknown> | null
  created_at_wib: string
  executed_at_wib: string
}

export interface LedgerVerification {
  valid: boolean
  checked_entries: number
  broken_seq: number | null
  message: string
}

export interface VerdictMatch {
  id: string
  entity_key: string
  mitre_techniques: string[]
  verdict: string
  confidence_pct: number | null
  summary: string
  similarity: number
  created_at_wib: string
}

export interface IOCItem {
  id: string
  ioc_type: string
  value: string
  source: string
  severity: string
  cve_id: string | null
  description: string
  created_at_wib: string
}

export interface ResweepMatch {
  id: string
  ioc_value: string
  finding_id: string
  case_id: string | null
  matched_field: string
  matched_value: string
  created_at_wib: string
}

export interface DeepHuntItem {
  id: string
  case_id: string | null
  hypothesis: string
  model: string
  status: string
  stop_reason: string
  rounds_completed: number
  max_rounds: number
  tokens_used: number
  max_tokens: number
  spent_usd: number
  budget_usd: number
  what_this_checks: string[]
  what_it_cannot_see: string[]
  rounds: Array<{
    round: number
    query: string
    matched_findings: number
    matched_iocs: number
    recalled_verdicts: number
    tokens_used: number
    estimated_usd: number
    synthesis: string
  }>
  routing_note?: string
  created_by: string
  created_at_wib: string
}

export interface FinOpsSummary {
  total_calls: number
  total_tokens: number
  total_spent_usd: number | string
  by_model: Record<string, { calls: number; tokens: number; spent_usd: number }>
  zero_cost_share_pct: number | string
}

export interface FinOpsPolicy {
  tenant_id: string
  daily_budget_usd: number
  monthly_budget_usd: number
  daily_token_limit: number
  warn_pct: number
  critical_pct: number
  ollama_fallback_enabled: boolean
  ollama_fallback_model: string
  updated_by: string
  updated_at_wib: string
}

export interface FinOpsUsageStatus {
  policy: FinOpsPolicy
  daily_spent_usd: number
  monthly_spent_usd: number
  daily_tokens_used: number
  daily_pct: number
  monthly_pct: number
  token_pct: number
  max_pct: number
  status: 'ok' | 'warning' | 'critical' | 'exceeded'
}

export interface WebhookSecretRotate {
  source_id: string
  webhook_secret: string
  signature_header: string
  timestamp_header: string
  algorithm: string
  note: string
}

export interface SourceHealthItem {
  id: string
  name: string
  kind: string
  enabled: boolean
  health_state: string
}

export interface EvalScenario {
  id: string
  name: string
  description: string
  airgapped_compatible: boolean
}

export interface EvalRunItem {
  id: string
  scenario_id: string
  status: string
  passed: boolean
  model: string
  assertions: Array<{ name: string; passed: boolean; detail: string }>
  summary: string
  created_by: string
  created_at_wib: string
}

export interface IntegrationItem {
  id: string
  tenant_id: string
  base_id: string | null
  name: string
  category: string
  transport: 'vendor_slice' | 'http' | 'stdio' | 'webhook'
  enabled: boolean
  config: Record<string, unknown>
  secrets_set: Record<string, boolean>
  health_state: string
  last_test_wib: string
  last_error: string
  updated_at_wib: string
}

export interface IntegrationTestResult {
  id: string
  success: boolean
  health_state: string
  message: string
  latency_ms: number | null
  tested_at_wib: string
}

export interface McpSurfaceInfo {
  enabled: boolean
  endpoint: string
  https_endpoint?: string
  path: string
  protocol: string
  auth: string
  mutating_tools: string[]
  readonly_blocked: boolean
  tools: Array<{ name: string; description: string }>
}

export interface AIProviderConfig {
  tenant_id: string
  default_model: string
  tier_models: Record<string, string>
  providers: Record<string, { enabled: boolean; base_url: string; api_key_set: boolean }>
  updated_by: string
  updated_at_wib: string
}

export interface McpDiscoverResult {
  server: string
  transport: string
  tools: Array<{ name: string; description?: string; inputSchema?: Record<string, unknown> }>
}

export interface McpCallResult {
  server: string
  transport: string
  tool: string
  result: Record<string, unknown>
  wrapped: string
}

export interface SecretsRotateResult {
  active_key_id: string
  rotated_integration_fields: number
  rotated_ai_provider_keys: number
  rotated_totp_secrets?: number
}

export interface CbomEntry {
  component: string
  algorithm: string
  standard: string
  quantum_level: string
  status: string
}

export interface PqcPosture {
  tenant_id: string
  openssl_version: string
  capabilities: {
    openssl_version: string
    ml_kem_768: boolean
    ml_dsa_65: boolean
    slh_dsa: boolean
    tls_x25519_mlkem768: boolean
  }
  active_secrets_key_id: string
  active_pqc_key_id: string
  ml_dsa_65_public_key_pem: string
  jwt_algorithm: string
  accepted_jwt_algorithms: string[]
  secrets_inventory: {
    total_secrets: number
    pqc_v2_encrypted: number
    aes_v1_encrypted: number
    legacy_plaintext: number
  }
  tls_pqc_profile: string
  cbom: CbomEntry[]
}

export interface TenantUser {
  id: string
  username: string
  role: string
  tenant_id: string
  totp_enabled: boolean
  created_at_wib: string
}

export interface TotpSetupResult {
  secret: string
  otpauth_uri: string
}

export interface WorkflowPhaseTrace {
  phase_id: string
  name: string
  agent: string
  approval_required: boolean
  status: string
  approval_id?: string
  tools_invoked: string[]
  started_at_wib: string
  completed_at_wib: string
  summary: string
}

export interface WorkflowRunItem {
  id: string
  workflow_name: string
  run_kind: string
  target_type: string
  target_id: string
  status: string
  autonomy_tier: string
  demoted_reason: string | null
  phases: WorkflowPhaseTrace[]
  pending_approval_id: string | null
  started_at_wib: string
  completed_at_wib: string
}

export interface AttackGraphNode {
  id: string
  kind: 'case' | 'finding' | 'host' | 'ip' | 'user' | 'mitre' | 'ioc' | 'related_case'
  label: string
  meta: Record<string, unknown>
}

export interface AttackGraphEdge {
  source: string
  target: string
  relation: string
}

export interface AttackGraphResponse {
  case_id: string
  nodes: AttackGraphNode[]
  edges: AttackGraphEdge[]
  shortest_path: string[]
  blast_radius: {
    findings: number
    hosts: number
    ips: number
    users: number
    mitre_techniques: number
    iocs: number
    related_cases: number
    total_nodes: number
    total_edges: number
  }
}

export interface AgentSkillItem {
  id: string
  name: string
  category: string
  description: string
  instructions: string
  required_tools: string[]
  is_builtin: boolean
  enabled: boolean
  created_by: string
  updated_at_wib: string
}

export interface CustomAgentItem {
  id: string
  name: string
  tier: string
  description: string
  system_prompt: string
  autonomy_cap: string
  max_steps: number
  model_override: string
  tools: string[]
  needs: string[]
  skill_ids: string[]
  skills: AgentSkillItem[]
  is_builtin: boolean
  enabled: boolean
  created_by: string
  updated_at_wib: string
}

export interface AgentSwarmItem {
  id: string
  name: string
  description: string
  coordinator_agent_id: string
  member_agent_ids: string[]
  max_rounds: number
  budget_usd: number
  enabled: boolean
  created_by: string
  updated_at_wib: string
}

export interface SwarmRunItem {
  id: string
  swarm_id: string
  swarm_name: string
  target_type: string
  target_id: string
  objective: string
  status: string
  rounds_completed: number
  spent_usd: number
  member_outputs: Array<{
    agent_id: string
    agent_name: string
    tier: string
    skills_applied: string[]
    tools_available: string[]
    summary: string
  }>
  synthesis: string
  created_by: string
  started_at_wib: string
  completed_at_wib: string
}

export interface PlatformSettingEntry {
  key: string
  label: string
  category: string
  type: 'bool' | 'int' | 'float' | 'select' | 'string_list'
  options?: string[]
  min?: number
  max?: number
  env_var: string
  env_default: unknown
  effective_value: unknown
  overridden: boolean
  high_risk: boolean
  high_risk_when?: boolean
  description: string
}

export interface PlatformSettingsResponse {
  tenant_id: string
  can_edit: boolean
  updated_by: string
  updated_at_wib: string
  settings: PlatformSettingEntry[]
}

export interface SkillAuditFinding {
  severity: 'critical' | 'warning'
  category: string
  message: string
  evidence: string
}

export interface SkillAuditResult {
  verdict: 'pass' | 'warn' | 'blocked'
  risk_score: number
  passed: boolean
  findings: SkillAuditFinding[]
}

export interface CuratedSkillItem {
  slug: string
  name: string
  category: string
  origin: string
  source_url: string
  description: string
  required_tools: string[]
  instructions: string
  installed: boolean
}

export interface SkillPreviewResponse {
  parsed: {
    name: string
    category: string
    description: string
    instructions: string
    required_tools: string[]
  }
  audit: SkillAuditResult
  source_ref: string
}

export interface TaxiiFeed {
  id: string
  tenant_id: string
  name: string
  discovery_url: string
  api_root: string
  collection_id: string
  auth_type: 'none' | 'bearer' | 'api_key' | 'basic'
  api_key_set: boolean
  enabled: boolean
  last_sync_at_wib: string
  last_status: string
  last_ingested_count: number
  created_by: string
  updated_at_wib: string
}

export interface IngestedIocPreview {
  id: string
  ioc_type: string
  value: string
  severity: string
  source: string
  description: string
}

export interface StixIngestResult {
  parsed: number
  ingested: number
  skipped: number
  swept_findings: number
  resweep_matches: number
  new_ioc_ids: string[]
  ingested_items?: IngestedIocPreview[]
  catalog_version?: string
  feed_id?: string
  status?: string
}

export interface AIProviderDiscoverResult {
  provider: string
  endpoint: string
  reachable: boolean
  count: number
  models: string[]
  latency_ms: number
  error: string | null
}

export interface BifrostSyncResult {
  synced: boolean
  bifrost_url: string
  providers_synced: string[]
  bifrost_models_count: number
  errors: string[]
  synced_at_wib: string
}

export interface BifrostModelsResponse {
  reachable: boolean
  bifrost_url: string
  models: string[]
  count: number
  error: string | null
}

export interface CopilotChatResponse {
  reply: string
  model: string
  mode: string
  latency_ms: number
  routing_note: string
  usage: {
    prompt_tokens: number
    completion_tokens: number
    total_tokens: number
    estimated_usd: number
  }
  context_counts: {
    cases: number
    findings: number
    iocs: number
    verdicts: number
  }
}

export interface NotificationChannel {
  id: string
  tenant_id: string
  name: string
  channel_type: 'telegram' | 'slack' | 'discord' | 'teams' | 'webhook'
  target_url_set: boolean
  secret_set: boolean
  chat_id: string
  events: string[]
  enabled: boolean
  last_sent_at_wib: string
  last_status: string
  created_by: string
  updated_at_wib: string
}

export interface NotificationDelivery {
  id: string
  channel_id: string
  channel_name: string
  event_type: string
  status: string
  detail: string
  created_at_wib: string
}

export interface ScheduledJob {
  id: string
  tenant_id: string
  job_kind: string
  name: string
  interval_minutes: number
  enabled: boolean
  config: Record<string, unknown>
  last_run_at_wib: string
  next_run_at_wib: string
  last_status: string
  last_summary: string
  updated_by: string
  updated_at_wib: string
}

export interface DetectionRule {
  id: string
  tenant_id: string
  name: string
  rule_type: 'sigma' | 'yara'
  severity: string
  description: string
  rule_content: string
  mitre_techniques: string[]
  enabled: boolean
  match_count: number
  last_matched_at_wib: string
  created_by: string
  updated_at_wib: string
}

export interface DetectionScanResult {
  rule_id: string
  rule_name: string
  rule_type: string
  scanned_findings: number
  match_count: number
  matches: Array<{
    finding_id: string
    title: string
    severity: string
    entity_host: string
    entity_ip: string
    created_at_wib: string
  }>
}

export interface SlaCaseItem {
  case_id: string
  title: string
  severity: string
  status: string
  ack_target_min: number
  resolve_target_min: number
  age_min: number
  mtta_min: number | null
  mttr_min: number | null
  sla_status: 'on_track' | 'at_risk' | 'breached' | 'met'
  breached: boolean
  created_at_wib: string
}

export interface SlaSummary {
  total_cases: number
  open_cases: number
  on_track_cases: number
  at_risk_cases: number
  breached_cases: number
  avg_mtta_min: number | string
  avg_mttr_min: number | string
  cases: SlaCaseItem[]
}

export interface PullAlertsResult {
  integration_id: string
  adapter_id: string
  source_id: string
  fetched: number
  ingested: number
  skipped: number
  cases_created: number
  pulled_at_wib: string
}

export interface PublicTiSyncResult {
  feed: string
  source: string
  label: string
  fetched: number
  ingested: number
  skipped: number
  resweep_matches: number
  ingested_items: IngestedIocPreview[]
  synced_at_wib: string
}

export interface IocEnrichmentItem {
  provider: string
  verdict: string
  score: number | null
  summary: string
  cached: boolean
  enriched_at_wib: string
}

export interface IocEnrichmentResult {
  ioc_type: string
  value: string
  local_watchlist_hits: Array<{ source: string; severity: string; description: string; cve_id: string | null }>
  configured_providers: string[]
  results: IocEnrichmentItem[]
}

export interface OnboardingChecklist {
  ready_count: number
  total_count: number
  pct: number
  items: Array<{ key: string; title: string; ok: boolean; detail: string; tab: string }>
}

export interface EvidenceCrawlEntry {
  source: string
  adapter?: string
  tool?: string
  kind?: string
  ok: boolean
  hit_count: number
  latency_ms: number
  summary: string
}

export interface EvidenceCrawlStage {
  stage: number
  name: string
  items: EvidenceCrawlEntry[]
}

export interface EvidenceCrawlItem {
  id: string
  finding_id: string | null
  case_id: string | null
  trigger_mode: string
  status: string
  evidence_count: number
  mcp_calls: number
  duration_ms: number
  stages: EvidenceCrawlStage[]
  blind_spots: string[]
  ai_summary: string
  triggered_by: string
  created_at_wib: string
}

export interface DatafeedStatus {
  syslog_enabled: boolean
  syslog_port: number
  syslog_allowed_cidrs: string[]
  passive_min_ingest_severity: string
  passive_dedup_window_minutes: number
  active_crawl_auto_severities: string[]
  active_crawl_max_mcp_calls: number
  active_crawl_ai_synthesis: boolean
  siem_poll_enabled: boolean
  active_pull_connectors: number
  active_mcp_servers: number
  total_crawls: number
  total_findings: number
}

export interface IngestTokenResult {
  source_id: string
  tenant_id: string
  ingest_token: string
  hook_path: string
  webhook_path: string
}

export interface WebhookDeliveryItem {
  id: string
  source_id: string
  auth_mode: string
  http_status: number
  outcome: string
  detected_format: string
  remote_ip: string
  finding_id: string | null
  error_detail: string
  payload_preview: Record<string, unknown>
  created_at_wib: string
}

export interface EventStreamStatusItem {
  integration_id: string
  name: string
  adapter_id: string
  base_url: string
  credentials_ready: boolean
  enabled: boolean
  status: string
  last_offset: number
  events_received: number
  detections_ingested: number
  last_error: string
  last_event_at_wib: string
  updated_at_wib: string
}
