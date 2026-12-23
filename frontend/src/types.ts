export type Section =
  | 'overview'
  | 'map'
  | 'scanner'
  | 'equipment'
  | 'vulnerabilities'
  | 'monitoring'
  | 'agents'
  | 'assessments'
  | 'campaigns'
  | 'automation'
  | 'configs'
  | 'soc'
  | 'hunting'
  | 'security_intelligence'
  | 'websecurity'
  | 'firewall'
  | 'missions'
  | 'ad'
  | 'compliance'
  | 'exploitation'
  | 'tools'
  | 'privileges'
  | 'assistant'
  | 'reports'
  | 'settings'

export interface Overview {
  hosts: number
  hosts_up: number
  services_open: number
  findings: number
  findings_by_severity: Record<string, number>
  findings_by_status: Record<string, number>
  kev_findings: number
  open_alerts: number
  monitor_samples: number
  backups_ok: number
  recommendations: number
  reports: number
  tasks: number
  tool_invocations: number
}

export interface Host {
  id: string
  ip: string
  mac: string | null
  hostname: string | null
  vendor: string | null
  device_type: string
  os_guess: string | null
  status: string
  discovery_source: string | null
  first_seen: string | null
  last_seen: string | null
  open_ports: number
}

export interface Topology {
  nodes: Array<{ id: string; ip: string; hostname: string | null; mac: string | null; vendor: string | null; status: string }>
  edges: Array<{ id: string; source: string; target: string; relation: string; evidence: Record<string, unknown> }>
}

export interface ToolStatus {
  name: string
  category: string
  binary: string
  available: boolean
  installed: boolean
  version: string | null
  permissions_ok: boolean
  reason: string
}

export interface Finding {
  id: string
  host_id: string
  ip: string | null
  cve_id: string | null
  title: string
  severity: string
  cvss_score: number | null
  epss_score: number | null
  kev: boolean
  status: string
  source: string
  detected_version: string | null
  evidence: Record<string, unknown>
  verified_by: string | null
}

export interface Alert {
  id: string
  ip: string | null
  rule_id: string
  title: string
  description: string
  severity: string
  category: string
  status: string
  evidence: Record<string, unknown>
  created_at: string
}

export interface AgentInfo {
  name: string
  module: string
  class: string
  actions: string[]
}

export interface EventMessage {
  id: string
  type: string
  payload: Record<string, unknown>
  severity: string
  timestamp: string
}

export interface ScheduledJobOut {
  id: string
  name: string
  action_type: string
  target: string | null
  interval_minutes: number
  enabled: boolean
  max_runs: number | null
  runs_count: number
  last_run_at: string | null
  last_status: string
  last_result: Record<string, unknown>
  next_run_at: string | null
  created_by: string | null
}

export interface SchedulerStatus {
  running: boolean
  last_tick: string | null
  jobs_executed_last_tick: number
  tick_seconds: number
}

export interface AutomationAction {
  key: string
  label: string
  requires_target: boolean
  active: boolean
}

export interface ConfigVersion {
  version: number | null
  backup_id: string
  created_at: string
  status: string
  sha256: string
  byte_size: number
  vendor_adapter: string
  protocol: string
  config_type: string
  error: string | null
  diff: { added_lines: number; removed_lines: number; anomalies: number } | null
}

export interface ConfigVersions {
  host_id: string
  ip: string
  vendor: string | null
  versions_ok: number
  collections: number
  versions: ConfigVersion[]
}

export interface IntegrityResult {
  backup_id: string
  expected_sha256: string
  recorded_size: number
  integrity: string
  reason?: string
  actual_sha256?: string
  actual_size?: number
}

export interface SocIncident {
  id: string
  title: string
  description: string
  severity: string
  status: string
  assignee: string | null
  source: string
  host_id: string | null
  alert_ids: string[]
  created_at: string
  updated_at: string
  evidence?: Record<string, unknown>
  timeline?: Array<{ at: string; actor: string; action: string; note: string }>
  resolution?: string
}

export interface SocEvent {
  id: string
  created_at: string
  source: string
  event_type: string
  severity: string
  source_ip: string | null
  username: string | null
  message: string
  raw: string
}

export interface YaraStatus {
  available: boolean
  engine_version: string | null
  rule_count: number
  rules: string[]
  reason: string
}

export interface YaraResult {
  filename?: string
  sha256: string
  size: number
  matched: boolean
  matches: Array<{ rule: string; meta: Record<string, string>; strings: string[] }>
}

export interface SocOverview {
  incidents: { total: number; open: number; by_status: Record<string, number>; by_severity: Record<string, number> }
  events: { total: number; by_type: Record<string, number> }
  alerts_open: number
  yara: YaraStatus
}

export interface Campaign {
  id: string
  name: string
  objective: string
  level: string
  authorized_scope: string
  allowed_tools: string[]
  risk_level: string
  approval_status: string
  execution_status: string
  owner_id: string | null
  start_time: string | null
  end_time: string | null
  evidence: Record<string, unknown>
  results: Record<string, unknown>
  report_id: string | null
  created_at: string
}

export interface CampaignRunnerStatus {
  running: boolean
  campaign_id: string | null
  stop_requested: boolean
  started_at: string | null
}

export interface MissionTaskView {
  id: string
  agent_id: string
  task_type: string
  status: string
  priority: number
  depends_on: string[]
  attempts?: number
  error?: string | null
  result?: Record<string, any>
}

export interface MissionDetail {
  id: string
  objective: string
  scope: string
  status: string
  engine: string
  engine_reason: string
  risk_level: string
  owner: string | null
  created_at: string
  tasks: MissionTaskView[]
  last_checkpoint?: { id: string; at: string; state: Record<string, unknown> } | null
  approval_id?: string | null
  analysis?: Record<string, any>
  plan?: Record<string, any>
  coordinators?: Array<{ domain: string; name: string; agent_count: number }>
}

export interface MissionListItem {
  id: string
  objective: string
  status: string
  engine: string
  risk_level: string
  owner: string | null
  created_at: string
  finished_at: string | null
}

export interface MissionRunnerStatus {
  running: boolean
  mission_id: string | null
  stop_requested: boolean
  started_at: string | null
  last_result: Record<string, any> | null
}

export interface ToolFiche {
  tool_id: string
  name: string
  executable: string
  category: string
  team: string
  risk_level: string
  capabilities: string[]
  supported_modes: string[]
  output_format: string
  dependencies: Array<{ tool: string; available: boolean }>
  requires_root: boolean
  installed: boolean
  version: string | null
  permissions_ok: boolean
  available: boolean
  reason: string
  enabled: boolean
  timeout_seconds: number
  description: string
}

export interface ToolCatalog {
  tools: ToolFiche[]
  counts: { total: number; available: number; enabled: number; by_team: Record<string, number> }
  note: string
}

export interface ResourcesStatus {
  profile: string
  profiles: Record<string, { max_concurrent_tools: number; min_free_ram_mb: number; description: string }>
  ram: { total_mb: number; available_mb: number; used_percent: number; min_free_required_mb: number }
  cpu: { percent: number; cores: number | null }
  disk: { free_gb: number; total_gb: number; used_percent: number }
  process: { rss_mb: number; threads: number }
  concurrency: { active_tools: number; limit: number }
  status: string
  recommendation: string
}

export interface PlatformCheck {
  id: string
  title: string
  severity: string
  status: string
  proof: string
  remediation: string
}

export interface PlatformAudit {
  generated_at: string
  global_severity: string
  counts: Record<string, number>
  checks_total: number
  checks: PlatformCheck[]
  note: string
}

export interface RedTeamResult {
  target: string
  authorized_ips: number
  discovery: { tool_used: string | null; hosts: Array<{ ip: string }>; attempts: Array<{ tool: string; status: string; reason?: string }> }
  scan: Array<{ target: string; status?: string; tool?: string; services_found?: number; error?: string }>
  exposure: Array<{ tool: string; target: string; status: string; error: string | null; summary: string }>
  attack_paths: Array<{ id: string; title: string; technique: string; hypothesis: boolean; purple_result: string }>
  notice: string
}

export interface BaselineResult {
  baseline_id: string
  current: { hosts: number; services: number }
  diff: { new_hosts: string[]; new_services: string[]; removed_hosts: string[]; previous_id: string } | null
  alerts_created: number
  note?: string | null
}

export interface CaptureResult {
  status: string
  interface?: string
  capture_filter?: string
  filter?: string
  packets?: number
  anomalies?: Array<{ type: string; severity: string; detail: string }>
  summary?: string
  error?: string
}

export interface LynisResult {
  status: string
  hardening_index: number | null
  warnings: string[]
  suggestions: string[]
  summary?: string
  error?: string
}

export interface PurpleRow {
  path_id: string
  title: string
  technique: string
  technique_name?: string | null
  technique_tactic?: string | null
  detection_expected: string
  result: string
  matching_alerts: Array<{ id: string; rule_id: string; severity: string }>
}

export interface PurpleMetrics {
  generated_at: string
  detection: {
    coverage_pct: number | null
    paths_total: number
    tested_total: number
    detected_total: number
    gaps: string[]
    techniques: Array<{ technique: string; name: string; tactic: string; total: number; detected: number; missed: number; not_tested: number; coverage_pct: number | null }>
    definition: string
  }
  timing: { mttd_seconds: number | null; mttd_samples: number; mttr_seconds: number | null; mttr_samples: number; definition: string }
  quality: {
    alerts_total: number
    alerts_by_status: Record<string, number>
    false_positive_rate_alerts_pct: number | null
    alert_accuracy_pct: number | null
    findings_total: number
    false_positive_rate_findings_pct: number | null
    definition: string
  }
  note: string
}

export interface PurpleResult {
  detection: { rules_evaluated: number; alerts_created: number; open_alerts: number } | null
  summary: { total: number; detected: number; missed: number; not_tested: number }
  rows: PurpleRow[]
  notice: string
}

export interface AutonomyStep {
  status: string
  task_id?: string
  trace_id?: string
  summary?: Record<string, unknown>
  error?: string | null
  target?: string
}

export interface AutonomyCycle {
  index: number
  started_at: string
  finished_at?: string
  status: string
  error?: string
  steps: Record<string, AutonomyStep | AutonomyStep[]>
}

export interface AutonomyStatus {
  running: boolean
  stop_requested: boolean
  target: string | null
  interval_seconds: number
  max_cycles: number
  cycles_done: number
  started_at: string | null
  finished_at: string | null
  last_cycle: AutonomyCycle | null
  cycles: AutonomyCycle[]
}

export interface EquipmentOptions {
  vendors: string[]
  ssh_key_configured: boolean
  ssh_client_available: boolean
  default_scan_ports: string
  modes: Record<string, string>
}

export interface OnboardStep {
  status: string
  error?: string
  context?: Record<string, unknown>
}

export interface OnboardResult {
  host: { id: string; ip: string; is_new: boolean; status: string }
  scan: (OnboardStep & {
    tool?: string
    hosts_scanned?: number
    checks?: number
    services_found?: number
    services?: Array<{ ip: string; port: number; name?: string | null; banner?: string | null }>
  }) | null
  backup: (OnboardStep & {
    backup_id?: string
    vendor?: string
    sha256?: string
    byte_size?: number
    weak_settings?: number
    diff?: { added_lines: number; removed_lines: number; anomalies: Array<{ type: string; severity: string; line: string }> } | null
  }) | null
  improvements: (OnboardStep & {
    recommendations_created?: number
    weak_settings?: Array<{ id: string; title: string; severity: string; detail: string; status: string }>
    items?: Array<{ id: string; priority: string; title: string; solution: string; potential_impact: string; rollback_procedure: string; approved: boolean }>
  }) | null
}

export interface Operations {
  generated_at: string
  health: {
    score: number
    level: string
    color: string
    formula: string
    status: string
    active_cases: number
    critical_cases: number
  }
  kpis: {
    active_findings: number
    critical_findings: number
    open_alerts: number
    hosts_up: number
    hosts_total: number
    services_open: number
    backups_ok: number
    backups_total: number
    kev_findings: number
    availability_pct: number | null
    tools_available: number
    tools_total: number
  }
  ai_summary: { text: string; provider: string; sources: string[]; kev: number; critical: number }
  attribution: Array<{ source: string; count: number; pct: number }>
  severity: Record<string, number>
  statuses: Record<string, number>
  trend: Array<{ date: string; alertes: number; findings: number; sauvegardes: number }>
  recent_alerts: Array<{
    id: string
    incident: string
    rule_id: string
    title: string
    description: string
    severity: string
    category: string
    status: string
    ip: string | null
    created_at: string
  }>
  top_findings: Array<{
    id: string
    title: string
    severity: string
    status: string
    cvss_score: number | null
    kev: boolean
    ip: string | null
  }>
  topology: {
    nodes: Array<{ id: string; ip: string; status: string; vendor: string | null; device_type: string; critical: boolean }>
    edges: Array<{ source: string; target: string; relation: string; critical: boolean }>
  }
  counts: { recommendations: number; reports: number; tasks: number; tool_invocations: number }
}
