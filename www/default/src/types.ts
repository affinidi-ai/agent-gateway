import type { SurfaceSigning } from './components/surface-builder/elements/types';
import React from 'react';
import type { ChannelProtocol } from './generated/ChannelProtocol';

// API Response Types
export type ChannelType = 'user' | 'onboarding' | 'system' | 'transit';
export type { ChannelProtocol };
export type { SurfaceProtocol } from './generated/SurfaceProtocol';
export type { SurfaceStatus } from './generated/SurfaceStatus';

export const PROTOCOLS = {
  a2a: 'a2a',
  ap2: 'ap2',
  mcp: 'mcp',
  didcomm: 'didcomm',
} as const satisfies Record<ChannelProtocol, ChannelProtocol>;

/** The claim a JWT Bearer method matches its `audiences` against; absent means `aud`. */
export type JwtAudienceClaim = 'aud' | 'azp' | 'client_id';

// Source Authentication configuration (replaces identity_config auth modes + source_authentication_strategy)
export type SourceAuthConfig =
  | {
      type: 'jwt_bearer';
      jwt_verification_strategy_id: string;
      audiences: string[];
      audience_claim?: JwtAudienceClaim;
      token_header: string;
      token_scheme: string;
      forward_header: boolean;
    }
  | { type: 'api_key'; extraction: CredentialExtraction }
  | { type: 'api_key_provider'; extraction: CredentialExtraction; agent_id: string }
  | { type: 'did_auth'; extraction: CredentialExtraction }
  | ({ type: 'mtls' } & MtlsAuthConfig);

// ── mTLS source-auth schema (mirrors src/source_auth/models.rs) ──────────
export type MtlsTrust =
  | { type: 'pinned'; certificate_ids: string[] }
  | {
      type: 'ca';
      ca_certificate_ids: string[];
      require_client_auth_eku?: boolean;
      check_crl?: boolean;
      require_ocsp?: boolean;
    };

export type MtlsIdentityBinding =
  | { type: 'fingerprint' }
  | { type: 'subject_cn' }
  | { type: 'dns_san' }
  | { type: 'uri_san' }
  | { type: 'subject_rdn'; oid: string };

export type MtlsIdentityBindingKind = MtlsIdentityBinding['type'];

export interface MtlsAuthConfig {
  trust: MtlsTrust;
  identity_binding: MtlsIdentityBinding;
  allowed_subjects: string[];
  allow_forwarded: boolean;
}

// Certificate kind drives which trust slot a cert can fill on an mTLS channel.
// Mirrors `src/certificates/mod.rs::CertificateKind`.
export type CertificateKind = 'server_leaf' | 'client_leaf' | 'ca';

export const CERTIFICATE_KINDS: Record<CertificateKind, CertificateKind> = {
  server_leaf: 'server_leaf',
  client_leaf: 'client_leaf',
  ca: 'ca',
};

export const CERTIFICATE_KIND_LABEL: Record<CertificateKind, string> = {
  server_leaf: 'Server leaf',
  client_leaf: 'Client leaf',
  ca: 'Certificate Authority',
};

export interface RequiredHeader {
  name: string;
  pattern: string;
}

export interface AccessTokenMeta {
  id: string;
  name: string;
  description: string;
  user_id: string;
  scopes: string[];
  resource_pattern?: string | null;
  required_headers: RequiredHeader[];
  created_by: string;
  parent_token_id?: string;
  delegation_depth?: number;
  created_at: string;
  last_used_at?: string;
  expires_at?: string;
  revoked_at?: string;
  rotation_generation: number;
  rotated_at?: string;
  rotated_by?: string;
  active: boolean;
}

export interface AccessTokenCreated extends AccessTokenMeta {
  token: string;
}

export interface CreateAccessTokenRequest {
  name: string;
  description: string;
  scopes: string[];
  resource_pattern?: string;
  required_headers: RequiredHeader[];
  expires_at?: string;
}

export type UpdateAccessTokenRequest = Omit<CreateAccessTokenRequest, 'expires_at'>;

export type SourceAuthMode = 'jwt_bearer' | 'api_key' | 'did_auth' | 'mtls';

export const SOURCE_AUTH_MODES = {
  jwt_bearer: 'jwt_bearer',
  api_key: 'api_key',
  did_auth: 'did_auth',
  mtls: 'mtls',
} as const satisfies Record<SourceAuthMode, SourceAuthMode>;

export type CredentialExtraction =
  | { source: 'http_header'; field: string }
  | { source: 'mcp_meta'; field: string }
  | { source: 'a2a_extension'; field: string };

// Managed Identity configuration (replaces identity_config payload mode)
export type ManagedIdentityConfig = {
  type: 'payload_extraction';
  meta_field: string;
  extension_rules?: {
    json_schema?: any;
    rules?: Array<{ [key: string]: any }>;
  };
};

export interface McpToolPolicy {
  id: string;
  name: string;
  description: string;
  policy: string;
  enforce: boolean;
  priority: number;
}

export interface ChannelMetricsData {
  channel_config_id: string;
  time_series: Array<{
    timestamp: string;
    count: number;
    rule_accepts: number;
    rule_denies: number;
    gateway_faults: number;
  }>;
  latency_time_series: Array<{
    timestamp: string;
    avg_latency_ms: number;
    p50_latency_ms: number;
    p95_latency_ms: number;
    p99_latency_ms: number;
    min_latency_ms: number;
    max_latency_ms: number;
    sample_count: number;
  }>;
}

export interface Identity {
  name: string;
  did: string;
  identity_hash: string;
  created_at: string;
  last_used?: string;
  use_count?: number;
  usage_count?: number;
  last_used_at?: string;
  badge?: 'NEW' | 'ACTIVE';
  channel_config_id?: string;
  channel_name?: string;
  is_local?: boolean;
  verified?: boolean;
  agent_identity?: Record<string, any>;
  // DID:webvh specific fields
  trust_score?: number;
  trust_components?: TrustScoreComponents;
  version?: number;
  status?: 'active' | 'inactive';
  has_tee?: boolean;
  has_cloud_attestation?: boolean;
  uuid?: string;
  scid?: string;
  uai?: string;
  origin?: IdentityOrigin;
  display_name?: string;
  display_name_source?: IdentityDisplayNameSource;
  display_name_verified?: boolean;
  display_name_pending?: boolean;
  surface_id?: string;
  surface_name?: string;
  // Every surface this identity is linked to was deleted.
  surface_deleted?: boolean;
  // The API key this identity's DID comes from is revoked or deleted.
  revoked?: boolean;
  credential_principal?: CredentialPrincipal;
  // Every live surface where this DID is the managed agent, sorted by name; omitted when empty.
  managed_surfaces?: ManagedSurfaceRef[];
  trust_recorder?: TrustRecorderStatus;
  trust_recorder_surface?: ManagedSurfaceRef;
  slot?: ManagedSlot;
  /** Credential rotations recorded for this identity; omitted when there are none. */
  rotation_count?: number;
}

export interface ManagedSurfaceRef {
  surface_id: string;
  surface_name: string;
}

/**
 * The surface slot whose identity setting created a managed identity. `caller_bound` is
 * `true` when a Transit Point took the DID from the credential its caller presented.
 */
export type ManagedSlot =
  | { kind: 'protected' }
  | { kind: 'transit_point'; alias: string; caller_bound?: boolean };

/** A change of the stored certificate or API key behind an identity that kept its DID. */
export interface CredentialRotation {
  /** `null` when the change happened before the gateway recorded rotations. */
  rotated_at: string | null;
  /** The identity fields the change replaced, with their earlier values. */
  previous?: Record<string, unknown>;
}

export type TrustRecorderState = 'recorded' | 'partial' | 'failed' | 'skipped' | 'not_attempted';

export type TrustRecorderReason =
  | 'registry_not_found'
  | 'registry_not_connected'
  | 'no_surface_issuer'
  | 'authority_not_found'
  | 'no_response'
  | 'rejected'
  | 'error';

export interface TrustRecorderEntryOutcome {
  trust_registry_id: string;
  state: TrustRecorderState;
  reason: TrustRecorderReason | null;
  created: number;
  already_existed: number;
  failed: number;
}

export interface TrustRecorderStatus {
  state: TrustRecorderState;
  reason: TrustRecorderReason | null;
  last_attempt_at: string | null;
  entries: TrustRecorderEntryOutcome[];
}

export type IdentityOrigin = 'managed' | 'external_caller';

export type IdentityDisplayNameSource =
  | 'surface_name'
  | 'agent_name'
  | 'agent_card'
  | 'target_agent_card';

export interface CredentialPrincipal {
  kind: 'certificate' | 'api_key';
  id: string;
  name?: string;
}

// DID:webvh Types
export interface TrustScoreComponents {
  genesis: number;
  behavioral: number;
  operational: number;
  attestation: number;
  history: number;
}

export interface TrustScoreResponse {
  did: string;
  overall_score: number;
  components: TrustScoreComponents;
  computed_at: string;
  version: number;
  has_tee: boolean;
  has_cloud_attestation: boolean;
}

export interface AgentDNA {
  /** `uai:1:<scid>:<genesis8>.<behavioral8>.<operational8>.<attestation8>` */
  uai: string;
  birthEvent: {
    scid: string;
    timestamp: string;
    initialGenesis: AgentDNAGenesis;
    birthEntryHash: string;
  };
  genesis: AgentDNAGenesis;
  behavioral: {
    latencyProfileHash?: string;
    challengeResponseHash?: string;
    tokenPatternHash?: string;
    behavioralHash: string;
    measuredAt: string;
  };
  operational: {
    teeAttestation?: {
      type?: string;
      quote?: string;
      measurementHash?: string;
      verifiedBy?: string;
      verifiedAt?: string;
    };
    cloudAttestation?: {
      provider?: string;
      projectId?: string;
      zone?: string;
      instanceId?: string;
      identityToken?: string;
    };
    capabilitiesHash: string;
    operationalHash: string;
    attestedAt: string;
  };
  attestations: {
    merkleRoot: string;
    count: number;
    lastUpdated?: string;
  };
}

/** Genesis fingerprint sub-type, shared between AgentDNA.genesis and AgentDNA.birthEvent.initialGenesis */
export interface AgentDNAGenesis {
  codeHash: string;
  modelSpec: {
    provider: string;
    model: string;
    version?: string;
  };
  configHash: string;
  ownershipProof?: string;
  genesisHash: string;
  computedAt: string;
}

export interface DidWebVhIdentity {
  id: string;
  did: string;
  uuid: string;
  scid: string;
  uai?: string;
  version: number;
  status: 'active' | 'inactive';
  controller: string;
  created_at: string;
  updated_at: string;
  metadata?: {
    name?: string;
    description?: string;
    deployment?: string;
    environment?: string;
    owner?: string;
    team?: string;
    cost_center?: string;
    agentDNA?: AgentDNA;
    [key: string]: any;
  };
  trust_score?: TrustScoreResponse;
}

/** The plane a policy definition decides on: the gateway or an Agent Surface. */
export type PolicyType = 'gateway' | 'agent_surface';

export interface PolicyConfig {
  overall_min: number;
  components: {
    genesis: { min: number; required: boolean };
    behavioral: { min: number; required: boolean };
    operational: { min: number; required: boolean; tee: boolean };
    attestation: { min: number; required: boolean; min_count: number };
    history: { min: number; required: boolean };
  };
  opa_policy?: string;
}

export interface CreateIdentityRequest {
  name: string;
  did_path: string;
  description?: string;
  metadata?: {
    llm_provider?: string;
    llm_model?: string;
    llm_version?: string;
    code_hash?: string;
    config_hash?: string;
    deployment_env?: string;
    has_tee?: boolean;
    has_cloud_attestation?: boolean;
    cloud_provider?: string;
    capabilities?: string[];
    owner?: string;
    team?: string;
    [key: string]: any;
  };
  generate_keys?: boolean;
}

export interface VirtualChannel {
  id: string; // UUID
  name: string;
  description: string;
  alias: string; // URL-safe identifier for $alias routing

  // Target configuration
  target_endpoint: string;
  endpoint_type?: 'url' | 'gateway' | 'mcp-proxy' | 'a2a-proxy';
  gateway_id?: string;
  gateway_channel?: string;
  mcp_proxy_id?: string;
  a2a_proxy_id?: string;

  // Protocol-specific
  primary_extension?: string;
  supported_extensions?: string[];
  mediator_id?: string;
  meeting_place_url?: string;

  // Agent card location override (for A2A/AP2/UCP protocols)
  override_agent_card_location?: boolean;
  agent_card_location_path?: string;

  // Extension rules
  extension_rules?: {
    json_schema?: any;
    rules?: Array<{ [key: string]: any }>;
    filter_rules?: Array<{ extension_uri: string; action: string; condition?: string }>;
    default_action?: string;
  };

  // Metadata
  custom_metadata?: {
    enabled?: boolean;
    payload?: any;
    injection_target?: 'meta' | 'headers' | 'both';
  };
  response_custom_metadata?: {
    enabled?: boolean;
    payload?: any;
    injection_target?: 'meta' | 'headers' | 'both';
  };

  // Identity & Security
  source_auth?: SourceAuthConfig;
  managed_identity?: ManagedIdentityConfig;
  security_config?: any;

  // MCP tool-level policies (flat structure matching backend)
  mcp_tool_policies?: any[];
  mcp_tool_policies_enabled?: boolean;

  // OPA policies (flat structure matching backend)
  opa_policy?: string;
  opa_enabled?: boolean;
  opa_policy_definition_id?: string;

  // Network policies
  rate_limit?: {
    requests: number;
    window_secs: number;
    burst?: number;
  };
  timeout?: {
    request_secs: number;
    connect_secs: number;
    idle_secs: number;
  };
  retry?: {
    max_attempts: number;
    initial_backoff_ms: number;
    max_backoff_ms: number;
    backoff_multiplier: number;
    retryable_status_codes: number[];
  };
  circuit_breaker?: {
    failure_threshold: number;
    success_threshold: number;
    timeout_secs: number;
    window_secs: number;
  };
  mirror?: {
    endpoint: string;
    percentage: number;
    wait_for_response: boolean;
    timeout_secs: number;
  };

  // Payment
  payment_policy?: SurfacePaymentPolicy;

  // Publishing
  publish_to_did_document?: boolean;
}

// Deprecated - kept for backward compatibility
export interface VirtualChannelVariant {
  name: string;
  description: string;
  alias: string;
  target_endpoint: string;
  rate_limit?: {
    requests: number;
    window_secs: number;
    burst?: number;
  };
  timeout?: {
    request_secs: number;
    connect_secs: number;
    idle_secs: number;
  };
  retry?: {
    max_attempts: number;
    initial_backoff_ms: number;
    max_backoff_ms: number;
    backoff_multiplier: number;
    retryable_status_codes: number[];
  };
  circuit_breaker?: {
    failure_threshold: number;
    success_threshold: number;
    timeout_secs: number;
    window_secs: number;
  };
  payment_policy?: SurfacePaymentPolicy;
  source_auth?: SourceAuthConfig;
  managed_identity?: ManagedIdentityConfig;
  security_config?: any;
  supported_extensions?: string[];
  primary_extension?: string;
}

export interface Channel {
  name: string;
  description?: string;
  listen: string;
  target: string;
  enforce?: any;
  enforce_response?: any;
  health?: 'healthy' | 'unhealthy' | 'unknown';
  connection_count?: number;
  avg_latency?: number;
}

export interface LogEntry {
  timestamp: number; // Unix timestamp in milliseconds
  level: string; // INFO, WARN, ERROR, DEBUG, TRACE
  message: string; // Message without timestamp/color codes
  file_position: number; // Byte offset in the log file (for ordering)
}

export interface DashboardStats {
  total_identities: number;
  identities: Identity[];
  channels: Array<{
    config_id: string;
    name: string;
    description?: string;
    listen_address: string;
    route?: string;
    target_endpoint: string;
    fabric_target_name?: string; // Stored name for fabric:// endpoints
    enabled: boolean;
    extension_rules?: {
      rules: Array<{ [key: string]: any }>;
      json_schema?: any;
      [key: string]: any;
    };
    custom_metadata?: {
      enabled?: boolean;
      payload?: any;
    };
    source_auth?: SourceAuthConfig;
    managed_identity?: ManagedIdentityConfig;
    rule_count: number;
    accept_count: number;
    deny_count: number;
    gateway_faults: number;
    last_status: string | null;
    latest_payload?: any;
    channel_type?: ChannelType;
    protocol?: ChannelProtocol;
    identity_count?: number;
    supported_extensions?: string[];
    primary_extension?: string;
    virtual_channels?: VirtualChannelVariant[];
    default_virtual_channel?: string;
    issuer_id?: string;
    outbound_listen_address?: string;
    target_auth?: {
      method: {
        static_secret?: {
          secret_id: string;
          header_name: string;
          header_format: string;
        };
        credential_provider?: {
          provider_id: string;
          header_name?: string;
          header_format?: string;
          scopes?: string[];
        };
      };
      target_identifier?: string;
      fallback?: string;
    };
  }>;
  ports: {
    proxy_channels: string[];
    identity_http: number;
    identity_https: number;
  };
  metrics: {
    total_connections: number;
    avg_latency: number | null;
    avg_request_latency: number | null;
    avg_response_latency: number | null;
    connections_window_minutes: number;
    latency_window_minutes: number;
    time_series: Array<{
      timestamp: string;
      count: number;
      rule_accepts: number;
      rule_denies: number;
      gateway_faults: number;
    }>;
    channel_stats: Array<{
      channel_config_id: string;
      total_connections: number;
      successful: number;
      failed: number;
      gateway_faults: number;
      last_activity?: string | null;
    }>;
    source_dest_stats: Array<{
      channel_config_id: string;
      source: string;
      destination: string;
      count: number;
    }>;
    latency_stats: Array<{
      channel_config_id: string;
      source: string;
      destination: string;
      avg_latency_ms: number;
      min_latency_ms: number;
      max_latency_ms: number;
      p50_latency_ms: number;
      p95_latency_ms: number;
      p99_latency_ms: number;
      sample_count: number;
    }>;
    latency_time_series: Array<{
      timestamp: string;
      avg_latency_ms: number;
      p50_latency_ms: number;
      p95_latency_ms: number;
      p99_latency_ms: number;
      min_latency_ms: number;
      max_latency_ms: number;
      sample_count: number;
    }>;
    identity_channel_stats: Array<{
      identity_hash: string;
      channel_config_id: string;
      total_count: number;
      success_count: number;
      deny_count: number;
      fault_count: number;
    }>;
  };
  proxy_info: {
    did: string;
    trust_registry_did?: string;
    uptime_seconds: number;
    uptime_formatted: string;
    extensions_enabled: boolean;
    watched_extensions: string[];
    proxy_domain: string;
    log_entries: LogEntry[];
    did_document: any;
  };
  tasks?: {
    summary: {
      total_tasks: number;
      running_tasks: number;
      total_connections: number;
      total_active_connections: number;
      total_bytes_transferred: number;
      avg_uptime_seconds: number;
    };
    tasks: Array<{
      task_id: string;
      config_id?: string | null;
      channel_name: string;
      transit_point?: string | null;
      listen_address: string;
      target_endpoint: string;
      started_at: string;
      status: string;
      total_connections: number;
      active_connections: number;
      bytes_sent: number;
      bytes_received: number;
      last_activity: string | null;
      error_count: number;
    }>;
    metrics: Array<{
      task_id: string;
      connections_per_minute: number;
      throughput_bytes_per_sec: number;
      avg_response_time_ms: number;
      uptime_seconds: number;
      cpu_usage_percent: number | null;
      memory_usage_mb: number | null;
    }>;
  };
  connection_point_tasks?: {
    summary: {
      total_listeners: number;
      connected: number;
      reconnecting: number;
      failed: number;
      total_messages: number;
      total_errors: number;
    };
    tasks: Array<{
      id: string;
      name: string;
      gateway_did: string;
      mediator_did: string;
      status: string;
      started_at: string;
      last_activity: string | null;
      message_count: number;
      error_count: number;
      reconnect_attempts: number;
    }>;
  };
  mcp_proxy_tasks?: {
    summary: {
      total_proxies: number;
      active: number;
      disabled: number;
    };
    tasks: Array<{
      id: string;
      name: string;
      description: string;
      status: string;
      proxy_path: string;
      base_url: string;
      created_at: string;
      updated_at: string;
    }>;
  };
  unread_count: number;
}

export interface Task {
  id: string;
  name: string;
  status: 'running' | 'completed' | 'failed' | 'pending';
  created_at: string;
  updated_at: string;
  progress?: number;
  result?: any;
  error?: string;
}

export interface FeatureFlags {
  /** Show the Agent Surfaces entry in the sidebar.
   *  Default on (treated as `true` when undefined); set explicitly to
   *  `false` to hide the sidebar entry. The `/surfaces/*` routes remain
   *  reachable directly even when hidden. */
  /** Show the Metrics entry in the sidebar.
   *  Default on (treated as `true` when undefined); set explicitly to
   *  `false` to hide the sidebar entry. The `/metrics` routes remain
   *  reachable directly even when hidden. */
  metrics?: boolean;
  /** Show the agent-pay UI: Connections › Payment Gateways and its pages, the
   *  Payment element in the surface builder palette, payment templates and Use as
   *  payment gateway; the Payments page needs only `payments.view`. Default off (treated as `false` when undefined). A surface
   *  that already has a Payment element keeps it, editable, either way; the
   *  gateway also refuses to add a payment gateway while it is off. */
  agent_pay_delegation?: boolean;
  /** Lets users with `surfaces.edit` and `policies.edit` listen to a surface's live,
   *  masked policy input on its Capture view. Default off (treated as `false` when
   *  undefined); the gateway refuses to listen while it is off. */
  policy_input_capture?: boolean;
  /** Issue agent identity and workload attestation credentials under the contexts published at
   *  schema.affinidi.io instead of the earlier context. Default off (treated as `false` when
   *  undefined); gateways on earlier releases cannot verify credentials issued while it is on. */
  published_credential_contexts?: boolean;
  /** Turn Workload Authorization Grants on: the Credentials page's Workload Issuers tab and
   *  its editor, and the gateway's acceptance of grants at the MCP issuer. Default off
   *  (treated as `false` when undefined); while off the gateway refuses grants and the
   *  tokens already issued for them, and the workload issuer API keeps working. */
  workload_authorization_grants?: boolean;
  /** Whether Terms enforcement and management are enabled by the appliance. */
  terms?: boolean;
}

export interface Settings {
  badge_threshold: number;
  metrics_retention: number;
  task_activity_window: number;
  connections_window: number;
  latency_window: number;
  onboarding_channel_ttl_seconds: number;
  refresh_interval_seconds: number; // Dashboard refresh rate (1-300 seconds)
  log_timestamp_format: 'utc' | 'local' | 'relative' | 'compact'; // Log timestamp display format
  bucket_seconds: number; // Time series bucket interval in seconds (30, 60, 3600, 21600)
  payments_min_display: number; // Minimum number of payment items to display
  feature_flags?: FeatureFlags; // Optional feature flags for experimental features
  prometheus_auth_enabled?: boolean;
  prometheus_auth_username?: string;
  audit_enabled?: boolean;
  audit_events?: string[]; // Audit event catalog names the VP Audit Log keeps
  appliance_id?: string; // Fills ${APPLIANCE_ID}; empty leaves it unfilled
}

/** One selectable audit event, from `GET /v1/settings/audit-events`. */
export interface AuditEventCatalogEntry {
  /** Name stored in `audit_events`. */
  event: string;
  label: string;
  description: string;
  group: string;
  group_label: string;
}

/** Per-user settings overrides (display preferences only) */
export interface UserSettingsOverrides {
  refresh_interval_seconds?: number;
  log_timestamp_format?: string;
  bucket_seconds?: number;
  badge_threshold_minutes?: number;
  payments_min_display?: number;
}

export interface ChartDataPoint {
  x: string;
  y: number;
}

// Component Props Types
export interface StatCardProps {
  title: string;
  value: string | number;
  icon: string;
  color: 'primary' | 'success' | 'info' | 'warning' | 'danger';
  subtitle?: string;
  onClick?: () => void;
  badge?: {
    text: string;
    color: 'primary' | 'success' | 'info' | 'warning' | 'danger';
  };
  testId?: string;
}

export interface ChartCardProps {
  title: string | React.ReactNode;
  children: React.ReactNode;
  className?: string;
  headerActions?: React.ReactNode;
}

// Navigation Types
export type Page = 'dashboard' | 'identities' | 'channels' | 'tasks' | 'settings' | 'logs';

// Theme Types
export type Theme = 'light' | 'dark';

// WebSocket Types
export interface WebSocketMessage {
  type: 'stats' | 'log' | 'task_update' | 'channel_health' | 'connection';
  data: any;
}

export type WSStatus = 'CONNECTING' | 'CONNECTED' | 'DISCONNECTED' | 'ERROR';

// Metrics Types
export interface TruncateMetricsResult {
  connections_removed: number;
  connections_retained: number;
  events_removed: number;
  events_retained: number;
}

// Logs Types
export interface TruncateLogsResult {
  files_removed: number;
  bytes_freed: number;
  current_log_kept: boolean;
}

// Trust Registry Types
export type TrustRegistryStatus = 'active' | 'disabled';
export type TrustRegistryConnectionStatus =
  | 'connecting'
  | 'awaiting_approval'
  | 'connected'
  | 'disconnected'
  | 'failed';

export type TrustRegistryTransport = 'connection_point' | 'admin_did';

export interface TrustRegistry {
  id: string;
  /** The tenant that owns the registry; absent on an appliance-wide one. */
  tenant_id?: string;
  name: string;
  description?: string;
  transport: TrustRegistryTransport;
  oob_url: string;
  our_did?: string;
  registry_did?: string;
  main_did?: string;
  mediator_did?: string;
  connection_status: TrustRegistryConnectionStatus;
  status: TrustRegistryStatus;
  created_at: string;
  updated_at: string;
}

/** `POST /trust-registries`: the OOB URL for a connection point, the registry and mediator DIDs for an admin DID. */
export type CreateTrustRegistryRequest = {
  name: string;
  description: string;
  did_method: string;
} & (
  | { transport: 'connection_point'; oob_url: string }
  | { transport: 'admin_did'; registry_did: string; mediator_did: string }
);

export interface TrustRegistryRecord {
  authority_id: string;
  entity_id: string;
  action: string;
  resource: string;
  authorized?: boolean;
  recognized?: boolean;
  context?: unknown;
}

/** `POST /trust-registries/{id}/list-records`: `truncated` when the registry holds more than one listing reads. */
export interface TrustRegistryRecordsListing {
  count: number;
  records: TrustRegistryRecord[];
  round_trip_ms: number;
  truncated: boolean;
}

// Predefined Trust Check TRQP queries — mirrors backend
// `PredefinedTrustCheckQuery` in `src/trust_registry_verification/predefined_queries.rs`.
// Served by `GET /v1/trust-check/predefined-queries` for the Trust Check
// element's "Query Template" dropdown.
export type PredefinedQueryOrigin = 'builtin' | 'operator';

export interface PredefinedTrustCheckQuery {
  id: string;
  name: string;
  description: string;
  query_type: 'authorization' | 'recognition';
  query: {
    authority_id: string;
    entity_id: string;
    action?: string | null;
    resource?: string | null;
  };
  origin: PredefinedQueryOrigin;
}

// Issuers (act as authorities / issuers for agents)
// Mirrors `IssuerResponse` from `src/issuers/types.rs`.
export interface Issuer {
  id: string;
  name: string;
  description?: string;
  did: string;
  trust_registry_did?: string;
  authority_did?: string;
  tr_registered?: boolean;
  /** Which backend signs for the surfaces this issuer owns; absent follows the appliance default. */
  signing?: SurfaceSigning;
  created_at: string;
  updated_at: string;
}

// Legacy alias kept as a type-only re-export for existing importers written
// before the `department` → `issuer` concept rename. New code should import
// `Issuer` directly. Prefer removing this alias in a follow-up release once
// no dashboard code depends on it.
export type Department = Issuer;

/**
 * Where the literal DID of a Trust Check's or Trust Recorder entry's trust anchor came from:
 * the Authorities register, the Issuers register, or neither. Absent for a template value.
 */
export type AuthoritySource = 'authority' | 'issuer';

// Authorities — local record book of external trust-anchor DIDs.
// Mirrors `AuthorityResponse` from `src/authorities/types.rs`.
export interface Authority {
  id: string;
  name: string;
  description?: string;
  did: string;
  context?: Record<string, unknown> | null;
  created_at: string;
  updated_at: string;
}

export interface CliLoginRequest {
  port: number;
  state: string;
  challenge: string;
}

export type McpPaymentTriggers =
  | { mode: 'all' }
  | { mode: 'match' | 'exclude'; patterns: string[] };

export interface A2AMethodFilter {
  method: string;
  message_patterns?: string[];
}

export interface PaymentMoney {
  amount: string;
  unit: string;
}

export type PaymentInstrument =
  | { type: 'card' }
  | { type: 'wallet'; kind: string }
  | { type: 'networkToken'; network: string }
  | { type: 'crypto'; network?: string | null };

export type PaymentPointDetail =
  | { kind: 'onChain'; scheme: string; network: string; pay_to: string }
  | { kind: 'settled'; provider: string; instrument: PaymentInstrument };

/** A payment point's logo, stored by its SHA-256 when the manifest was fetched. */
export interface PaymentLogoRef {
  id: string;
  media_type: string;
  sha256: string;
}

export interface PaymentPoint {
  id: string;
  label: string;
  protocol: 'x402' | 'mpp';
  credential: string;
  detail: PaymentPointDetail;
  logo?: PaymentLogoRef;
}

export interface PaymentManifestVariant {
  alias: string;
  name: string;
  is_default: boolean;
  amount?: PaymentMoney;
}

/** agent-pay's discovery document for one payment surface. */
export interface PaymentManifest {
  version: string;
  payable: {
    id: string;
    name: string;
    description?: string;
    surface_id?: string;
    variant?: { id: string; alias: string };
  };
  amount: PaymentMoney;
  payment_points: PaymentPoint[];
  variants?: PaymentManifestVariant[];
  credential?: string;
}

/** One way a payment gateway takes payment, as `GET /payment-gateways/{id}/info` summarises it. */
export interface PaymentMethodSummary {
  protocol: string;
  /** `onChain` or `settled`. */
  kind: string;
  provider?: string;
  network?: string;
  settles_via?: string;
}

/** What a connected agent-pay gateway offers this gateway (`GET /payment-gateways/{id}/info`). */
export interface GatewayInfo {
  info_version: string;
  role: string;
  protocols: string[];
  payment_methods: PaymentMethodSummary[];
  payable_count: number;
  units: string[];
}

export interface AgentPayPaymentPolicy {
  type: 'agent_pay';
  payment_gateway_id: string;
  payment_surface_id: string;
  mcp_payment_triggers?: McpPaymentTriggers;
  a2a_method_filters?: A2AMethodFilter[];
  require_all?: boolean;
  timeout_ms?: number;
  share_payer_email?: boolean;
  /** Written by the server on save; never sent by the dashboard. */
  manifest_snapshot?: PaymentManifest;
}

/** A local x402 or MPP policy. It still loads, but the gateway no longer serves it. */
export interface LegacyPaymentPolicy {
  type: 'x402' | 'mpp';
  [key: string]: unknown;
}

export type SurfacePaymentPolicy = AgentPayPaymentPolicy | LegacyPaymentPolicy;

export type PaymentOutcome =
  | 'paid'
  | 'challenge'
  | 'held'
  | 'rejected'
  | 'unavailable'
  | 'unconfirmed'
  | 'authorized'
  | 'voided'
  | 'capture_failed';

export const PAYMENT_OUTCOMES: readonly PaymentOutcome[] = [
  'paid',
  'challenge',
  'held',
  'rejected',
  'unavailable',
  'unconfirmed',
  'authorized',
  'voided',
  'capture_failed',
];

export const PAYMENT_CASE_STATUSES = [
  'held',
  'approved',
  'captured',
  'rejected',
  'voided',
  'capture_failed',
] as const;

export type PaymentCaseStatus = (typeof PAYMENT_CASE_STATUSES)[number];

/** agent-pay's current state of a held payment, as the gateway last asked for it. */
export interface PaymentCaseStatusReport {
  status: PaymentCaseStatus;
  /** RFC 3339 time the gateway asked agent-pay. */
  checked_at: string;
}

/** One payment-gate call recorded by the gateway. */
export interface PaymentLedgerRow {
  id: string;
  /** Unix seconds or an RFC 3339 timestamp. */
  created_at: number | string;
  surface_id: string;
  variant?: string;
  payment_gateway_id: string;
  payment_surface_id: string;
  outcome: PaymentOutcome;
  rail?: 'x402' | 'mpp';
  amount?: string;
  currency?: string;
  resource?: string;
  case_id?: string;
  receipt_reference?: string;
  vc_fingerprint?: string;
  /** Why the payment was refused, failed or released; clipped, never a credential. */
  reason?: string;
  latency_ms: number;
  remote_status?: number;
  trace_id?: string;
  /** The receipt's amount differs from the manifest snapshot. */
  price_mismatch?: boolean;
  /** The manifest snapshot's price, present when it differs from the charged one. */
  quoted_amount?: string;
  quoted_currency?: string;
  authorization_id?: string;
  capture_deadline?: string;
  settle_intent?: 'capture' | 'void';
  settle_attempts?: number;
  /** How long one settle request waits for agent-pay. */
  settle_timeout_ms?: number;
  idempotency_key?: string;
  updated_at?: string;
  superseded_by?: string;
  /** The reconciler gave up on the row at its deadline. */
  reconcile_failed?: boolean;
  /** A peppered hash of the authenticated caller, never the caller itself. */
  caller_principal?: string;
  /** On a held row: the detail asks agent-pay; the list carries only a recent answer. */
  case_status?: PaymentCaseStatusReport;
}

export interface PaymentLedgerQuery {
  surface_id?: string;
  outcome?: PaymentOutcome;
  limit?: number;
}

export interface PaymentLedgerPage {
  payments: PaymentLedgerRow[];
  total: number;
}
