import {
  AccessTokenCreated,
  AccessTokenMeta,
  AuditEventCatalogEntry,
  Authority,
  AuthoritySource,
  CliLoginRequest,
  CreateAccessTokenRequest,
  CredentialRotation,
  DashboardStats,
  GatewayInfo,
  Issuer,
  LogEntry,
  PaymentLedgerPage,
  PaymentLedgerQuery,
  PaymentLedgerRow,
  PaymentManifest,
  PredefinedTrustCheckQuery,
  Settings,
  Task,
  TruncateLogsResult,
  TruncateMetricsResult,
  TrustRecorderReason,
  TrustRecorderState,
  TrustRecorderStatus,
  TrustRegistry,
  TrustRegistryRecordsListing,
  CreateTrustRegistryRequest,
  SurfacePaymentPolicy,
  UpdateAccessTokenRequest,
  UserSettingsOverrides,
} from './types';

// Agent Surface types
import type { SurfaceProtocol } from './generated/SurfaceProtocol';
import type { SurfaceStatus } from './generated/SurfaceStatus';
import { extractErrorCode, formatApiError } from './utils/apiError';
import { parseWarningHeader } from './utils/warningHeader';
import type { GatewayListItem } from './utils/gateways';

const API_BASE = '/api/v1';
const ADMIN_API_BASE = '/api/admin';

/** The most rotations the gateway returns per page. */
const IDENTITY_ROTATIONS_PAGE = 1000;

/** Rotations at history indices `[start, start + rotations.length)` of `total`, oldest first. */
interface IdentityRotationsPage {
  rotations: CredentialRotation[];
  total: number;
  start: number;
}

/**
 * A request the server answered with an error status. The message is the
 * formatted error text, as before; `status` lets a caller tell, say, a 403
 * from a transient failure without reading the message, and `code` is the
 * machine-readable error code of the response body, when it has one.
 */
export class ApiError extends Error {
  constructor(
    message: string,
    public readonly status: number,
    public readonly code?: string,
    /** The raw response body, for a caller that reads more than the message from it. */
    public readonly body?: string | null
  ) {
    super(message);
  }
}

export const TERMS_ACCEPTANCE_REQUIRED_EVENT = 'terms-acceptance-required';
export const TERMS_OPERATIONAL_FAILURE_EVENT = 'terms-operational-failure';

async function signalTermsAcceptanceRequired(response: Response): Promise<void> {
  if ((response.status !== 403 && response.status !== 503) || typeof window === 'undefined') return;
  const body = (await response
    .clone()
    .json()
    .catch(() => null)) as { code?: string } | null;
  if (response.status === 403 && body?.code === 'TERMS_ACCEPTANCE_REQUIRED') {
    window.dispatchEvent(new Event(TERMS_ACCEPTANCE_REQUIRED_EVENT));
  } else if (response.status === 503 && body?.code === 'TERMS_OPERATIONAL_FAILURE') {
    window.dispatchEvent(new Event(TERMS_OPERATIONAL_FAILURE_EVENT));
  }
}

/** One appliance resource limit with its current live count (GET /v1/limits). */
export interface LimitItem {
  id: string;
  name: string;
  description: string;
  limit: number;
  current: number;
}

/** How the gateway reaches an agent, from its `target.endpoint` scheme. */
export type AgentRuntime = 'url' | 'a2a-proxy' | 'gateway';

/** `recorded`: at least one of the agent's identities was recorded to a trust registry. */
/**
 * The best Trust Recorder outcome of one identity in one Trust Registry. `trust_registry_name`
 * is `null` when the viewer may not see that registry.
 */
export interface AgentRegistryOutcome {
  trust_registry_id: string;
  trust_registry_name: string | null;
  did: string;
  state: TrustRecorderState;
  reason: TrustRecorderReason | null;
}

export interface AgentTrustRegistry {
  recorded: boolean;
  /** On the agent details only; absent in the list and when there is no outcome. */
  registries?: AgentRegistryOutcome[];
}

export interface AgentSurfaceRef {
  surface_id: string;
  name: string;
}

/** `surface`: the surface's own agent DID. `managed`: a managed identity used on a surface. */
export interface AgentIdentity {
  did: string;
  created_at: string | null;
  source: 'surface' | 'managed';
}

/** One managed agent of GET /v1/agents, across every surface that targets it. `id` is opaque. */
export interface AgentRecord {
  id: string;
  name: string | null;
  protocol: SurfaceProtocol;
  runtime: AgentRuntime;
  endpoint: string;
  tags: string[];
  surfaces: AgentSurfaceRef[];
  identities: AgentIdentity[];
  trust_registry: AgentTrustRegistry;
  last_activity_at: string | null;
  /** The name of the A2A proxy or remote gateway the endpoint names; `null` when unknown. */
  target_name?: string | null;
}

/** GET /v1/agents. `window_minutes` is the metrics retention window of `last_activity_at`. */
export interface AgentListResponse {
  agents: AgentRecord[];
  window_minutes: number;
}

export interface AgentSurfaceSummary extends AgentSurfaceRef {
  protocol: SurfaceProtocol;
  route: string;
  /** The URL callers reach the surface at; `null` when no listener has an external URL. */
  public_url?: string | null;
}

/** Request totals over the metrics retention window (`window_minutes`). */
export interface AgentTraffic {
  window_minutes: number;
  total_requests: number;
  failed: number;
  gateway_faults: number;
  p95_latency_ms: number | null;
}

export interface AgentDetails extends AgentRecord {
  surfaces: AgentSurfaceSummary[];
  traffic: AgentTraffic;
}

/** How the gateway obtains the card it serves for an agent, from the agent's runtime. */
export type AgentCardSource = 'fetched' | 'generated' | 'remote_gateway';

/**
 * The card the gateway serves for the agent, as callers get it, read through `surface_id`.
 * `upstream_card` is the card before this gateway rewrote it (absent for a generated card).
 * `card_surface_ids` lists the surfaces the card can be read through. Untrusted and not verified.
 */
export type AgentCardResponse =
  | {
      available: true;
      card: unknown;
      source: AgentCardSource;
      surface_id?: string;
      upstream_card?: unknown;
      card_surface_ids?: string[];
    }
  | {
      available: false;
      reason: 'no_agent_card' | 'not_running' | 'operator_only';
      card_surface_ids?: string[];
    };

class SessionManager {
  private static readonly YES_VALUE = '1';
  private static readonly SESSION_EXPIRED_KEY = 'session_expired';
  private leaving = false;
  private signingOut = false;
  private expiring = false;

  didSessionExpire(): boolean {
    return sessionStorage.getItem(SessionManager.SESSION_EXPIRED_KEY) === SessionManager.YES_VALUE;
  }

  setSessionExpiredError(): void {
    sessionStorage.setItem(SessionManager.SESSION_EXPIRED_KEY, SessionManager.YES_VALUE);
  }

  clearSessionExpiredError(): void {
    sessionStorage.removeItem(SessionManager.SESSION_EXPIRED_KEY);
  }

  private setCookie(name: string, value: string, days: number = 365): void {
    const expires = new Date();
    expires.setTime(expires.getTime() + days * 24 * 60 * 60 * 1000);
    document.cookie = `${name}=${value};expires=${expires.toUTCString()};path=/;SameSite=Strict`;
  }

  getCookie(name: string): string | null {
    const nameEQ = name + '=';
    const ca = document.cookie.split(';');
    for (let i = 0; i < ca.length; i++) {
      let c = ca[i];
      while (c.charAt(0) === ' ') c = c.substring(1, c.length);
      if (c.indexOf(nameEQ) === 0) return c.substring(nameEQ.length, c.length);
    }
    return null;
  }

  getSessionToken(): string | null {
    return sessionStorage.getItem('session_token');
  }

  getAuthHeaders(): Record<string, string> {
    const sessionToken = this.getSessionToken();
    if (!sessionToken) {
      return {};
    }
    return { Authorization: `Bearer ${sessionToken}` };
  }

  login(username: string, sessionToken: string): void {
    this.setCookie('lastUsername', username);
    sessionStorage.setItem('session_token', sessionToken);
  }

  /**
   * End the dashboard session. Resolves to the identity provider's sign-out address when the
   * server gives one (OpenID Connect sign-in), which only an explicit sign-out opens: see
   * {@link signOut}.
   */
  async logout(): Promise<string | undefined> {
    let endSessionUrl: string | undefined;
    try {
      const response = await fetch('/api/auth/logout', {
        method: 'POST',
        headers: this.getAuthHeaders(),
      });
      if (response.ok) {
        endSessionUrl = providerSignOutAddress(await response.json().catch(() => null));
      }
    } catch (error) {
      console.error('Logout failed:', error);
    }

    sessionStorage.removeItem('session_token');
    return endSessionUrl;
  }

  /**
   * Sign out at the person's request: end the session and, when the identity provider has a
   * sign-out address, go there so they are signed out of the provider too. Resolves to true when
   * the browser is leaving for it. From the start {@link expireSession} does nothing, so a
   * request that the ending session fails meanwhile neither reloads nor reports it expired, until
   * a sign-out that stays in the dashboard resolves to false. A page restored from the
   * back-forward cache after leaving is reloaded, so it shows the sign-in page.
   */
  async signOut(): Promise<boolean> {
    this.signingOut = true;
    const endSessionUrl = await this.logout();
    if (!endSessionUrl) {
      this.signingOut = false;
      return false;
    }
    this.leaving = true;
    window.addEventListener('pageshow', event => {
      if (event.persisted) window.location.reload();
    });
    window.location.assign(endSessionUrl);
    return true;
  }

  /** Drop a token the server no longer recognises, without telling the server. */
  forgetSessionToken(): void {
    sessionStorage.removeItem('session_token');
  }

  /**
   * End a session that timed out: report it expired, end it with one `logout()` and reload. Runs
   * once: a second call while it is under way does nothing. When a sign-out started meanwhile, it
   * does not reload, and a later expiry may run again.
   */
  expireSession(): void {
    if (this.leaving || this.signingOut || this.expiring) return;
    this.expiring = true;
    this.setSessionExpiredError();
    this.logout().finally(() => {
      if (!this.leaving && !this.signingOut) {
        window.location.reload();
      } else {
        this.expiring = false;
      }
    });
  }

  /**
   * The server has already ended this session (the dashboard WebSocket was closed for it): report
   * it expired, forget the token and reload, so the dashboard checks again who is signed in. It
   * sends no logout request: in a tab that relies on the shared session cookie, that request would
   * name, and end, a newer session the person opened in another window. Runs once, and does nothing
   * while a sign-out is under way or an expiry already is.
   */
  sessionEnded(): void {
    if (this.leaving || this.signingOut || this.expiring) return;
    this.expiring = true;
    this.setSessionExpiredError();
    this.forgetSessionToken();
    window.location.reload();
  }
}

/** The `end_session_url` of a sign-out answer, when it is an `http(s)` address, as parsed. */
function providerSignOutAddress(answer: unknown): string | undefined {
  const url = (answer as { end_session_url?: unknown } | null)?.end_session_url;
  if (typeof url !== 'string') return undefined;
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:' ? parsed.href : undefined;
  } catch {
    return undefined;
  }
}

export const sessionManager = new SessionManager();

class APIClient {
  private request<T>(
    endpoint: string,
    options?: RequestInit & { timeout?: number; onResponse?: (response: Response) => void }
  ): Promise<T> {
    return this.requestUrl<T>(`${API_BASE}${endpoint}`, options);
  }

  /** `request` for a full path outside `API_BASE`; a 401 expires the session either way. */
  private async requestUrl<T>(
    url: string,
    options?: RequestInit & { timeout?: number; onResponse?: (response: Response) => void }
  ): Promise<T> {
    const { onResponse, signal: callerSignal, ...fetchOptions } = options ?? {};

    // Setup timeout using AbortController
    const controller = new AbortController();
    const timeoutId = options?.timeout
      ? setTimeout(() => controller.abort(), options.timeout)
      : null;
    const abortWithCaller = () => controller.abort();
    if (callerSignal?.aborted) {
      controller.abort();
    } else {
      callerSignal?.addEventListener('abort', abortWithCaller, { once: true });
    }

    try {
      const response = await fetch(url, {
        ...fetchOptions,
        headers: {
          'Content-Type': 'application/json',
          ...sessionManager.getAuthHeaders(),
          ...options?.headers,
        },
        signal: controller.signal,
      });

      await signalTermsAcceptanceRequired(response);
      onResponse?.(response);

      if (response.status === 401) {
        sessionManager.expireSession();
        throw new Error('Session expired');
      }

      if (!response.ok) {
        console.error('[API] Request failed:', url, response.status, response.statusText);
        let errorBody: string | null = null;
        try {
          errorBody = await response.text();
          if (errorBody) {
            console.error('[API] Error body:', errorBody.substring(0, 500));
          }
        } catch (e) {
          console.error('[API] Could not read error response:', e);
        }
        throw new ApiError(
          formatApiError(response.status, errorBody, response.statusText),
          response.status,
          extractErrorCode(errorBody),
          errorBody
        );
      }

      // Don't try to parse JSON for 204 No Content responses
      if (response.status === 204) {
        return {} as T;
      }

      const data = await response.json();
      return data;
    } catch (error: any) {
      if (error.name === 'AbortError' && !callerSignal?.aborted) {
        throw new Error('Request timeout - the webhook endpoint did not respond within 30 seconds');
      }
      throw error;
    } finally {
      if (timeoutId) {
        clearTimeout(timeoutId);
      }
      callerSignal?.removeEventListener('abort', abortWithCaller);
    }
  }

  /**
   * Authenticated fetch — drop-in replacement for `fetch()` that adds the
   * Authorization header automatically.  Returns the raw `Response` so callers
   * can inspect status, stream the body, etc.
   */
  async fetch(input: string, init?: RequestInit): Promise<Response> {
    const response = await fetch(input, {
      ...init,
      headers: {
        ...sessionManager.getAuthHeaders(),
        ...init?.headers,
      },
    });
    await signalTermsAcceptanceRequired(response);
    return response;
  }

  // Generic HTTP methods
  async get<T = any>(endpoint: string, options?: { timeout?: number }): Promise<{ data: T }> {
    const data = await this.request<T>(endpoint, options);
    return { data };
  }

  async post<T = any>(
    endpoint: string,
    body?: any,
    options?: { timeout?: number }
  ): Promise<{ data: T }> {
    const data = await this.request<T>(endpoint, {
      method: 'POST',
      body: JSON.stringify(body),
      ...options,
    });
    return { data };
  }

  async put<T = any>(
    endpoint: string,
    body?: any,
    options?: { timeout?: number }
  ): Promise<{ data: T }> {
    const data = await this.request<T>(endpoint, {
      method: 'PUT',
      body: JSON.stringify(body),
      ...options,
    });
    return { data };
  }

  async delete<T = any>(endpoint: string, options?: { timeout?: number }): Promise<{ data: T }> {
    const data = await this.request<T>(endpoint, {
      method: 'DELETE',
      ...options,
    });
    return { data };
  }

  // Dashboard Stats
  async getDashboardStats(
    bucketSeconds?: number,
    channelId?: string,
    gatewayId?: string,
    identityDid?: string,
    transitPoint?: string
  ): Promise<DashboardStats> {
    const params = new URLSearchParams();
    if (bucketSeconds) params.append('bucket_seconds', bucketSeconds.toString());
    if (channelId) params.append('surface_id', channelId);
    if (gatewayId) params.append('gateway_id', gatewayId);
    if (identityDid) params.append('identity_did', identityDid);
    if (transitPoint) params.append('transit_point', transitPoint);
    const queryString = params.toString() ? `?${params.toString()}` : '';
    const result = await this.request<DashboardStats>(`/dashboard/stats${queryString}`);

    return result;
  }

  async getHierarchicalMetrics(): Promise<any> {
    return this.request('/dashboard/metrics/hierarchical');
  }

  async getSystemMetrics(timeRange?: string, since?: string): Promise<any> {
    const params = new URLSearchParams();
    if (since) params.set('since', since);
    else if (timeRange) params.set('time_range', timeRange);
    const qs = params.toString();
    return this.request(`/dashboard/system-metrics${qs ? `?${qs}` : ''}`);
  }

  // Identity Management
  async resolveIdentityDID(did: string): Promise<any> {
    return this.request(`/identity/resolve-did?did=${encodeURIComponent(did)}`);
  }

  async getGatewayDidDocument(): Promise<any> {
    return this.request('/identity/did-document');
  }

  async retryTrRegistration(identityHash: string): Promise<any> {
    return this.post(`/identities/${encodeURIComponent(identityHash)}/register-trust-registry`);
  }

  async retryIssuerTrRegistration(issuerId: string): Promise<any> {
    return this.post(`/issuers/${encodeURIComponent(issuerId)}/register-trust-registry`);
  }

  /**
   * @deprecated Use `retryIssuerTrRegistration` instead. Kept for compatibility
   * with dashboard code written before the `department` → `issuer` rename.
   */
  async retryDeptTrRegistration(issuerId: string): Promise<any> {
    return this.retryIssuerTrRegistration(issuerId);
  }

  // Settings Management
  async getSettings(): Promise<Settings> {
    const backendSettings = await this.request<any>('/settings');

    // Convert backend settings format to frontend format
    return {
      badge_threshold: backendSettings.badge_threshold_minutes || 5,
      metrics_retention: backendSettings.metrics_retention_minutes || 360, // Both in minutes now
      task_activity_window: backendSettings.task_activity_window_seconds || 60,
      connections_window: backendSettings.connections_window_minutes || 5,
      latency_window: backendSettings.latency_window_minutes || 5,
      onboarding_channel_ttl_seconds: backendSettings.onboarding_channel_ttl_seconds || 30,
      refresh_interval_seconds: backendSettings.refresh_interval_seconds || 5,
      log_timestamp_format: backendSettings.log_timestamp_format || 'local',
      bucket_seconds: backendSettings.bucket_seconds || 30,
      payments_min_display: backendSettings.payments_min_display || 10,
      feature_flags: backendSettings.feature_flags || {},
      prometheus_auth_enabled: backendSettings.prometheus_auth_enabled || false,
      prometheus_auth_username: backendSettings.prometheus_auth_username || '',
      audit_enabled: backendSettings.audit_enabled || false,
      audit_events: backendSettings.audit_events || [],
      appliance_id: backendSettings.appliance_id || '',
      expose_user_identity_downstream: backendSettings.expose_user_identity_downstream || false,
    };
  }

  /** The audit events a sink can select, in display order. */
  async getAuditEventCatalog(): Promise<AuditEventCatalogEntry[]> {
    return this.request<AuditEventCatalogEntry[]>('/settings/audit-events');
  }

  async updateSettings(settings: Partial<Settings>): Promise<void> {
    // Map frontend field names to backend field names
    const backendSettings: any = {};

    if (settings.badge_threshold !== undefined) {
      backendSettings.badge_threshold_minutes = settings.badge_threshold;
    }

    if (settings.metrics_retention !== undefined) {
      backendSettings.metrics_retention_minutes = settings.metrics_retention;
    }

    if (settings.task_activity_window !== undefined) {
      backendSettings.task_activity_window_seconds = settings.task_activity_window;
    }

    if (settings.connections_window !== undefined) {
      backendSettings.connections_window_minutes = settings.connections_window;
    }

    if (settings.latency_window !== undefined) {
      backendSettings.latency_window_minutes = settings.latency_window;
    }

    if (settings.onboarding_channel_ttl_seconds !== undefined) {
      backendSettings.onboarding_channel_ttl_seconds = settings.onboarding_channel_ttl_seconds;
    }

    if (settings.refresh_interval_seconds !== undefined) {
      backendSettings.refresh_interval_seconds = settings.refresh_interval_seconds;
    }

    if (settings.log_timestamp_format !== undefined) {
      backendSettings.log_timestamp_format = settings.log_timestamp_format;
    }

    if (settings.bucket_seconds !== undefined) {
      backendSettings.bucket_seconds = settings.bucket_seconds;
    }

    if (settings.payments_min_display !== undefined) {
      backendSettings.payments_min_display = settings.payments_min_display;
    }

    if (settings.feature_flags !== undefined) {
      backendSettings.feature_flags = settings.feature_flags;
    }

    if (settings.prometheus_auth_enabled !== undefined) {
      backendSettings.prometheus_auth_enabled = settings.prometheus_auth_enabled;
    }

    if (settings.prometheus_auth_username !== undefined) {
      backendSettings.prometheus_auth_username = settings.prometheus_auth_username;
    }

    if ((settings as any).prometheus_auth_password !== undefined) {
      backendSettings.prometheus_auth_password = (settings as any).prometheus_auth_password;
    }

    if (settings.audit_enabled !== undefined) {
      backendSettings.audit_enabled = settings.audit_enabled;
    }

    if (settings.audit_events !== undefined) {
      backendSettings.audit_events = settings.audit_events;
    }

    if (settings.appliance_id !== undefined) {
      backendSettings.appliance_id = settings.appliance_id;
    }

    if (settings.expose_user_identity_downstream !== undefined) {
      backendSettings.expose_user_identity_downstream = settings.expose_user_identity_downstream;
    }

    await this.request('/settings', {
      method: 'POST',
      body: JSON.stringify(backendSettings),
    });
  }

  async resetSettings(): Promise<void> {
    await this.request('/settings', {
      method: 'DELETE',
    });
  }

  // Per-User Settings Management

  /**
   * Get effective settings for the current user (user overrides merged with system defaults).
   * Falls back to system settings if user settings endpoint is not available.
   */
  async getUserSettings(): Promise<Settings> {
    try {
      const backendSettings = await this.request<any>('/user-settings');
      return {
        badge_threshold: backendSettings.badge_threshold_minutes || 5,
        metrics_retention: backendSettings.metrics_retention_minutes || 360,
        task_activity_window: backendSettings.task_activity_window_seconds || 60,
        connections_window: backendSettings.connections_window_minutes || 5,
        latency_window: backendSettings.latency_window_minutes || 5,
        onboarding_channel_ttl_seconds: backendSettings.onboarding_channel_ttl_seconds || 30,
        refresh_interval_seconds: backendSettings.refresh_interval_seconds || 5,
        log_timestamp_format: backendSettings.log_timestamp_format || 'local',
        bucket_seconds: backendSettings.bucket_seconds || 30,
        payments_min_display: backendSettings.payments_min_display || 10,
        feature_flags: backendSettings.feature_flags || {},
        prometheus_auth_enabled: backendSettings.prometheus_auth_enabled || false,
        prometheus_auth_username: backendSettings.prometheus_auth_username || '',
        audit_enabled: backendSettings.audit_enabled || false,
        audit_events: backendSettings.audit_events || [],
        appliance_id: backendSettings.appliance_id || '',
        expose_user_identity_downstream: backendSettings.expose_user_identity_downstream || false,
      };
    } catch {
      // Fall back to system settings if user settings endpoint is unavailable
      return this.getSettings();
    }
  }

  /** Get only the user's personal overrides (without system defaults). */
  async getUserSettingsOverrides(): Promise<UserSettingsOverrides> {
    return this.request<UserSettingsOverrides>('/user-settings/overrides');
  }

  /** Update the current user's personal display preferences. */
  async updateUserSettings(settings: Partial<UserSettingsOverrides>): Promise<void> {
    await this.request('/user-settings', {
      method: 'POST',
      body: JSON.stringify(settings),
    });
  }

  /** Reset user settings to system defaults. */
  async resetUserSettings(): Promise<void> {
    await this.request('/user-settings', {
      method: 'DELETE',
    });
  }

  // Metrics Configuration Management
  async getMetricsConfig(): Promise<any> {
    return this.request('/metrics/config');
  }

  async updateMetricsConfig(config: any): Promise<{ success: boolean; message: string }> {
    return this.request('/metrics/config', {
      method: 'PUT',
      body: JSON.stringify(config),
    });
  }

  async testOtlpConnection(
    endpoint: string
  ): Promise<{ success: boolean; message: string; latency_ms?: number }> {
    return this.request('/metrics/test-connection', {
      method: 'POST',
      body: JSON.stringify({ endpoint }),
    });
  }

  // Appliance resource limits
  async getLimits(): Promise<LimitItem[]> {
    return this.request<LimitItem[]>('/limits');
  }

  // Agents (read-only)
  async listAgents(): Promise<AgentListResponse> {
    return this.request<AgentListResponse>('/agents');
  }

  async getAgent(id: string): Promise<AgentDetails> {
    return this.request<AgentDetails>(`/agents/${encodeURIComponent(id)}`);
  }

  async getAgentCard(id: string, surfaceId?: string): Promise<AgentCardResponse> {
    const query = surfaceId ? `?surface_id=${encodeURIComponent(surfaceId)}` : '';
    return this.request<AgentCardResponse>(`/agents/${encodeURIComponent(id)}/agent-card${query}`);
  }

  // Agent Surfaces
  async listSurfaces(): Promise<AgentSurface[]> {
    const list = await this.request<AgentSurface[]>('/surfaces');
    return list.map(fromBackendSurface);
  }

  async getSurface(surfaceId: string): Promise<AgentSurface> {
    const s = await this.request<AgentSurface>(`/surfaces/${encodeURIComponent(surfaceId)}`);
    return fromBackendSurface(s);
  }

  /**
   * `onWarnings` receives the messages of the response's `Warning: 299`
   * headers, the gateway's non-blocking notes on what was just saved, such as
   * a Transit Point that serves callers it does not authenticate on an address
   * other hosts reach. It is called with an empty list when there are none.
   */
  async createSurface(
    surface: Partial<AgentSurface>,
    options?: { onWarnings?: (warnings: string[]) => void }
  ): Promise<AgentSurface> {
    const s = await this.request<AgentSurface>('/surfaces', {
      method: 'POST',
      body: JSON.stringify(toBackendSurface(surface)),
      onResponse: warningsReader(options?.onWarnings),
    });
    return fromBackendSurface(s);
  }

  async updateSurface(
    surfaceId: string,
    surface: Partial<AgentSurface>,
    options?: { onWarnings?: (warnings: string[]) => void }
  ): Promise<AgentSurface> {
    const s = await this.request<AgentSurface>(`/surfaces/${encodeURIComponent(surfaceId)}`, {
      method: 'PUT',
      body: JSON.stringify(toBackendSurface(surface)),
      onResponse: warningsReader(options?.onWarnings),
    });
    return fromBackendSurface(s);
  }

  async getSurfaceTrustRecorderStatus(surfaceId: string): Promise<TrustRecorderStatus | null> {
    const response = await this.request<{ status: TrustRecorderStatus | null }>(
      `/surfaces/${encodeURIComponent(surfaceId)}/trust-recorder-status`
    );
    return response.status ?? null;
  }

  async deleteSurface(surfaceId: string): Promise<void> {
    await this.request(`/surfaces/${encodeURIComponent(surfaceId)}`, {
      method: 'DELETE',
    });
  }

  async getPaymentManifest(
    gatewayId: string,
    surfaceId: string,
    forceRefresh = false
  ): Promise<PaymentManifest | null> {
    const query = forceRefresh ? '?force_refresh=true' : '';
    const data = await this.request<{ manifest?: PaymentManifest | null }>(
      `/payment-gateways/${encodeURIComponent(gatewayId)}/surfaces/${encodeURIComponent(surfaceId)}/payment-manifest${query}`,
      { timeout: 10000 }
    );
    return data?.manifest ?? null;
  }

  async listPaymentGateways(): Promise<GatewayListItem[]> {
    const data = await this.request<GatewayListItem[]>('/payment-gateways');
    return Array.isArray(data) ? data : [];
  }

  async getPaymentGatewayInfo(gatewayId: string): Promise<GatewayInfo> {
    return this.request<GatewayInfo>(`/payment-gateways/${encodeURIComponent(gatewayId)}/info`, {
      timeout: 15000,
    });
  }

  /** Turns a connected peer into a payment gateway. */
  async setGatewayPaymentRole(gatewayId: string): Promise<GatewayListItem> {
    return this.request<GatewayListItem>(
      `/gateways/${encodeURIComponent(gatewayId)}/payment-role`,
      { method: 'POST' }
    );
  }

  async listPayments(query: PaymentLedgerQuery = {}): Promise<PaymentLedgerPage> {
    const params = new URLSearchParams();
    if (query.surface_id) params.set('surface_id', query.surface_id);
    if (query.outcome) params.set('outcome', query.outcome);
    if (query.limit) params.set('limit', String(query.limit));
    const qs = params.toString();
    const data = await this.requestUrl<Partial<PaymentLedgerPage> | null>(
      `${ADMIN_API_BASE}/payments${qs ? `?${qs}` : ''}`
    );
    return {
      payments: Array.isArray(data?.payments) ? data.payments : [],
      total: typeof data?.total === 'number' ? data.total : 0,
    };
  }

  async getPayment(id: string): Promise<PaymentLedgerRow> {
    return this.requestUrl<PaymentLedgerRow>(
      `${ADMIN_API_BASE}/payments/${encodeURIComponent(id)}`
    );
  }

  // Surface Templates
  async listSurfaceTemplates(): Promise<SurfaceTemplate[]> {
    return this.request<SurfaceTemplate[]>('/surface-templates');
  }

  async getSurfaceTemplate(id: string): Promise<SurfaceTemplate> {
    return this.request<SurfaceTemplate>(`/surface-templates/${encodeURIComponent(id)}`);
  }

  async createSurfaceTemplate(tpl: Partial<SurfaceTemplate>): Promise<SurfaceTemplate> {
    return this.request<SurfaceTemplate>('/surface-templates', {
      method: 'POST',
      body: JSON.stringify(templateWithTrustCheckSplit(tpl)),
    });
  }

  async updateSurfaceTemplate(id: string, tpl: Partial<SurfaceTemplate>): Promise<SurfaceTemplate> {
    return this.request<SurfaceTemplate>(`/surface-templates/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(templateWithTrustCheckSplit(tpl)),
    });
  }

  async deleteSurfaceTemplate(id: string): Promise<void> {
    await this.request(`/surface-templates/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  }

  /**
   * Upload an exported `*.surface-template.json` payload. The backend
   * re-assigns a fresh id if the incoming id collides with an
   * existing template, so this is safe to call repeatedly on the
   * same file (each call produces a clone).
   */
  async importSurfaceTemplate(payload: unknown): Promise<SurfaceTemplate> {
    return this.request<SurfaceTemplate>('/surface-templates/import', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  /**
   * Trigger a browser download of the template as a portable
   * `*.surface-template.json` file. Returns the resolved filename
   * (from the server's `Content-Disposition` header, falling back to
   * `<id>.surface-template.json`).
   */
  async exportSurfaceTemplate(id: string): Promise<string> {
    const response = await this.fetch(
      `${API_BASE}/surface-templates/${encodeURIComponent(id)}/export`
    );
    if (!response.ok) {
      const body = await response.text().catch(() => '');
      throw new Error(`Export failed: ${response.status} ${response.statusText} ${body}`);
    }
    const blob = await response.blob();
    const disposition = response.headers.get('content-disposition') ?? '';
    const match = /filename="?([^"]+)"?/i.exec(disposition);
    const filename = match?.[1] ?? `${id}.surface-template.json`;
    const url = URL.createObjectURL(blob);
    try {
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = filename;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
    } finally {
      // Defer revocation so Safari has time to start the download.
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }
    return filename;
  }

  // Trust Registries
  async listTrustRegistries(): Promise<TrustRegistry[]> {
    return this.request<TrustRegistry[]>('/trust-registries');
  }

  async getTrustRegistry(id: string): Promise<TrustRegistry> {
    return this.request<TrustRegistry>(`/trust-registries/${encodeURIComponent(id)}`);
  }

  async createTrustRegistry(body: CreateTrustRegistryRequest): Promise<TrustRegistry> {
    return this.request<TrustRegistry>('/trust-registries', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  async deleteTrustRegistry(id: string): Promise<void> {
    await this.request<void>(`/trust-registries/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  }

  async reconnectTrustRegistry(id: string): Promise<TrustRegistry> {
    return this.request<TrustRegistry>(`/trust-registries/${encodeURIComponent(id)}/reconnect`, {
      method: 'POST',
    });
  }

  async checkTrustRegistryAccess(id: string): Promise<TrustRegistry> {
    return this.request<TrustRegistry>(`/trust-registries/${encodeURIComponent(id)}/check-access`, {
      method: 'POST',
    });
  }

  async listTrustRegistryRecords(id: string): Promise<TrustRegistryRecordsListing> {
    return this.request<TrustRegistryRecordsListing>(
      `/trust-registries/${encodeURIComponent(id)}/list-records`,
      { method: 'POST' }
    );
  }

  // Issuers
  async listIssuers(): Promise<Issuer[]> {
    return this.request<Issuer[]>('/issuers');
  }

  /**
   * @deprecated Use `listIssuers` instead. Kept for compatibility with
   * dashboard code written before the `department` → `issuer` rename.
   */
  async listDepartments(): Promise<Issuer[]> {
    return this.listIssuers();
  }

  // Authorities — local trust-anchor register
  async listAuthorities(): Promise<Authority[]> {
    return this.request<Authority[]>('/authorities');
  }

  async getAuthority(id: string): Promise<Authority> {
    return this.request<Authority>(`/authorities/${encodeURIComponent(id)}`);
  }

  async createAuthority(payload: {
    name: string;
    did: string;
    description?: string;
    context?: Record<string, unknown> | null;
  }): Promise<Authority> {
    return this.request<Authority>('/authorities', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  async updateAuthority(
    id: string,
    payload: {
      name: string;
      did: string;
      description?: string;
      context?: Record<string, unknown> | null;
    }
  ): Promise<Authority> {
    return this.request<Authority>(`/authorities/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    });
  }

  async deleteAuthority(id: string): Promise<void> {
    await this.request<void>(`/authorities/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  }

  async listPredefinedTrustCheckQueries(): Promise<PredefinedTrustCheckQuery[]> {
    return this.request<PredefinedTrustCheckQuery[]>('/trust-check/predefined-queries');
  }

  // Onboarding Management
  async createTempOnboardChannel(protocol: string): Promise<{
    config_id: string;
    channel_name: string;
    endpoint_url: string;
    message: string;
    ttl_seconds: number;
  }> {
    return this.request('/onboard/create-temp-surface', {
      method: 'POST',
      body: JSON.stringify({ protocol }),
    });
  }

  async deleteTempOnboardChannel(configId: string): Promise<void> {
    await this.request(`/onboard/delete-temp-channel/${encodeURIComponent(configId)}`, {
      method: 'DELETE',
    });
  }

  // Metrics Management
  async truncateMetrics(): Promise<TruncateMetricsResult> {
    return this.request<TruncateMetricsResult>('/metrics/truncate', {
      method: 'POST',
    });
  }

  // Tasks (if available - placeholder for future implementation)
  async getTasks(): Promise<Task[]> {
    // This might need to be implemented in the backend
    return this.request<Task[]>('/tasks');
  }

  // Logs (if available - placeholder for future implementation)
  async getLogs(limit?: number): Promise<LogEntry[]> {
    const params = limit ? `?limit=${limit}` : '';
    return this.request<LogEntry[]>(`/logs${params}`);
  }

  // Truncate old / rotated log files
  async truncateOldLogs(): Promise<TruncateLogsResult> {
    return this.request<TruncateLogsResult>('/logs/truncate', {
      method: 'POST',
    });
  }

  // Download all logs as a ZIP archive (streaming for large files)
  async downloadLogs(): Promise<Blob> {
    const response = await fetch(`${API_BASE}/logs/download`, {
      method: 'GET',
      headers: {
        ...sessionManager.getAuthHeaders(),
      },
    });

    if (!response.ok) {
      let errorMessage = `Download failed: ${response.status} ${response.statusText}`;
      try {
        const errorBody = await response.json();
        if (errorBody.error) errorMessage = errorBody.error;
      } catch {
        // ignore parse error
      }
      throw new Error(errorMessage);
    }

    return response.blob();
  }

  // Permissions
  async getPermissions(): Promise<Record<string, boolean>> {
    return this.request<Record<string, boolean>>('/permissions');
  }

  // API Keys Management
  async listAllApiKeys(): Promise<ApiKeyMeta[]> {
    return this.request<ApiKeyMeta[]>('/api-keys');
  }

  async listApiKeys(agentId: string): Promise<ApiKeyMeta[]> {
    return this.request<ApiKeyMeta[]>(`/api-keys/${encodeURIComponent(agentId)}`);
  }

  async createApiKey(
    agentId: string,
    clientId: string,
    labels?: Record<string, string>
  ): Promise<ApiKeyCreated> {
    return this.request<ApiKeyCreated>(`/api-keys/${encodeURIComponent(agentId)}`, {
      method: 'POST',
      body: JSON.stringify({ client_id: clientId, labels }),
    });
  }

  async getApiKey(agentId: string, keyId: string): Promise<ApiKeyRecord> {
    return this.request<ApiKeyRecord>(
      `/api-keys/${encodeURIComponent(agentId)}/${encodeURIComponent(keyId)}`
    );
  }

  async revokeApiKey(agentId: string, keyId: string, actor?: string): Promise<void> {
    await this.request(
      `/api-keys/${encodeURIComponent(agentId)}/${encodeURIComponent(keyId)}/revoke`,
      {
        method: 'POST',
        body: JSON.stringify({ actor: actor || 'dashboard' }),
      }
    );
  }

  async rotateApiKey(agentId: string, keyId: string, actor?: string): Promise<ApiKeyCreated> {
    return this.request<ApiKeyCreated>(
      `/api-keys/${encodeURIComponent(agentId)}/${encodeURIComponent(keyId)}/rotate`,
      {
        method: 'POST',
        body: JSON.stringify({ actor: actor || 'dashboard' }),
      }
    );
  }

  async deleteApiKey(agentId: string, keyId: string): Promise<void> {
    await this.request(`/api-keys/${encodeURIComponent(agentId)}/${encodeURIComponent(keyId)}`, {
      method: 'DELETE',
    });
  }

  async cliConsent(request: CliLoginRequest): Promise<Response> {
    return this.fetch('/api/auth/cli/consent', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(request),
    });
  }

  async listAccessTokens(): Promise<AccessTokenMeta[]> {
    const response = await this.request<{ access_tokens: AccessTokenMeta[] }>('/access-tokens');
    return response.access_tokens ?? [];
  }

  async getAccessToken(id: string): Promise<AccessTokenMeta> {
    return this.request<AccessTokenMeta>(`/access-tokens/${encodeURIComponent(id)}`);
  }

  async createAccessToken(payload: CreateAccessTokenRequest): Promise<AccessTokenCreated> {
    return this.request<AccessTokenCreated>('/access-tokens', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  async updateAccessToken(id: string, payload: UpdateAccessTokenRequest): Promise<AccessTokenMeta> {
    return this.request<AccessTokenMeta>(`/access-tokens/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    });
  }

  async revokeAccessToken(id: string): Promise<void> {
    await this.request(`/access-tokens/${encodeURIComponent(id)}`, { method: 'DELETE' });
  }

  // Outbound Credentials Management
  async listCredentials(agentId: string): Promise<OutboundCredentialMeta[]> {
    return this.request<OutboundCredentialMeta[]>(`/credentials/${encodeURIComponent(agentId)}`);
  }

  async createCredential(
    agentId: string,
    targetIdentifier: string,
    credentialType: CredentialType,
    credentialValue: string,
    headerName?: string,
    headerFormat?: string,
    labels?: Record<string, string>
  ): Promise<OutboundCredentialMeta> {
    return this.request<OutboundCredentialMeta>(`/credentials/${encodeURIComponent(agentId)}`, {
      method: 'POST',
      body: JSON.stringify({
        target_identifier: targetIdentifier,
        credential_type: credentialType,
        credential_value: credentialValue,
        header_name: headerName,
        header_format: headerFormat,
        labels,
        actor: 'dashboard',
      }),
    });
  }

  async getCredential(agentId: string, credentialId: string): Promise<OutboundCredentialMeta> {
    return this.request<OutboundCredentialMeta>(
      `/credentials/${encodeURIComponent(agentId)}/${encodeURIComponent(credentialId)}`
    );
  }

  async updateCredential(
    agentId: string,
    credentialId: string,
    credentialValue: string,
    targetIdentifier?: string,
    labels?: Record<string, string>
  ): Promise<OutboundCredentialMeta> {
    return this.request<OutboundCredentialMeta>(
      `/credentials/${encodeURIComponent(agentId)}/${encodeURIComponent(credentialId)}`,
      {
        method: 'PUT',
        body: JSON.stringify({
          credential_value: credentialValue,
          target_identifier: targetIdentifier,
          labels,
          actor: 'dashboard',
        }),
      }
    );
  }

  async deleteCredential(agentId: string, credentialId: string): Promise<void> {
    await this.request(
      `/credentials/${encodeURIComponent(agentId)}/${encodeURIComponent(credentialId)}`,
      {
        method: 'DELETE',
      }
    );
  }

  // DID:webvh Identity Management
  async listDidWebVhIdentities(): Promise<any> {
    const response = await this.get<any>('/identities');
    return response.data;
  }

  async getDidWebVhIdentity(id: string): Promise<any> {
    const response = await this.get<any>(`/identities/${encodeURIComponent(id)}`);
    return response.data;
  }

  async createDidWebVhIdentity(request: any): Promise<any> {
    const response = await this.post<any>('/identities', request);
    return response.data;
  }

  async updateDidWebVhIdentity(id: string, didDocument: any, updateKeys?: string[]): Promise<any> {
    const response = await this.post<any>(`/identities/${encodeURIComponent(id)}/update`, {
      did_document: didDocument,
      update_keys: updateKeys,
    });
    return response.data;
  }

  async deleteDidWebVhIdentity(id: string): Promise<void> {
    await this.delete(`/identities/${encodeURIComponent(id)}`);
  }

  async getIdentityTrustScore(id: string): Promise<any> {
    const response = await this.get<any>(`/identities/${encodeURIComponent(id)}/trust-score`);
    return response.data;
  }

  /**
   * Every credential rotation of the identity, oldest first. The backend answers the newest
   * page first; older pages are fetched with `before` until the first rotation is reached.
   * Aborting `signal` stops the paging and rejects with an `AbortError`.
   */
  async getIdentityRotations(
    identityHash: string,
    signal?: AbortSignal
  ): Promise<CredentialRotation[]> {
    const base = `/identities/by-hash/${encodeURIComponent(identityHash)}/rotations?limit=${IDENTITY_ROTATIONS_PAGE}`;
    let page = await this.request<IdentityRotationsPage>(base, { signal });
    const rotations = [...(page.rotations ?? [])];
    while (page.start > 0) {
      const before = page.start;
      page = await this.request<IdentityRotationsPage>(`${base}&before=${before}`, { signal });
      // A page that does not move back would loop forever.
      if (!(page.start < before)) {
        throw new Error('The gateway returned an inconsistent rotation history.');
      }
      rotations.unshift(...(page.rotations ?? []));
    }
    return rotations;
  }

  async rotateIdentityKeys(id: string, params?: { pre_rotation_seconds?: number }): Promise<any> {
    const response = await this.post<any>(
      `/identities/${encodeURIComponent(id)}/rotate-keys`,
      params
    );
    return response.data;
  }

  async transferIdentityOwnership(id: string, request: any): Promise<any> {
    const response = await this.post<any>(
      `/identities/${encodeURIComponent(id)}/transfer`,
      request
    );
    return response.data;
  }

  async resolveDidWebVh(did: string, versionId?: string, versionTime?: string): Promise<any> {
    const params = new URLSearchParams({ did });
    if (versionId) params.append('versionId', versionId);
    if (versionTime) params.append('versionTime', versionTime);
    const response = await this.get<any>(`/resolve?${params.toString()}`);
    return response.data;
  }

  async verifyDidWebVh(did: string, dna?: any): Promise<any> {
    const response = await this.post<any>(
      `/verify/${encodeURIComponent(did)}`,
      dna ? { dna } : undefined
    );
    return response.data;
  }

  // Debug: Export storage with PII redaction, encrypted with Ed25519 public key
  async exportStorage(publicKeyPem: string): Promise<Blob> {
    const response = await fetch(`${API_BASE}/debug/export-storage`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...sessionManager.getAuthHeaders(),
      },
      body: JSON.stringify({ public_key_pem: publicKeyPem }),
    });

    if (!response.ok) {
      let errorMessage = `Export failed: ${response.status} ${response.statusText}`;
      try {
        const errorBody = await response.text();
        if (errorBody) errorMessage += ` - ${errorBody}`;
      } catch (_) {}
      throw new Error(errorMessage);
    }

    return response.blob();
  }

  // Admin: Backup storage (full, with PIIs) — downloads backup.agbak
  async backupStorage(): Promise<Blob> {
    const response = await fetch(`${API_BASE}/admin/backup-storage`, {
      method: 'POST',
      headers: {
        ...sessionManager.getAuthHeaders(),
      },
    });

    if (!response.ok) {
      let errorMessage = `Backup failed: ${response.status} ${response.statusText}`;
      try {
        const errorBody = await response.text();
        if (errorBody) errorMessage += ` - ${errorBody}`;
      } catch (_) {}
      throw new Error(errorMessage);
    }

    return response.blob();
  }

  // Admin: Restore storage from backup.agbak (or legacy backup.tgwbak) upload
  async restoreStorage(file: File): Promise<{ status: string; message: string }> {
    const formData = new FormData();
    formData.append('backup', file);

    const response = await fetch(`${API_BASE}/admin/restore-storage`, {
      method: 'POST',
      headers: {
        ...sessionManager.getAuthHeaders(),
      },
      body: formData,
    });

    if (!response.ok) {
      let errorMessage = `Restore failed: ${response.status} ${response.statusText}`;
      try {
        const errorBody = await response.text();
        if (errorBody) errorMessage += ` - ${errorBody}`;
      } catch (_) {}
      throw new Error(errorMessage);
    }

    return response.json();
  }
}

// API Key types
export interface ApiKeyMeta {
  key_id: string;
  agent_id: string;
  client_id: string;
  prefix: string;
  status: 'active' | 'revoked';
  labels: Record<string, string>;
  created_at: string;
  created_by: string;
  revoked_at?: string;
  revoked_by?: string;
  last_used_at?: string;
  use_count: number;
  needs_rotation?: boolean;
}

export interface ApiKeyRecord {
  key_id: string;
  agent_id: string;
  client_id: string;
  status: 'active' | 'revoked';
  labels: Record<string, string>;
  created_at: string;
  revoked_at?: string;
  last_used_at?: string;
  issuer: { actor: string; method: string };
  rotated_from?: string;
  needs_rotation?: boolean;
  /** True when the surface the key belongs to was deleted. */
  surface_deleted?: boolean;
}

export interface ApiKeyCreated {
  key_id: string;
  agent_id: string;
  client_id: string;
  secret: string;
  created_at: string;
  rotated_from?: string;
}

// Outbound Credential types
export type CredentialType = 'api_key' | 'bearer_token' | 'basic_auth' | 'custom';

export interface OutboundCredentialMeta {
  credential_id: string;
  agent_id: string;
  target_identifier: string;
  credential_type: CredentialType;
  header_name: string;
  header_format: string;
  labels: Record<string, string>;
  created_at: string;
  updated_at: string;
  created_by: string;
}

export const apiClient = new APIClient();

/**
 * Surface template — a reusable bundle of pre-configured surface items
 * (palette elements, edges, policies) the user can inject onto a
 * surface. Mirrors the backend `SurfaceTemplate` in
 * `src/agent_surface_templates/types.rs`.
 */
export interface SurfaceTemplate {
  $schema?: string;
  /** Server-minted on create when omitted/empty. */
  id: string;
  name: string;
  /**
   * Template kind. `partial` (default) is a bundle of incremental items
   * dropped onto an existing canvas. `full` carries a complete channel
   * snapshot under `channel` and is applied by replacing the current
   * pipe wholesale (after user confirmation). The two kinds use
   * different apply pipelines on the frontend — partials go through
   * `planTemplate`/`applyPlan`, fulls go through `applyFullTemplate`.
   */
  kind?: 'partial' | 'full';
  /** Short one-liner shown in the template list row. */
  description?: string;
  /** Long-form explanation shown when the template row is expanded. */
  details?: string;
  /**
   * Body text for the welcome callout shown on the canvas the first
   * time the user lands on a surface created from this template.
   * The dashboard renders title + dismiss + "don't show again"
   * automatically; this field is just the contextual hint. When
   * empty the dashboard falls back to its generic default text.
   */
  starter_hint?: string;
  /** FontAwesome icon name without the `fa-` prefix. */
  icon?: string;
  tags?: string[];
  /** `"system"` for builtins, otherwise the author DID / user id. */
  author?: string;
  created_at?: string;
  updated_at?: string;
  /** Server-set. Builtins are read-only via the REST API. */
  builtin?: boolean;
  /**
   * Optional UX hint controlling display order in template lists and
   * the create-surface picker. Lower values sort first; ties fall
   * back to alphabetical by name. Templates without this field sort
   * last (the loader defaults it to `Number.MAX_SAFE_INTEGER`).
   */
  sort_priority?: number;
  /**
   * Item list for `kind: 'partial'` templates. Empty / omitted for
   * full templates.
   */
  items?: SurfaceTemplateItem[];
  /**
   * Verbatim surface snapshot for `kind: 'full'` templates. Same shape
   * the surface REST API accepts (an `AgentSurface`-equivalent
   * payload, including any variants under `canvas` / the access_point
   * node). May contain placeholder tokens like `$HOST` / `$ROUTE` /
   * `$NAME` / `$SLUG` / `$TARGET_ENDPOINT` that the apply step
   * substitutes against the current gateway / form context. Opaque
   * server-side — only the dashboard interprets it.
   */
  surface?: any;
}

export interface SurfaceTemplateItem {
  /**
   * Anchor scope. Known: `surface`, `target`, `access_point`,
   * `transit_point`, `gateway_policy`, `channel_policy`, `edge`.
   * Other strings are forward-compat placeholders.
   */
  scope: string;
  /** Element kind from the frontend registry (e.g. `agent_identity`). */
  kind: string;
  /** Optional address detail (e.g. `access_point->target` for edges). */
  address?: string;
  /** Partial config payload deep-merged onto the placed element. */
  config?: any;
}

export interface McpHttpConfig {
  allowed_origins?: string[];
  max_request_bytes?: number;
  max_header_bytes?: number;
  max_accept_ranges?: number;
  max_response_bytes?: number;
  max_chunk_bytes?: number;
  stream_idle_timeout_secs?: number;
  stream_max_lifetime_secs?: number;
  /** `null` in a PUT removes it; one left out is kept. */
  authorization?: {
    resource: string;
    scopes?: string[];
  } | null;
}

/**
 * RFC 9728 discovery an MCP Access Point publishes for its JWT Bearer caller
 * authentication (`ProtectedResourceConfig` in `src/protocols/protected_resource.rs`).
 */
export interface ProtectedResourceConfig {
  resource: string;
  authorization_servers: string[];
  scopes?: string[];
}

/** One trust registry a recorder writes to (`TrustRecorderEntry` in `src/config/types.rs`). */
export interface SurfaceTrustRecorderEntry {
  trust_registry_id: string;
  issuer_did: string;
  authority_did: string;
  authority_source?: AuthoritySource;
  include_owned_agent?: boolean;
  custom_resources?: Array<{
    action: string;
    resource: string;
    entity_target: 'issuer' | 'agent';
    record_type: string;
  }>;
}

export interface CallerAuthentication {
  methods: unknown[];
  /** `null` on a PUT removes the stored setting; leaving it out keeps it. */
  protected_resource?: ProtectedResourceConfig | null;
  /** `reject` refuses a missing or invalid credential with 401; `continue` forwards it to policy as `failed` on a public Access Point only. */
  on_failure?: 'reject' | 'continue';
}

export interface AgentSurface {
  surface_id: string;
  tenant_id?: string | null;
  name: string;
  description: string;
  status: SurfaceStatus;
  agent_did?: string;
  issuer_id?: string;
  /** Which key signs for this surface. Absent means inherit the appliance default. */
  signing?: {
    backend?: 'local' | 'vta';
    connection_id?: string;
    context_id?: string;
    key_id?: string;
  };
  mcp_legacy_metadata_output?: 'compatibility' | 'canonical';
  mcp_http?: McpHttpConfig;
  browser_origins?: string[];
  tags: string[];
  access_point: {
    name?: string;
    listen_address: string;
    route: string;
    protocol: 'a2a' | 'ap2' | 'mcp';
    caller_authentication?: CallerAuthentication;
    /** `true` admits callers without credentials. Absent on surfaces created before it existed. */
    public?: boolean;
    caller_context?: { mode: 'required' | 'optional' | 'anonymous' };
    identity_resolution?: any;
    inbound_policy?: { policy_definition_id: string };
    rate_limit?: { requests: number; window_secs: number };
    header_metadata_mapping?: {
      extension_uri?: string;
      headers?: Array<{ header: string; field: string }>;
      strip_mapped_headers?: boolean;
    };
    publish_to_did_document?: boolean;
    terminate_trace_id?: boolean;
    /** Per-surface A2A settings (A2A and AP2 Access Points). Absent means both versions, envelope validation. */
    a2a?: { accepted_versions: string[]; validation: 'off' | 'envelope' | 'full' };
    /**
     * The trust registries each new WAG agent's DID is recorded in, once, when the MCP issuer
     * issues its first token. Needs `mcp_http.authorization`, a `from_jwt_claim` inbound
     * identity and stable caller DIDs; variants use the base surface's. A PUT without it removes it.
     */
    workload_agent_recorder?: { entries: SurfaceTrustRecorderEntry[] };
  };
  target: {
    endpoint: string;
    a2a_proxy_id?: string;
    auth?: any;
    policy?: { policy_definition_id: string };
    response_policy?: { policy_definition_id: string };
    payment_policy?: SurfacePaymentPolicy;
    mcp_tool_policies?: any[];
    /** MCP Tool Gating firewall (`{ gates: [...] }`). Passed through verbatim. */
    mcp_tool_gating?: { gates?: any[] };
    networking?: any;
    /**
     * Frontend-facing identity definition. The API client translates this
     * to/from the backend's `identity_injection` shape on every request —
     * the wire format and the UI model are intentionally decoupled so they
     * can evolve independently.
     */
    agent_identity?: {
      type?:
        | 'from_payload'
        | 'from_api_key'
        | 'from_mtls'
        | 'static'
        | 'from_transit_token'
        | 'from_jwt_claim';
      api_key_id?: string;
      certificate_id?: string;
      static_did?: string;
      transit_fields?: [string, string][];
      claim?: string;
      namespace_claims?: string[];
      meta_field?: string;
      extension_uri?: string;
      fields?: string[];
      json_schema?: any;
    };
  };
  transit?: {
    points: TransitPoint[];
    /** Deprecated and ignored by the gateway; the dashboard never sends it. */
    sign_requests?: boolean;
    /** Only `embedded` exists; the gateway refuses `reference` on save. */
    transit_token_mode?: 'embedded';
    rate_limit?: { requests: number; window_secs: number };
    /** The policy definition evaluated on every Transit Point request. */
    opa_policy_definition_id?: string;
  };
  /**
   * Opaque dashboard-owned blob persisting canvas layout (positions,
   * decorative NPC/human/caller nodes). The backend stores it verbatim;
   * the runtime never reads it.
   */
  canvas?: any;
  /**
   * Surface variants ("virtual channels"). Each carries an `overrides`
   * delta applied over the base surface at resolve time; addressed by
   * URL suffix `$alias`. Projected to/from the target-variant element.
   */
  variants?: SurfaceVariant[];
  /**
   * Id of the variant served for alias-less URLs. When absent/empty the
   * runtime resolves the base surface.
   */
  default_variant_id?: string;
  last_activity?: string | null;
  /**
   * Set by the gateway while a Transit Point, base or variant, authenticates its
   * callers with `source_auth`. Derived on every save; a write's value is ignored.
   */
  transit_point_source_auth?: boolean;
  /**
   * Read-only, set by the gateway on every surface response. `not_ready`: the
   * Access Point is closed (`public: false`) with no caller authentication, so
   * callers get 503 until one is added or Public access is turned on.
   */
  access_point_status?: AccessPointStatus;
  /**
   * Read-only, set by the gateway on surface responses: the status of each API
   * key the surface names, and whether it stops the surface serving. Absent when
   * the surface names none.
   */
  api_key_references?: ApiKeyReference[];
  /**
   * Read-only, present only beside `api_key_references`: whether this gateway
   * last judged the surface's API keys fit to serve (`not_judged` before any
   * request). It gives no reason.
   */
  serving_status?: SurfaceServingStatus;

  /** Non-blocking notes returned by a save; never sent back. */
  warnings?: SurfaceSaveWarning[];
}

export interface SurfaceSaveWarning {
  code: string;
  message: string;
}

export type AccessPointStatus = 'ready' | 'not_ready';

export type ApiKeyReferenceStatus = 'active' | 'revoked' | 'missing' | 'unavailable' | 'unknown';

export interface ApiKeyReference {
  key_id: string;
  status: ApiKeyReferenceStatus;
  /** True when this reference stops the surface serving: the Builder blocks Save on it. */
  blocking: boolean;
}

export type SurfaceServingStatus = 'serving' | 'not_serving' | 'not_judged';

/**
 * A single surface variant. `overrides` is a partial surface delta
 * (whitelisted access_point/target/transit fields plus the canvas blob)
 * merged over the base at resolve time; an empty override inherits base.
 */
export interface SurfaceVariant {
  id: string;
  alias: string;
  name: string;
  enabled?: boolean;
  overrides?: any;
}

export interface TransitPoint {
  /**
   * URL-safe identifier auto-derived from `name` on save (see
   * `slugifyAlias` / `deriveTransitPointAlias`). Stable across renames
   * of `name` once persisted; used as the routing/metrics key on the
   * backend and to correlate task rows in the dashboard.
   */
  alias?: string;
  name: string;
  target_endpoint: string;
  protocol: 'a2a' | 'ap2' | 'mcp' | 'http';
  mcp_http?: McpHttpConfig;
  target_auth?: any;
  policy?: { policy_definition_id: string };
  /** Evaluated on this Transit Point's response, before it goes back to the caller. */
  response_policy?: { policy_definition_id: string };
  networking?: any;
  identity_injection?: { inject_vp: boolean };
  transit_credentials?: any;
  /** Whether callers must carry the surface's transit token. Default true. */
  require_transit_token?: boolean;
  /** Authenticates the Transit Point's callers: API key, API key provider, JWT bearer or mTLS. */
  source_auth?: Record<string, unknown>;
  /** The explicit marking that the Transit Point serves callers it does not authenticate. */
  allow_unauthenticated_callers?: boolean;
  /** Per-Transit-Point MCP Tool Gating firewall (`{ gates: [...] }`, MCP only). */
  mcp_tool_gating?: { gates?: any[] };
}

// ---------------------------------------------------------------------------
// Surface translation layer
// ---------------------------------------------------------------------------
// The frontend models the identity element as `target.agent_identity` with a
// `type` discriminator. The backend persists `target.identity_injection`
// (currently `{ inject_vp }` plus extra fields it ignores). These helpers are
// the single chokepoint that bridges the two shapes so the UI never leaks
// backend-specific names and the backend can evolve without churning the UI.

/**
 * Marks a surface write as using per-Transit-Point Trust Check lists. The
 * gateway migrates a write without it that carries `target.trust_check_list`
 * as the old surface-wide shape.
 */
export function withTrustCheckSplit<T>(surface: T): T {
  if (!surface || typeof surface !== 'object' || Array.isArray(surface)) return surface;
  return { ...surface, trust_check_split: true };
}

/** A Surface Template write with `trust_check_split` set inside its surface. */
export function templateWithTrustCheckSplit<T>(template: T): T {
  if (!template || typeof template !== 'object' || Array.isArray(template)) return template;
  const surface = (template as { surface?: unknown }).surface;
  if (!surface || typeof surface !== 'object' || Array.isArray(surface)) return template;
  return { ...template, surface: withTrustCheckSplit(surface) };
}

/** A response handler that passes its `Warning: 299` messages on, if anyone listens. */
function warningsReader(
  onWarnings: ((warnings: string[]) => void) | undefined
): ((response: Response) => void) | undefined {
  return onWarnings
    ? response => onWarnings(parseWarningHeader(response.headers?.get('Warning')))
    : undefined;
}

/**
 * The gateway keeps `transit_point_source_auth` in step with the Transit
 * Points it stores and ignores a value a write sends, so a write never carries
 * the copy it read.
 */
function withoutDerivedMarks<T>(surface: T): T {
  if (!surface || typeof surface !== 'object' || !('transit_point_source_auth' in surface)) {
    return surface;
  }
  const { transit_point_source_auth: _derived, ...rest } = surface as Record<string, unknown>;
  return rest as T;
}

function withoutManifestSnapshot<T>(policy: T): T {
  if (!policy || typeof policy !== 'object' || !('manifest_snapshot' in policy)) return policy;
  const { manifest_snapshot: _snapshot, ...rest } = policy as Record<string, unknown>;
  return rest as T;
}

function withoutServerWrittenPayment<T extends { payment_policy?: SurfacePaymentPolicy }>(
  target: T
): T {
  if (!target || typeof target !== 'object' || !target.payment_policy) return target;
  return { ...target, payment_policy: withoutManifestSnapshot(target.payment_policy) };
}

interface CanvasNodeLike {
  config?: Record<string, unknown>;
}

const holdsSnapshot = (config: unknown): boolean => {
  if (!config || typeof config !== 'object') return false;
  const { manifest_snapshot, payment_policy } = config as Record<string, unknown>;
  return (
    manifest_snapshot !== undefined ||
    (!!payment_policy &&
      typeof payment_policy === 'object' &&
      'manifest_snapshot' in payment_policy)
  );
};

/** A node holds the snapshot as its own config (Payment) or inside its copy of the target slice (Managed Agent). */
function withoutSnapshotInNodeConfig(config: Record<string, unknown>): Record<string, unknown> {
  const rest = withoutManifestSnapshot(config);
  return rest.payment_policy
    ? { ...rest, payment_policy: withoutManifestSnapshot(rest.payment_policy) }
    : rest;
}

/** The canvas blob is stored verbatim, so it must never carry the snapshot, and one stored earlier is not believed. */
function withoutServerWrittenCanvas<T>(canvas: T): T {
  const nodes = (canvas as { nodes?: unknown } | null | undefined)?.nodes;
  if (
    !Array.isArray(nodes) ||
    !nodes.some((n: CanvasNodeLike | null) => holdsSnapshot(n?.config))
  ) {
    return canvas;
  }
  return {
    ...canvas,
    nodes: nodes.map((node: CanvasNodeLike | null) => {
      const config = node?.config;
      return config && holdsSnapshot(config)
        ? { ...node, config: withoutSnapshotInNodeConfig(config) }
        : node;
    }),
  };
}

/** The surface canvas blob and every variant's canvas override, without the snapshot. */
function withoutServerWrittenCanvases<S extends Partial<AgentSurface>>(surface: S): S {
  const out = { ...surface };
  if (out.canvas) out.canvas = withoutServerWrittenCanvas(out.canvas);
  if (Array.isArray(out.variants)) {
    out.variants = out.variants.map(v =>
      v?.overrides?.canvas
        ? {
            ...v,
            overrides: { ...v.overrides, canvas: withoutServerWrittenCanvas(v.overrides.canvas) },
          }
        : v
    );
  }
  return out;
}

/**
 * Drops fields the server writes and refuses on input: save `warnings`, the derived
 * `access_point_status`, `api_key_references`, `serving_status` and
 * `transit_point_source_auth`, and `manifest_snapshot`, from the policies and from the
 * canvas blobs.
 */
export function stripServerWrittenFields(surface: Partial<AgentSurface>): Partial<AgentSurface> {
  if (!surface || typeof surface !== 'object') return surface;
  const {
    warnings: _warnings,
    access_point_status: _status,
    api_key_references: _keyReferences,
    serving_status: _servingStatus,
    ...rest
  } = withoutDerivedMarks(surface);
  const out: Partial<AgentSurface> = withoutServerWrittenCanvases(rest);
  if (out.target) out.target = withoutServerWrittenPayment(out.target);
  if (Array.isArray(out.variants)) {
    out.variants = out.variants.map(v =>
      v?.overrides?.target
        ? {
            ...v,
            overrides: { ...v.overrides, target: withoutServerWrittenPayment(v.overrides.target) },
          }
        : v
    );
  }
  return out;
}

function toBackendSurface(input: Partial<AgentSurface>): any {
  const surface = stripServerWrittenFields(input);
  if (!surface || !surface.target) return withTrustCheckSplit(surface);
  const target: any = { ...surface.target };
  const ai: any = (target as any).agent_identity;
  // Preserve any operator-set inject_vp toggle (Managed Agent panel); default
  // to true so legacy surfaces that never carried the flag keep stamping a VP.
  const existingII = (target as any).identity_injection;
  const injectVp =
    existingII && typeof existingII === 'object' && typeof existingII.inject_vp === 'boolean'
      ? (existingII.inject_vp as boolean)
      : true;
  if (ai && typeof ai === 'object') {
    delete target.agent_identity;
    target.identity_injection = {
      inject_vp: injectVp,
      ...ai,
    };
  } else if (existingII && typeof existingII === 'object') {
    target.identity_injection = { inject_vp: injectVp };
  }
  return withTrustCheckSplit({ ...surface, target });
}

function fromBackendSurface(surface: AgentSurface): AgentSurface {
  if (!surface || !surface.target) return surface;
  const target: any = { ...surface.target };
  const ii: any = (target as any).identity_injection;
  if (ii && typeof ii === 'object') {
    const { inject_vp, ...rest } = ii;
    if (Object.keys(rest).length > 0) {
      target.agent_identity = rest;
    }
    // Keep the toggle on `target.identity_injection` so the Managed Agent
    // panel can round-trip it; legacy agent-identity fields move out to
    // `target.agent_identity` for the legacy Identity panel.
    target.identity_injection = { inject_vp: typeof inject_vp === 'boolean' ? inject_vp : true };
  }
  return withoutServerWrittenCanvases({ ...surface, target });
}
