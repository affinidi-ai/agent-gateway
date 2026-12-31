import { createContext, useContext } from 'react';
import type { AgentSurface } from '../../api';
import type { Protocol, SurfaceSigning } from './elements/types';
import type { AccessPointNotice } from './elements/access-point/readiness';
import type { ApiKeyStatuses } from './elements/identity/apiKeyStatus';
import type { TokenSources } from './elements/gateway-tokens/useTokenSources';

export type DidwebvhInjectionMode = 'header' | 'signed_header' | 'protocol_native';

export interface DidwebvhConfig {
  enabled: boolean;
  auto_create: boolean;
  identity_id: string;
  did_path: string;
  injection_mode: DidwebvhInjectionMode;
}

export const DEFAULT_DIDWEBVH_CONFIG: DidwebvhConfig = {
  enabled: false,
  auto_create: true,
  identity_id: '',
  did_path: '',
  injection_mode: 'header',
};

export interface SurfaceMetaValue {
  name: string;
  description: string;
  tagsCsv: string;
  status: AgentSurface['status'];
  protocol: Protocol;
  publishToDid: boolean;
  /** When true, requests entering this surface start a fresh end-to-end trace id
   * instead of continuing one propagated by an upstream gateway. */
  terminateTraceId: boolean;
  /** Issuer / issuer this surface is owned by. Empty string = unset. */
  issuerId: string;
  /** Gateway-managed did:webvh identity injected on every outbound request. */
  didwebvh: DidwebvhConfig;
  /**
   * Which backend signs for this surface. `undefined` or an all-empty block
   * means inherit the appliance default — never a resolved value, so the panel
   * can show "inherit" rather than implying a choice nobody made.
   */
  signing?: SurfaceSigning;
  /** True when fields shown to the user must be read-only. */
  readOnly: boolean;
  /** Whether the protocol field can still be changed. */
  protocolLocked: boolean;
  /** True for the create wizard (extra hints, no Last Activity, etc.). */
  isCreate: boolean;
  /** Optional last-activity timestamp for edit mode. */
  lastActivity?: string | null;
  /** Surface UUID; read-only display in edit mode. */
  surfaceId?: string;
  /** Owning tenant of the stored surface: `null` when appliance-wide, absent while creating. */
  tenantId?: string | null;
  /** Alias of the named variant the canvas shows; absent while it shows the base. */
  activeVariantAlias?: string;
  /** True when that variant is the surface's default, which also answers on its route. */
  activeVariantIsDefault?: boolean;
  /** Message of the last failed save, so a panel can show it next to the field it names. */
  saveError?: string | null;
  /**
   * Messages of the `Warning` headers the last successful save answered with.
   * A new array on every save, so a panel can tell one save from the next.
   */
  saveWarnings?: readonly string[] | null;
  /** Readiness notice shown under the Access Point URL; absent while it is ready. */
  accessPointNotice?: AccessPointNotice | null;
  /**
   * The stored surface has no `access_point.public`: a legacy Access Point,
   * which refuses callers whose credential fails, as a closed one does.
   */
  legacyAccessPoint?: boolean;
  /**
   * Whether the Access Point on the canvas checks its callers: a caller authentication method,
   * or on MCP a resource token. Absent when the page does not say.
   */
  accessPointChecksCallers?: boolean;
  /** Status of each API key the stored surface names, by key id; absent while creating. */
  apiKeyStatuses?: ApiKeyStatuses;
  /** DIDs of the Authorities register; `null` while it loads or when it could not be loaded. */
  authorityDids?: ReadonlySet<string> | null;
  /** Ids of the elements on the canvas that differ from the saved surface; marked on the canvas. */
  changedNodeIds?: readonly string[];
  /** The MCP issuer and who can get a token from it, read while a Gateway Tokens element is on the canvas. */
  tokenSources?: TokenSources;
  /** Aliases of the variants whose own http(s) Target has no Response authentication; set in the base view only. */
  variantsWithoutResponseAuth?: readonly string[];
  /** Gives those variants the base's Response authentication `value`, without saving. */
  onCopyResponseAuthToVariants?: (value: unknown) => void;
  /** Selects the Access Point and points at the Caller Context element in the palette. */
  onConfigureAuthentication?: () => void;
  setName: (v: string) => void;
  setDescription: (v: string) => void;
  setTagsCsv: (v: string) => void;
  setStatus: (v: AgentSurface['status']) => void;
  setProtocol: (v: Protocol) => void;
  setPublishToDid: (v: boolean) => void;
  setTerminateTraceId: (v: boolean) => void;
  setIssuerId: (v: string) => void;
  setDidwebvh: (v: DidwebvhConfig) => void;
  setSigning: (v: SurfaceSigning | undefined) => void;
  /** Optional callback to snapshot the current surface as a reusable template. */
  onSaveAsTemplate?: () => void;
  /** Opens the Agent Cards view. Set only while that view is offered for the surface's protocol. */
  onOpenAgentCard?: () => void;
  /** Opens the Surface view, which holds the Entry point URL and the canvas. */
  onOpenSurfaceView?: () => void;
  /** Changes when the saved surface changes or a Refresh in the Agent Cards view succeeds, so the Managed Agent card fetch line reads again. */
  agentCardFetchRevision?: unknown;
}

const SurfaceMetaContext = createContext<SurfaceMetaValue | null>(null);

export const SurfaceMetaProvider = SurfaceMetaContext.Provider;

export function useSurfaceMeta(): SurfaceMetaValue {
  const v = useContext(SurfaceMetaContext);
  if (!v) {
    throw new Error('useSurfaceMeta must be used inside <SurfaceMetaProvider>');
  }
  return v;
}

export function useOptionalSurfaceMeta(): SurfaceMetaValue | null {
  return useContext(SurfaceMetaContext);
}

/** The tenant of the surface being edited, or undefined when unknown (create mode, no provider). */
export function useSurfaceTenant(): string | null | undefined {
  return useContext(SurfaceMetaContext)?.tenantId;
}
