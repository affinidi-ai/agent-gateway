import React, { useEffect, useMemo, useState } from 'react';
import { Form } from 'react-bootstrap';
import {
  computeSharedOutboundAddresses,
  fetchRoutingConfig,
  meaningfulListenerAddresses,
  offeredChannelPrefixes,
  shouldHideListenerPicker,
  type RoutingConfig,
} from '../access-point/defaults';
import { generateRandomPath } from '../../../../utils/stringUtils';
import { showToast } from '../../../../utils/toaster';
import InfoBanner from '../../../shared/InfoBanner';
import FieldHelp from '../../../shared/FieldHelp';
import { CopyButton } from '../../../shared/CopyButton';
import { useOptionalSurfaceMeta } from '../../SurfaceMetaContext';

export const ENTRY_POINT_URL_LABEL = 'Entry point URL';
export const ENTRY_POINT_URL_HELP = 'The URL used to access this gateway';

export interface RouteListenerSectionProps {
  config: any;
  updateField: (field: string, value: any) => void;
  updateFields: (fields: Record<string, any>) => void;
  /**
   * Which list of available addresses to render in the dropdown.
   * APs bind to inbound listeners; TPs bind to the gateway-wide
   * outbound listener.
   */
  addressSource: 'inbound' | 'outbound';
  /**
   * The wire field name this section composes (`<prefix><custom>`).
   * APs write `route`; TPs write `listen_path`.
   */
  routeFieldName: 'route' | 'listen_path';
  /** Banner heading, e.g. "Entry point URL" or "Transit Point URL". */
  bannerLabel: string;
  /** Tooltip explaining the banner URL, shown behind a help icon beside the heading. */
  bannerHelp?: React.ReactNode;
  /** `data-testid` of the banner; its copy button gets `<bannerTestId>-copy-button`. */
  bannerTestId: string;
  /** Rendered directly under the banner, such as the Access Point's readiness notice. */
  bannerFooter?: React.ReactNode;
  /**
   * Replace the top history snapshot after the seed runs so undo skips
   * past the auto-seeded defaults. Optional; only APs (auto-created on
   * canvas load) need this. TPs are added by drag and benefit too.
   */
  replaceCommit?: () => void;
  /** Gate path-format errors on this flag so they only appear after a save attempt. */
  hasAttemptedSave?: boolean;
}

const PATH_TRAVERSAL_MSG = 'Path may not contain ".." segments';
const OUTBOUND = '/outbound';

function validatePath(path: string): string | null {
  if (!path) return null;
  if (path.split('/').some(seg => seg === '..')) return PATH_TRAVERSAL_MSG;
  return null;
}

function buildRoutePath(customPath: string): string {
  if (!customPath) return '';
  return customPath.startsWith('/') ? customPath : `/${customPath}`;
}

/**
 * The same channel's prefix as the new address offers it. Both lists are built by
 * `offeredChannelPrefixes` and carry the channel's `id`, so the translation follows
 * the channel rather than the string: a root channel, whose plain form is the whole
 * listener, keeps its `/outbound` form on every address instead of being stripped to
 * `/` and composing a path that starts `//`.
 */
function translatePrefixForNewAddress({
  selectedPrefix,
  addressSource,
  address,
  newAddress,
  routingConfig,
}: {
  selectedPrefix: string;
  addressSource: 'inbound' | 'outbound';
  address: string;
  newAddress: string;
  routingConfig: RoutingConfig | null;
}): string {
  if (addressSource !== 'outbound' || !selectedPrefix || !routingConfig) return selectedPrefix;
  const here = offeredChannelPrefixes(routingConfig, addressSource, address);
  const there = offeredChannelPrefixes(routingConfig, addressSource, newAddress);
  // The prefix as chosen, where the new address offers it: an address with a
  // hostname of its own offers both forms, so moving between two of them must
  // leave an `/outbound` path alone rather than rewrite it to the plain form.
  if (there.some(c => c.prefix === selectedPrefix)) return selectedPrefix;
  const channel = here.find(c => c.prefix === selectedPrefix);
  if (!channel) return selectedPrefix;
  const sameChannel = (id: string) => id.replace(/^outbound-/, '');
  const moved = there.find(c => sameChannel(c.id) === sameChannel(channel.id));
  return moved ? moved.prefix : selectedPrefix;
}

function HostPortOptions({
  routingConfig,
  availableAddresses,
  meaningfulAddresses,
  sharedOutboundAddresses,
}: {
  routingConfig: RoutingConfig | null;
  availableAddresses: string[];
  meaningfulAddresses: string[];
  sharedOutboundAddresses: Set<string>;
}) {
  if (!routingConfig) return <option value="">Loading...</option>;
  if (availableAddresses.length === 0) return <option value="">No addresses available</option>;
  return (
    <>
      <option value="">-- Select listen address --</option>
      {meaningfulAddresses.map(addr => {
        const shared = sharedOutboundAddresses.has(addr);
        return (
          <option key={addr} value={addr}>
            {shared ? `⚠ ${addr} (also on inbound)` : addr}
          </option>
        );
      })}
    </>
  );
}

/**
 * Shared address + prefix + custom-path editor used by Access Points
 * and Transit Points.
 *
 * Persists `route_prefix` + `route_suffix` alongside the composed wire
 * field so the inputs round-trip a saved surface without re-deriving
 * the split (which can drift when the prefix list changes upstream).
 *
 * Auto-seeds a two-word random custom path on first mount when the
 * node has no prior config — matches the AP behaviour callers expect. A
 * Transit Point that already has a listen address but no path is left
 * unset, since it answers at its derived route.
 */
const RouteListenerSection: React.FC<RouteListenerSectionProps> = ({
  config,
  updateField,
  updateFields,
  addressSource,
  routeFieldName,
  bannerLabel,
  bannerHelp,
  bannerTestId,
  bannerFooter,
  replaceCommit,
  hasAttemptedSave,
}) => {
  const [routingConfig, setRoutingConfig] = useState<RoutingConfig | null>(null);
  const inVariant = !!useOptionalSurfaceMeta()?.activeVariantAlias;

  useEffect(() => {
    if (routingConfig) return;
    let alive = true;
    fetchRoutingConfig().then(data => {
      if (alive && data) setRoutingConfig(data);
    });
    return () => {
      alive = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const availableAddresses: string[] = useMemo(() => {
    if (!routingConfig) return [];
    return addressSource === 'inbound'
      ? routingConfig.available_listen_addresses
      : (routingConfig.available_outbound_listen_addresses ?? []);
  }, [routingConfig, addressSource]);

  // Addresses after stripping localhost entries. If that leaves nothing,
  // fall back to the full list so a localhost-only setup still works.
  const meaningfulAddresses: string[] = useMemo(
    () => meaningfulListenerAddresses(availableAddresses),
    [availableAddresses]
  );

  const selectedHostPort: string = config.listen_address || '';

  // Determine once (when routingConfig first loads) whether to show the
  // Listen Address picker. The decision is locked for the session — once
  // the picker is visible it must stay visible so the user can complete
  // their selection without it vanishing mid-edit.
  const pickerVisibleRef = React.useRef<boolean | null>(null);
  if (routingConfig !== null && pickerVisibleRef.current === null) {
    pickerVisibleRef.current = !shouldHideListenerPicker(meaningfulAddresses, selectedHostPort);
  }
  const hideListenerPicker = pickerVisibleRef.current === true ? false : true;

  // Outbound addresses that are also reachable on an inbound listener (shared domain).
  // Used to label those addresses in the dropdown and to extend the channel-prefix list
  // with /outbound/ options when one is selected.
  const sharedOutboundAddresses: Set<string> = useMemo(
    () =>
      routingConfig && addressSource === 'outbound'
        ? computeSharedOutboundAddresses(routingConfig)
        : new Set(),
    [routingConfig, addressSource]
  );

  const isSharedDomain = selectedHostPort ? sharedOutboundAddresses.has(selectedHostPort) : false;

  // The one implementation of which prefixes are on offer here, shared with the save
  // gate (`listenPathProblem`), so the picker cannot offer a path the gateway refuses.
  const channelPrefixes = useMemo(
    () =>
      routingConfig ? offeredChannelPrefixes(routingConfig, addressSource, selectedHostPort) : [],
    [routingConfig, addressSource, selectedHostPort]
  );

  const composedRoute: string = config[routeFieldName] || '';

  const { selectedPrefix, customPath } = useMemo(() => {
    // A persisted prefix is trusted only while the selector offers it: one it does
    // not offer cannot be shown as selected, so a stale value (an inbound /agents on
    // a Transit Point whose path starts /outbound/) falls through and both fields are
    // re-derived from the route itself.
    const offersPersistedPrefix =
      !config.route_prefix || channelPrefixes.some(p => p.prefix === config.route_prefix);
    if (offersPersistedPrefix && (config.route_prefix || config.route_suffix !== undefined)) {
      return {
        selectedPrefix: config.route_prefix || '',
        customPath: config.route_suffix || '',
      };
    }
    if (!composedRoute || !routingConfig) {
      return { selectedPrefix: '', customPath: '' };
    }
    const match = channelPrefixes.find(
      p => composedRoute === p.prefix || composedRoute.startsWith(p.prefix + '/')
    );
    if (!match) return { selectedPrefix: '', customPath: composedRoute };
    const suffix = composedRoute.substring(match.prefix.length);
    return {
      selectedPrefix: match.prefix,
      customPath: suffix.startsWith('/') ? suffix.substring(1) : suffix,
    };
  }, [config.route_prefix, config.route_suffix, composedRoute, routingConfig, channelPrefixes]);

  // First-time seed: drop a two-word default + first available address +
  // first prefix into a brand-new node. Subsequent mounts (undo / redo,
  // restored surface) skip seeding because at least one of the route
  // fields is already populated.
  const seededRef = React.useRef(false);
  useEffect(() => {
    if (seededRef.current) return;
    if (!routingConfig) return;

    if (composedRoute || config.route_suffix) {
      seededRef.current = true;
      // Backfill missing pieces if a prior partial seed left them blank.
      const patch: Record<string, any> = {};
      if (!config.listen_address && availableAddresses[0]) {
        patch.listen_address = meaningfulAddresses[0] ?? availableAddresses[0];
      }
      // Matched against the prefixes offered for the address this node will hold,
      // which the memo above cannot give while that address is still being written.
      const seedPrefixes = routingConfig
        ? offeredChannelPrefixes(
            routingConfig,
            addressSource,
            patch.listen_address ?? config.listen_address ?? ''
          )
        : [];
      if (!config.route_prefix && seedPrefixes[0]) {
        const matched = seedPrefixes.find(
          p => composedRoute === p.prefix || composedRoute.startsWith(p.prefix + '/')
        );
        // Only a prefix the route starts with is persisted; a route under none of them
        // leaves the field unset, so the selector shows it unresolved.
        if (matched) {
          const derivedSuffix = composedRoute.substring(matched.prefix.length);
          const suffix = config.route_suffix || derivedSuffix || '';
          const path = suffix ? (suffix.startsWith('/') ? suffix : `/${suffix}`) : '';
          patch.route_prefix = matched.prefix;
          if (suffix) {
            patch.route_suffix = suffix.startsWith('/') ? suffix.substring(1) : suffix;
          }
          if (path) patch[routeFieldName] = `${matched.prefix}${path}`;
        }
      }
      if (Object.keys(patch).length > 0) updateFields(patch);
      return;
    }

    seededRef.current = true;
    // A Transit Point that holds a listener but no Listen Path is not new: its path was
    // cleared, or never set, and it answers at the route the gateway derives from its
    // alias. Seeding would replace that route with a random one, and the listener with
    // the first on offer. Only a node with no address yet is a new one: a stored point
    // that inherits `transit.outbound_listen_address` is hydrated with that address.
    if (routeFieldName === 'listen_path' && config.listen_address) return;
    const suffix = generateRandomPath();
    const path = suffix.startsWith('/') ? suffix : `/${suffix}`;
    const listen = meaningfulAddresses[0] ?? availableAddresses[0] ?? '';
    // Offered for the address seeded in this same update, not for the empty one the
    // node still holds: on a shared-hostname address that is the /outbound form, and
    // a plain prefix there would be refused by the save as soon as it rendered.
    const prefix = routingConfig
      ? (offeredChannelPrefixes(routingConfig, addressSource, listen)[0]?.prefix ?? '')
      : '';
    updateFields({
      listen_address: listen,
      route_prefix: prefix,
      route_suffix: suffix,
      [routeFieldName]: prefix && path ? `${prefix}${path}` : '',
    });
    replaceCommit?.();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [routingConfig]);

  const writeRouteParts = (prefix: string, suffix: string) => {
    const trimmed = suffix.trim();
    const path = trimmed ? (trimmed.startsWith('/') ? trimmed : `/${trimmed}`) : '';
    const composed = prefix && path ? `${prefix}${path}` : '';
    // Emptying a Transit Point's path clears its Listen Path: that is how the dashboard
    // asks for the derived route, and both refusals tell the operator to do it. An
    // Access Point has no derived route, so emptying its path keeps the route it holds
    // until a new one is composed. What must not clear a stored route either is the
    // other half of the pair going missing, which is what a prefix the picker cannot
    // place looks like while a path is typed under it; the Transit Point's
    // `incompleteReason` blocks the save on that.
    const clearsRoute = routeFieldName === 'listen_path' && !trimmed;
    const fields: Record<string, any> = { route_prefix: prefix, route_suffix: suffix };
    if (composed || !composedRoute || clearsRoute) fields[routeFieldName] = composed;
    // A Transit Point whose path is emptied has no Listen Path at all, so the prefix goes
    // too: one left behind would mark the empty pair invalid after a save attempt. Only
    // the emptying itself does this: picking a prefix while the path is still empty
    // keeps the prefix, so the operator may choose it before typing the path.
    if (clearsRoute && customPath.trim()) {
      fields.route_prefix = '';
    }
    updateFields(fields);
  };

  const pathError = useMemo(() => validatePath(customPath), [customPath]);

  // Both fields are required, and a node whose route the editor cannot place under an
  // offered prefix renders blank, which is indistinguishable from one nobody filled in.
  // Gated on hasAttemptedSave like the existing path error,
  // so a new node is not red before it has been touched.
  const prefixMissing = !selectedPrefix;
  const pathMissing = !customPath.trim();
  // A Transit Point with no Listen Path at all is not missing one: it answers at the
  // route the gateway derives from its alias, and clearing both fields is how the
  // dashboard goes back to that. So the pair is required only once something is set,
  // which is also where `listenPathProblem` blocks the save. An Access Point has no
  // such fallback, and its own `incompleteReason` blocks an empty route.
  const routeOptional = routeFieldName === 'listen_path';
  const routeUnset = !composedRoute && prefixMissing && pathMissing;
  const showErrors = !!hasAttemptedSave && !(routeOptional && routeUnset);

  const fullRouteDisplay = useMemo(() => {
    if (!selectedHostPort || !selectedPrefix) return '';
    const suffix = customPath.startsWith('/') ? customPath : `/${customPath}`;
    return `${selectedHostPort}${selectedPrefix}${suffix}`;
  }, [selectedHostPort, selectedPrefix, customPath]);

  const handleHostPortChange = (newAddr: string) => {
    const newPrefix = translatePrefixForNewAddress({
      selectedPrefix,
      addressSource,
      address: selectedHostPort,
      newAddress: newAddr,
      routingConfig,
    });
    if (newPrefix === selectedPrefix) {
      updateField('listen_address', newAddr);
      return;
    }
    const path = buildRoutePath(customPath);
    updateFields({
      listen_address: newAddr,
      route_prefix: newPrefix,
      [routeFieldName]: newPrefix && path ? `${newPrefix}${path}` : newPrefix,
    });
  };

  // This section renders for two different directions with two different
  // audiences: an Access Point's address is what *other agents* call in on
  // (inbound); a Transit Point's is what *your own Managed Agent* calls out
  // through to start an outbound request — never something other agents
  // reach this surface at. Keep the copy specific to which one this is.
  const isOutboundListener = addressSource === 'outbound';
  const routingIntro = isOutboundListener ? (
    <>
      This is the network address and path your Managed Agent calls to start an outbound request
      through this Transit Point, not an address other agents use to reach this surface. The gateway
      auto-fills a random path so you can save immediately, but you can change it to something
      memorable if you need to reference it directly.
    </>
  ) : (
    <>
      This URL is how other agents connect to this surface. A unique path is generated automatically
      so you can save and start using the surface immediately. Before sharing it, you can customise
      the path to make it easier to recognise and manage.
    </>
  );
  const listenAddressHelp = isOutboundListener ? (
    <>
      <p>
        Choose which address the gateway should listen on for this Transit Point. Your Managed Agent
        calls this address to start an outbound request; it's not an address other agents use to
        reach this surface.
      </p>
      <p>
        Most setups only have one address, so this gets filled in automatically. If there are
        several (e.g. public vs. internal), pick the one your Managed Agent's configuration actually
        points at.
      </p>
    </>
  ) : (
    <>
      <p>
        Choose which address the gateway should listen on for incoming calls to this agent, the
        "front door" this agent answers at.
      </p>
      <p>
        Most setups only have one address, so this gets filled in automatically. If there are
        several (e.g. public vs. internal), pick the one your callers will actually connect to.
      </p>
    </>
  );

  return (
    <>
      <RouteListenerBanner
        label={bannerLabel}
        help={bannerHelp}
        testId={bannerTestId}
        url={fullRouteDisplay}
        warning={pathError ?? undefined}
        footer={bannerFooter}
      />

      <div className="config-section">
        <label>Routing</label>
        <InfoBanner className="mb-2" title="How routing works" summary={routingIntro} />
        {!hideListenerPicker && addressSource === 'outbound' && isSharedDomain && (
          <InfoBanner
            className="mb-2"
            collapsible={false}
            summary={
              <>
                This address is shared with <strong>Access Point</strong> routing - the{' '}
                <code>{OUTBOUND}/…</code> path prefix ensures correct routing for{' '}
                <strong>Transit Point</strong>.
              </>
            }
          />
        )}
        {!hideListenerPicker && (
          <Form.Group className="mb-2">
            <div className="d-flex align-items-center gap-1 mb-1">
              <Form.Label className="small text-muted mb-0">
                Listen Address (Host:Port) <span className="text-danger">*</span>
              </Form.Label>
              <FieldHelp
                testId="field-help-route-listener-section-listen-address"
                ariaLabel="About Listen Address"
              >
                {listenAddressHelp}
              </FieldHelp>
            </div>
            <Form.Select
              size="sm"
              value={selectedHostPort}
              onChange={e => handleHostPortChange(e.target.value)}
              disabled={!routingConfig || availableAddresses.length === 0}
            >
              <HostPortOptions
                routingConfig={routingConfig}
                availableAddresses={availableAddresses}
                meaningfulAddresses={meaningfulAddresses}
                sharedOutboundAddresses={sharedOutboundAddresses}
              />
            </Form.Select>
          </Form.Group>
        )}
        <label className="mt-2">Listen Path</label>
        <Form.Group className="mb-2">
          <div className="d-flex align-items-center gap-1 mb-1">
            <Form.Label className="small text-muted mb-0">
              Surface Prefix <span className="text-danger">*</span>
            </Form.Label>
            <FieldHelp
              testId="field-help-route-listener-section-surface-prefix"
              ariaLabel="About Surface Prefix"
            >
              <p>
                Pick the base part of this agent's web address, before your own custom path, like
                choosing which shared folder on the gateway your agent's URL lives under.
              </p>
              <p>
                This groups the route under one of the gateway's shared entry paths; pick the one
                your network/firewall setup already routes to this gateway.
              </p>
              <p>This list comes from this gateway's own deployment configuration.</p>
            </FieldHelp>
          </div>
          <Form.Select
            size="sm"
            value={selectedPrefix}
            onChange={e => writeRouteParts(e.target.value, customPath)}
            disabled={!routingConfig || channelPrefixes.length === 0}
            isInvalid={showErrors && prefixMissing}
          >
            {!routingConfig ? (
              <option value="">Loading...</option>
            ) : channelPrefixes.length === 0 ? (
              <option value="">No prefixes available</option>
            ) : (
              <>
                <option value="">-- Select prefix --</option>
                {channelPrefixes.map(item => (
                  <option key={item.id} value={item.prefix}>
                    {item.name}
                  </option>
                ))}
              </>
            )}
          </Form.Select>
          {showErrors && prefixMissing && (
            <Form.Control.Feedback type="invalid" style={{ fontSize: '10px' }}>
              Pick a surface prefix.
              {!!composedRoute && (
                <>
                  {' '}
                  This node is stored as <code>{composedRoute}</code>, which is under none of them.
                </>
              )}
            </Form.Control.Feedback>
          )}
        </Form.Group>
        <Form.Group className="mb-2">
          <div className="d-flex align-items-center gap-1 mb-1">
            <Form.Label className="small text-muted mb-0">
              Custom Path <span className="text-danger">*</span>
            </Form.Label>
            <FieldHelp
              testId="field-help-route-listener-section-custom-path"
              ariaLabel="About Custom Path"
            >
              This is the last part of your agent's web address, the bit that makes it unique (e.g.{' '}
              <code>my-agent/v1</code>). Keep it short and avoid <code>..</code>.
            </FieldHelp>
          </div>
          <Form.Control
            size="sm"
            type="text"
            placeholder="my-agent/v1"
            value={customPath.startsWith('/') ? customPath.substring(1) : customPath}
            isInvalid={showErrors && (pathMissing || !!pathError)}
            onChange={e => writeRouteParts(selectedPrefix, e.target.value)}
          />
          {showErrors && (pathMissing || pathError) && (
            <Form.Control.Feedback type="invalid" style={{ fontSize: '10px' }}>
              {pathError ?? 'Enter a path.'}
            </Form.Control.Feedback>
          )}
          <Form.Text className="text-muted d-block" style={{ fontSize: '10px' }}>
            Once saved, this becomes a real URL other systems call. Avoid changing it later without
            telling anyone who already points at it.
          </Form.Text>
          {inVariant && routeFieldName === 'listen_path' && (
            <Form.Text
              className="text-muted d-block"
              style={{ fontSize: '10px' }}
              data-testid="route-listener-variant-path-note"
            >
              In a variant this route is built from the base Transit Point&apos;s Listen Path.
              Clearing it here does not remove the route; clear it on the base Transit Point.
            </Form.Text>
          )}
        </Form.Group>
      </div>
    </>
  );
};

export default RouteListenerSection;

export interface RouteListenerBannerProps {
  /** Heading text shown in bold before the URL. */
  label: string;
  /** Tooltip explaining the URL, shown behind a help icon beside the heading. */
  help?: React.ReactNode;
  /** `data-testid` of the banner; its copy button gets `<testId>-copy-button`. */
  testId: string;
  /** Composed URL to display. Empty string renders the placeholder hint. */
  url: string;
  /** When set, the banner switches to warning style and shows this message instead of the URL. */
  warning?: string;
  /** Placeholder text when `url` is empty and there's no warning. */
  placeholder?: string;
  /** Rendered directly under the banner, such as a status about the URL. */
  footer?: React.ReactNode;
}

/**
 * Read-only banner used by `RouteListenerSection` and by the canvas
 * Entry point URL widget, with a copy-to-clipboard button once a URL
 * is composed.
 */
export const RouteListenerBanner: React.FC<RouteListenerBannerProps> = ({
  label,
  help,
  testId,
  url,
  warning,
  placeholder = '(select address and prefix)',
  footer,
}) => {
  const hasUrl = !!url && !warning;
  const display = warning ? warning : url || placeholder;
  const banner = (
    <div
      className={`alert ${warning ? 'alert-warning' : 'alert-success'} route-listener-banner ${
        footer ? 'mb-1' : 'mb-3'
      }`}
      style={{ fontSize: '13px' }}
      data-testid={testId}
    >
      <i className="fas fa-info-circle me-2 route-listener-banner__icon"></i>
      <strong className="route-listener-banner__label">{label}:</strong>
      {help && (
        <span className="route-listener-banner__help ms-1">
          <FieldHelp testId={`${testId}-help`} ariaLabel={`About ${label}`}>
            {help}
          </FieldHelp>
        </span>
      )}{' '}
      <span className="route-listener-banner__url" title={hasUrl ? url : undefined}>
        {display}
      </span>
      {hasUrl && (
        <CopyButton
          text={url}
          title="Copy to clipboard"
          aria-label={`Copy ${label}`}
          className="route-listener-banner__copy text-reset"
          data-testid={`${testId}-copy-button`}
          onCopyError={() =>
            showToast('error', `Could not copy the ${label}: select it and copy it by hand.`)
          }
        />
      )}
    </div>
  );
  if (!footer) return banner;
  return (
    <>
      {banner}
      {footer}
    </>
  );
};
