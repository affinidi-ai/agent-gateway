import React, { useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useLimitGuard } from '../hooks/useLimitGuard';
import { AgentSurface, apiClient } from '../api';
import { AppButton } from '../components/shared/AppButton';
import { Badge } from '../components/shared/Badge';
import { EmptyState } from '../components/shared/EmptyState';
import SearchInput from '../components/shared/SearchInput';
import {
  knownProtocolMeta,
  ProtocolBadge,
  SURFACE_PROTOCOLS,
} from '../components/shared/ProtocolBadge';
import SurfaceStateBadge from '../components/surface-builder/SurfaceStateBadge';
import {
  KEPT_IN_THIS_BROWSER,
  type SurfaceState,
  surfaceState,
  unsavedChangesText,
} from '../components/surface-builder/surfaceState';
import { DOCS_URL } from '../config/docs';
import { useDraftOwner } from '../context/DraftOwnerContext';
import { usePermissions } from '../context/PermissionsContext';
import { useApp } from '../context/AppContext';
import { listDrafts, newDraftProtocol, type SurfaceDraft } from '../utils/surfaceDrafts';
import { timeAgo } from '../utils/stringUtils';

/**
 * Surfaces list page.
 *
 * Single combined table across all protocols. Each row leads with a
 * Protocol badge column so operators can scan the inventory without
 * the page splitting into per-protocol cards. The clock icon in the
 * card header toggles a "active in last 5 minutes" filter that
 * applies across the whole list. Delete is performed from inside the
 * editor, not from the list.
 */
/** Session key holding the list filters so they survive navigating into a
 * surface and back (both browser back and the in-app back button, which
 * remount this page). */
const FILTERS_KEY = 'surfaces-list-filters';

function readSavedFilters(): { searchTerm: string; recentOnly: boolean } {
  try {
    const raw = sessionStorage.getItem(FILTERS_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      return {
        searchTerm: typeof parsed.searchTerm === 'string' ? parsed.searchTerm : '',
        recentOnly: parsed.recentOnly === true,
      };
    }
  } catch {
    // Storage unavailable or corrupt — fall back to defaults.
  }
  return { searchTerm: '', recentOnly: false };
}

const SurfacesPage: React.FC = () => {
  const navigate = useNavigate();
  const { hasPermission } = usePermissions();
  const canEdit = hasPermission('surfaces.edit');
  const { getCurrentStats } = useApp();
  const draftOwner = useDraftOwner();
  const drafts = useMemo(() => (draftOwner === null ? [] : listDrafts(draftOwner)), [draftOwner]);
  const changeCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const draft of drafts) {
      if (draft.savedFingerprint !== null && draft.changeCount > 0) {
        counts.set(draft.surfaceId, draft.changeCount);
      }
    }
    return counts;
  }, [drafts]);
  // Continuing a never-saved surface needs `surfaces.edit`, so only editors see their rows.
  const neverSaved = useMemo(
    () => (canEdit ? drafts.filter(draft => draft.savedFingerprint === null) : []),
    [canEdit, drafts]
  );

  const [surfaces, setSurfaces] = useState<AgentSurface[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [searchTerm, setSearchTerm] = useState(() => readSavedFilters().searchTerm);
  const [recentOnly, setRecentOnly] = useState(() => readSavedFilters().recentOnly);

  useEffect(() => {
    try {
      sessionStorage.setItem(FILTERS_KEY, JSON.stringify({ searchTerm, recentOnly }));
    } catch {
      // Storage unavailable — filters just won't persist.
    }
  }, [searchTerm, recentOnly]);

  const loadSurfaces = async () => {
    try {
      setLoading(true);
      setError(null);
      const data = await apiClient.listSurfaces();
      setSurfaces(data);
    } catch (err: any) {
      setError(err.message || 'Failed to load surfaces');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadSurfaces();
  }, []);

  // The backend `AgentSurface` payload does not carry `last_activity`;
  // that value lives in the runtime `channel_stats` metrics keyed by
  // `channel_config_id` (= `surface_id`). Merge it in here so the
  // "Last used" column and the "recent activity" filter actually work.
  const stats = getCurrentStats();
  const lastActivityBySurface = useMemo(() => {
    const map: Record<string, string | null> = {};
    for (const cs of stats?.metrics?.channel_stats ?? []) {
      if (cs.last_activity) map[cs.channel_config_id] = cs.last_activity;
    }
    return map;
  }, [stats]);

  const enrichedSurfaces = useMemo(
    () =>
      surfaces.map(s => ({
        ...s,
        last_activity: s.last_activity ?? lastActivityBySurface[s.surface_id] ?? null,
      })),
    [surfaces, lastActivityBySurface]
  );

  const searched = useMemo(() => {
    if (!searchTerm.trim()) return enrichedSurfaces;
    const term = searchTerm.toLowerCase();
    // Mirrors the channels page intent: match ANY string-valued field on the
    // surface — top-level (name/description/surface_id/tags), access point
    // (listen_address/route/protocol), target (endpoint/auth ids), and every
    // transit point (name/alias/target_endpoint/protocol/listen_path/...).
    // The canvas blob is excluded because it stores layout metadata, not
    // anything an operator would search for.
    return enrichedSurfaces.filter(s => {
      const { canvas: _canvas, ...searchable } = s;
      try {
        return JSON.stringify(searchable).toLowerCase().includes(term);
      } catch {
        return false;
      }
    });
  }, [enrichedSurfaces, searchTerm]);

  const visible = useMemo(() => {
    if (!recentOnly) return searched;
    const fiveMinutesAgo = new Date(Date.now() - 5 * 60 * 1000);
    return searched.filter(s => !!s.last_activity && new Date(s.last_activity) >= fiveMinutesAgo);
  }, [searched, recentOnly]);

  // A never-saved surface has never been used, and only its name can be searched.
  const visibleNeverSaved = useMemo(() => {
    if (recentOnly) return [];
    const term = searchTerm.trim().toLowerCase();
    return term ? neverSaved.filter(d => d.name.toLowerCase().includes(term)) : neverSaved;
  }, [neverSaved, searchTerm, recentOnly]);

  if (loading) {
    return (
      <div
        style={{
          display: 'flex',
          justifyContent: 'center',
          alignItems: 'center',
          minHeight: '60vh',
        }}
      >
        <div className="spinner-border text-primary" role="status" />
      </div>
    );
  }

  return (
    <div className="container-fluid" data-testid="page-surfaces">
      <div className="d-sm-flex align-items-center justify-content-between mb-4">
        <div className="d-flex align-items-center">
          <SearchInput
            data-testid="surfaces-search-input"
            value={searchTerm}
            onChange={setSearchTerm}
            placeholder="Filter Surfaces..."
            wrapperStyle={{ marginRight: '0.5rem' }}
          />
          {searchTerm.trim() && (
            <div className="d-flex align-items-center ms-2" style={{ gap: '0.35rem' }}>
              {SURFACE_PROTOCOLS.map(p => {
                const count = searched.filter(s => s.access_point.protocol === p.key).length;
                if (count === 0) return null;
                return (
                  <Badge
                    key={p.key}
                    value={count}
                    prefix={p.label}
                    tone={
                      p.badgeClass === 'text-bg-primary'
                        ? 'primary'
                        : p.badgeClass === 'text-bg-warning'
                          ? 'warning'
                          : p.badgeClass === 'text-bg-success'
                            ? 'success'
                            : 'info'
                    }
                    size="sm"
                    ariaLabel={`${count} ${p.label} surfaces matching search`}
                  />
                );
              })}
            </div>
          )}
        </div>
      </div>

      {error && (
        <div className="alert alert-danger" role="alert">
          <i className="fas fa-exclamation-circle me-2" />
          {error}
          <AppButton variant="outline-danger" size="sm" className="ms-3" onClick={loadSurfaces}>
            Retry
          </AppButton>
        </div>
      )}

      <SurfaceList
        allSurfaces={surfaces}
        visibleSurfaces={visible}
        hasNeverSaved={neverSaved.length > 0}
        visibleNeverSaved={visibleNeverSaved}
        changeCounts={changeCounts}
        searchTerm={searchTerm}
        recentOnly={recentOnly}
        onToggleRecent={() => setRecentOnly(prev => !prev)}
        onOpen={s => navigate(`/surfaces/${encodeURIComponent(s.surface_id)}`)}
        onOpenDraft={d => navigate(`/surfaces/new?draft=${encodeURIComponent(d.surfaceId)}`)}
        canEdit={canEdit}
        onAddSurface={() => navigate('/surfaces/new')}
      />
    </div>
  );
};

/** The Status column: the saved state, then what this browser keeps for the surface, if anything. */
const StatusCell: React.FC<{ id: string; state: SurfaceState; note: string | null }> = ({
  id,
  state,
  note,
}) => (
  <div className="d-flex flex-wrap align-items-center small" style={{ gap: '0.35rem' }}>
    <SurfaceStateBadge state={state} data-testid={`surfaces-state-${id}`} />
    {note && (
      <span className="text-muted" data-testid={`surfaces-note-${id}`}>
        · {note}
      </span>
    )}
  </div>
);

interface SurfaceListProps {
  allSurfaces: AgentSurface[];
  visibleSurfaces: AgentSurface[];
  /** The user keeps a never-saved surface, even if the filters hide it. */
  hasNeverSaved: boolean;
  visibleNeverSaved: SurfaceDraft[];
  /** Unsaved changes kept in this browser, by surface id. */
  changeCounts: Map<string, number>;
  searchTerm: string;
  recentOnly: boolean;
  onToggleRecent: () => void;
  onOpen: (s: AgentSurface) => void;
  onOpenDraft: (d: SurfaceDraft) => void;
  canEdit: boolean;
  onAddSurface: () => void;
}

/** Rows open on click, and on Enter while the row itself has the focus. */
const rowOpener = (open: () => void) => ({
  tabIndex: 0,
  onClick: open,
  onKeyDown: (e: React.KeyboardEvent<HTMLTableRowElement>) => {
    if (e.key === 'Enter' && e.target === e.currentTarget) open();
  },
});

const SurfaceList: React.FC<SurfaceListProps> = ({
  allSurfaces,
  visibleSurfaces,
  hasNeverSaved,
  visibleNeverSaved,
  changeCounts,
  searchTerm,
  recentOnly,
  onToggleRecent,
  onOpen,
  onOpenDraft,
  canEdit,
  onAddSurface,
}) => {
  const { guard, balloonNode } = useLimitGuard();
  return (
    <div className="card shadow mb-4">
      <div className="card-header py-3">
        <h6 className="m-0 font-weight-bold text-primary d-flex justify-content-between align-items-center">
          <span>
            <i className="fas fa-layer-group me-2" />
            Agent Surfaces
          </span>
          <span className="d-flex align-items-center" style={{ gap: '1.75rem' }}>
            <i
              className={`fas fa-clock ${recentOnly ? 'text-primary' : 'text-muted'}`}
              style={{ cursor: 'pointer', fontSize: '1.2rem' }}
              onClick={onToggleRecent}
              data-testid="surfaces-recent-toggle"
              title={recentOnly ? 'Show all surfaces' : 'Show only surfaces active last 5 minutes'}
            ></i>
            {canEdit && (
              <>
                <AppButton
                  data-testid="surfaces-add-button"
                  variant="primary"
                  size="md"
                  className="shadow-sm"
                  onClick={e => guard('surfaces.agent', onAddSurface, e)}
                  iconStart={<i className="fas fa-plus fa-sm me-1" aria-hidden="true" />}
                >
                  Add Surface
                </AppButton>
                {balloonNode}
              </>
            )}
          </span>
        </h6>
      </div>
      <div className="card-body">
        {allSurfaces.length === 0 && !hasNeverSaved ? (
          <EmptyState
            icon="fa-layer-group"
            title="Create your first Agent Surface"
            body="Agent Surfaces are the core routing unit of the gateway. Create one to define how requests are authenticated, policy-checked, and forwarded to your agent."
            docsHref={DOCS_URL.createFirstSurface}
          />
        ) : visibleSurfaces.length === 0 && visibleNeverSaved.length === 0 ? (
          <div className="text-center text-muted py-5">
            <i className={`fas ${recentOnly ? 'fa-clock' : 'fa-search'} fa-3x mb-3`} />
            <p>
              {recentOnly
                ? 'No surfaces were active in the last 5 minutes.'
                : 'No surfaces match your search.'}
            </p>
          </div>
        ) : (
          <div className="table-responsive">
            <table className="table table-hover table-sm">
              <thead>
                <tr>
                  <th style={{ width: '14%' }}>Status</th>
                  <th style={{ width: '6%' }}>Protocol</th>
                  <th style={{ width: '22%' }}>Surface</th>
                  <th style={{ width: '17%' }}>Access Point</th>
                  <th style={{ width: '21%' }}>Managed Agent</th>
                  <th className="text-nowrap" style={{ width: '8%' }}>
                    Transit Points
                  </th>
                  <th style={{ width: '12%' }}>Last used</th>
                </tr>
              </thead>
              <tbody>
                {visibleNeverSaved.map(draft => {
                  const protocol = newDraftProtocol(draft);
                  return (
                    <tr
                      key={`draft-${draft.surfaceId}`}
                      data-testid={`surfaces-draft-row-${draft.surfaceId}`}
                      style={{ cursor: 'pointer' }}
                      {...rowOpener(() => onOpenDraft(draft))}
                    >
                      <td>
                        <StatusCell
                          id={draft.surfaceId}
                          state="Draft"
                          note={KEPT_IN_THIS_BROWSER}
                        />
                      </td>
                      <td>
                        {protocol && knownProtocolMeta(protocol) && (
                          <ProtocolBadge protocol={protocol} />
                        )}
                      </td>
                      <td>
                        <strong>{draft.name}</strong>
                      </td>
                      <td />
                      <td />
                      <td />
                      <td />
                    </tr>
                  );
                })}
                {visibleSurfaces.map(surface => {
                  const isInactive = surface.status !== 'active';
                  const changeCount = changeCounts.get(surface.surface_id);
                  return (
                    <tr
                      key={surface.surface_id}
                      data-testid={`surfaces-row-${surface.surface_id}`}
                      style={{ cursor: 'pointer', opacity: isInactive ? 0.55 : undefined }}
                      {...rowOpener(() => onOpen(surface))}
                    >
                      <td>
                        <StatusCell
                          id={surface.surface_id}
                          state={surfaceState(surface)}
                          note={changeCount ? unsavedChangesText(changeCount) : null}
                        />
                      </td>
                      <td>
                        <ProtocolBadge protocol={surface.access_point.protocol} />
                      </td>
                      <td>
                        <div>
                          <strong>{surface.name}</strong>
                          {isInactive && surface.status !== 'disabled' && (
                            <span
                              className="badge text-bg-warning ms-2"
                              title={`Surface status: ${surface.status} — none of its routes are registered`}
                            >
                              <i className="fas fa-ban me-1" />
                              {surface.status}
                            </span>
                          )}
                        </div>
                        {surface.description && (
                          <div style={{ fontSize: '0.8rem' }}>
                            <i>{surface.description}</i>
                          </div>
                        )}
                        {surface.tags && surface.tags.length > 0 && (
                          <div className="mt-1">
                            {surface.tags.map(tag => {
                              const isOnboarding = tag === 'system:onboarding';
                              return (
                                <span
                                  key={tag}
                                  className={`badge text-wrap text-break me-1 ${isOnboarding ? 'text-bg-warning' : 'text-bg-secondary'}`}
                                  style={{ fontSize: '0.65rem' }}
                                  title={
                                    isOnboarding
                                      ? 'Onboarding capture surface — proxy returns a placeholder response'
                                      : undefined
                                  }
                                >
                                  {isOnboarding && <i className="fas fa-user-plus me-1" />}
                                  {tag}
                                </span>
                              );
                            })}
                          </div>
                        )}
                      </td>
                      <td>
                        <code className="small">{surface.access_point.route}</code>
                      </td>
                      <td>
                        <code className="small">
                          {surface.target.endpoint.length > 40
                            ? surface.target.endpoint.substring(0, 40) + '…'
                            : surface.target.endpoint}
                        </code>
                      </td>
                      <td>
                        {surface.transit?.points?.length ? (
                          <span className="badge text-bg-primary">
                            {surface.transit.points.length}
                          </span>
                        ) : (
                          <span className="badge badge-none">None</span>
                        )}
                      </td>
                      <td>
                        <div style={{ fontSize: '0.8rem' }}>
                          {surface.last_activity ? (
                            timeAgo(surface.last_activity)
                          ) : (
                            <span className="text-muted"></span>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};

export default SurfacesPage;
