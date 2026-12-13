import React from 'react';
import { TRUST_RECORDER_ENTRIES_MAX, type TrustRecorderEntry } from './definition';

const PREVIEW_MAX = 5;

/** A sidebar's count of a recorder's registries and a line for each of the first five. */
const TrustRecorderEntriesSummary: React.FC<{ entries: readonly TrustRecorderEntry[] }> = ({
  entries,
}) => {
  const shown = entries.slice(0, PREVIEW_MAX);
  const remaining = entries.length - shown.length;
  return (
    <>
      <div className="d-flex flex-wrap align-items-center gap-1 mb-2">
        <span
          className={`badge ${entries.length > 0 ? 'text-bg-primary' : 'text-bg-secondary'}`}
          style={{ fontSize: '10px' }}
        >
          {entries.length}/{TRUST_RECORDER_ENTRIES_MAX} registries
        </span>
      </div>
      <ul className="list-unstyled mb-2" style={{ fontSize: '11px' }}>
        {shown.map((e, idx) => {
          const triples = e.include_owned_agent ? 'ownedAgent' : '';
          const custom =
            e.custom_resources.length > 0 ? ` · +${e.custom_resources.length} custom` : '';
          return (
            <li
              key={`${e.trust_registry_id || 'na'}-${idx}`}
              className="text-muted"
              style={{
                overflow: 'hidden',
                textOverflow: 'ellipsis',
                whiteSpace: 'nowrap',
              }}
            >
              Entry {idx + 1} · {e.trust_registry_id || 'no registry'}
              {triples ? ` · ${triples}` : ''}
              {custom}
            </li>
          );
        })}
        {remaining > 0 && (
          <li className="text-muted fst-italic pt-1" style={{ fontSize: '11px' }}>
            +{remaining} more
          </li>
        )}
      </ul>
    </>
  );
};

export default TrustRecorderEntriesSummary;
