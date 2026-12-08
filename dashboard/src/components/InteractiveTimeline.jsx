import React, { useMemo, useState } from 'react';
import SourceIcon from './SourceIcon';

const SOURCE_META = {
  usb: { label: 'USB', badgeClass: 'source-badge-usb' },
  fs: { label: 'File System', badgeClass: 'source-badge-fs' },
  eventlog: { label: 'Event Log', badgeClass: 'source-badge-eventlog' },
};

function formatShortTime(tsUtc) {
  if (!tsUtc) return 'N/A';
  const tIndex = tsUtc.indexOf('T');
  if (tIndex === -1) return tsUtc;
  return tsUtc.slice(tIndex + 1).replace('Z', ' UTC');
}

function formatCompactClock(tsUtc) {
  if (!tsUtc) return '';
  const tIndex = tsUtc.indexOf('T');
  if (tIndex === -1) return tsUtc;
  return tsUtc.slice(tIndex + 1).replace(/\.\d+Z$/, '').replace('Z', '');
}

function formatGapLabel(prevTs, currTs) {
  if (!prevTs || !currTs) return null;
  const prevMs = Date.parse(prevTs);
  const currMs = Date.parse(currTs);
  if (Number.isNaN(prevMs) || Number.isNaN(currMs)) return null;
  const deltaSec = Math.round((currMs - prevMs) / 1000);
  if (deltaSec <= 0) return null;
  if (deltaSec < 60) return `+${deltaSec}s`;
  const mins = Math.floor(deltaSec / 60);
  const secs = deltaSec % 60;
  return secs === 0 ? `+${mins}m` : `+${mins}m ${secs}s`;
}

/**
 * Step 4: Clean Interactive Timeline with time-range scrubber slider,
 * source filters, and flat chronological rows.
 */
export function InteractiveTimeline({
  timeline,
  selectedActivityId,
  onSelectActivity,
}) {
  const [filterType, setFilterType] = useState('all');
  const [selectedEventId, setSelectedEventId] = useState(null);
  const [rangeStartPct, setRangeStartPct] = useState(0);
  const [rangeEndPct, setRangeEndPct] = useState(100);

  const timeBounds = useMemo(() => {
    const stamps = timeline
      .map((item) => Date.parse(item.ts_utc))
      .filter((ms) => !Number.isNaN(ms));
    if (stamps.length === 0) return { minMs: 0, maxMs: 0, spanMs: 0 };
    const minMs = Math.min(...stamps);
    const maxMs = Math.max(...stamps);
    return { minMs, maxMs, spanMs: Math.max(1, maxMs - minMs) };
  }, [timeline]);

  const windowBounds = useMemo(() => {
    if (timeBounds.spanMs === 0) return { startMs: 0, endMs: Infinity };
    const startMs = timeBounds.minMs + (timeBounds.spanMs * rangeStartPct) / 100;
    const endMs = timeBounds.minMs + (timeBounds.spanMs * rangeEndPct) / 100;
    return { startMs, endMs };
  }, [timeBounds, rangeStartPct, rangeEndPct]);

  const filteredItems = useMemo(() => {
    return timeline.filter((item) => {
      const ms = Date.parse(item.ts_utc);
      if (timeBounds.spanMs > 0 && !Number.isNaN(ms)) {
        if (ms < windowBounds.startMs - 1 || ms > windowBounds.endMs + 1) {
          return false;
        }
      }
      if (filterType === 'all') return true;
      if (filterType === 'activity') return item.type === 'activity';
      return item.type === 'event' && item.data?.source === filterType;
    });
  }, [timeline, filterType, timeBounds.spanMs, windowBounds]);

  const isZoomed = rangeStartPct > 0 || rangeEndPct < 100;

  console.info(
    `[dashboard.InteractiveTimeline] [RECEIVED] total=${timeline.length} filter=${filterType} -> [PRODUCED] Showing ${filteredItems.length} timeline nodes`
  );

  return (
    <section className="panel timeline-panel" aria-label="Interactive Timeline">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">Interactive Timeline</h2>
          <p className="panel-subtitle">
            Events and correlated activities in UTC order
          </p>
        </div>

        <div className="timeline-filters" role="group" aria-label="Filter timeline by source">
          {[
            { id: 'all', label: 'All' },
            { id: 'usb', label: 'USB' },
            { id: 'fs', label: 'File System' },
            { id: 'eventlog', label: 'Event Log' },
            { id: 'activity', label: 'Activities' },
          ].map((btn) => (
            <button
              key={btn.id}
              type="button"
              className={`filter-pill ${filterType === btn.id ? 'filter-pill-active' : ''}`}
              onClick={() => setFilterType(btn.id)}
              data-testid={`timeline-filter-${btn.id}`}
            >
              {btn.label}
            </button>
          ))}
        </div>
      </div>

      {timeline.length > 1 && timeBounds.spanMs > 1 && (
        <div className="timeline-scrubber" aria-label="Time window filter slider">
          <div className="scrubber-header">
            <span className="scrubber-label">
              Time Window: {formatCompactClock(new Date(windowBounds.startMs).toISOString())} &ndash;{' '}
              {formatCompactClock(new Date(windowBounds.endMs).toISOString())} UTC
            </span>
            {isZoomed && (
              <button
                type="button"
                className="btn-link-inline"
                onClick={() => {
                  setRangeStartPct(0);
                  setRangeEndPct(100);
                }}
              >
                Reset
              </button>
            )}
          </div>

          <div className="scrubber-dual-wrap">
            <div className="scrubber-track">
              <div
                className="scrubber-selection"
                style={{
                  left: `${rangeStartPct}%`,
                  width: `${Math.max(2, rangeEndPct - rangeStartPct)}%`,
                }}
              />
              {timeline.map((item, idx) => {
                const ms = Date.parse(item.ts_utc);
                if (Number.isNaN(ms)) return null;
                const leftPct = ((ms - timeBounds.minMs) / timeBounds.spanMs) * 100;
                const dotType =
                  item.type === 'activity' ? 'activity' : item.data?.source || 'default';
                return (
                  <span
                    key={`scrubber-dot-${idx}`}
                    className={`scrubber-dot scrubber-dot-${dotType}`}
                    style={{ left: `${leftPct}%` }}
                    title={`${formatShortTime(item.ts_utc)}`}
                  />
                );
              })}
            </div>

            <input
              type="range"
              className="scrubber-range"
              min="0"
              max="100"
              value={rangeStartPct}
              aria-label="Timeline start time"
              onChange={(e) => {
                const val = Number(e.target.value);
                setRangeStartPct(Math.min(val, rangeEndPct - 5));
              }}
            />
            <input
              type="range"
              className="scrubber-range"
              min="0"
              max="100"
              value={rangeEndPct}
              aria-label="Timeline end time"
              onChange={(e) => {
                const val = Number(e.target.value);
                setRangeEndPct(Math.max(val, rangeStartPct + 5));
              }}
            />
          </div>
        </div>
      )}

      {filteredItems.length === 0 ? (
        <div className="empty-state">No timeline entries match the current filter.</div>
      ) : (
        <ol className="timeline-axis" data-testid="timeline-list">
          {filteredItems.map((item, idx) => {
            const prevItem = idx > 0 ? filteredItems[idx - 1] : null;
            const gapLabel = prevItem ? formatGapLabel(prevItem.ts_utc, item.ts_utc) : null;

            if (item.type === 'activity') {
              const act = item.data || {};
              const isSelected = selectedActivityId === act.activity_id;
              const threat = (act.threat_level || '').toUpperCase();
              return (
                <li
                  key={`act-${act.activity_id}-${idx}`}
                  className={`timeline-node timeline-node-activity ${
                    isSelected ? 'timeline-node-selected' : ''
                  }`}
                >
                  <div className="timeline-marker timeline-marker-activity" aria-hidden="true" />
                  <div className="timeline-content">
                    <div className="timeline-meta-row">
                      <span className="source-badge source-badge-activity">
                        <SourceIcon source="activity" size={11} />
                        <span>Rule {act.rule_id}</span>
                      </span>
                      {act.threat_level && (
                        <span
                          className={`timeline-threat-tag timeline-threat-${threat.toLowerCase()}`}
                        >
                          {act.threat_level}
                        </span>
                      )}
                      {gapLabel && <span className="timeline-gap-inline">{gapLabel}</span>}
                      <span className="timeline-ts">{formatShortTime(item.ts_utc)}</span>
                    </div>
                    <div className="timeline-entity-row">
                      <strong>{act.rule_name}</strong>
                      <button
                        type="button"
                        className="btn-link-inline"
                        onClick={() => onSelectActivity(act.activity_id)}
                        data-testid={`timeline-open-activity-${act.activity_id}`}
                      >
                        Open Evidence Drawer &rarr;
                      </button>
                    </div>
                  </div>
                </li>
              );
            }

            const ev = item.data || {};
            const meta = SOURCE_META[ev.source] || {
              label: ev.source || 'Unknown',
              badgeClass: 'source-badge-default',
            };
            const isExpanded = selectedEventId === ev.event_id;

            return (
              <li
                key={`ev-${ev.event_id || idx}`}
                className={`timeline-node ${isExpanded ? 'timeline-node-expanded' : ''}`}
              >
                <div className={`timeline-marker timeline-marker-${ev.source || 'default'}`} aria-hidden="true" />
                <div className="timeline-content">
                  <div className="timeline-meta-row">
                    <span
                      className={`source-badge ${meta.badgeClass}`}
                      data-testid={`source-badge-${ev.source}`}
                    >
                      <SourceIcon source={ev.source} size={11} />
                      <span>{meta.label}</span>
                    </span>
                    <span className="timeline-action">{ev.action}</span>
                    {gapLabel && <span className="timeline-gap-inline">{gapLabel}</span>}
                    <span className="timeline-ts">{formatShortTime(item.ts_utc)}</span>
                  </div>

                  <div className="timeline-entity-row">
                    <code className="timeline-entity">{ev.entity}</code>
                    <button
                      type="button"
                      className="btn-link-inline"
                      onClick={() =>
                        setSelectedEventId(isExpanded ? null : ev.event_id)
                      }
                      data-testid={`timeline-toggle-event-${ev.event_id}`}
                    >
                      {isExpanded ? 'Hide Details' : 'Inspect Event'}
                    </button>
                  </div>

                  {isExpanded && (
                    <div className="timeline-event-detail" data-testid={`timeline-event-detail-${ev.event_id}`}>
                      <div>
                        <span>Host:</span> <code>{ev.host}</code>
                      </div>
                      <div>
                        <span>User:</span> <code>{ev.user || 'N/A'}</code>
                      </div>
                      <div>
                        <span>Event ID:</span> <code>{ev.event_id}</code>
                      </div>
                    </div>
                  )}
                </div>
              </li>
            );
          })}
        </ol>
      )}
    </section>
  );
}

export default InteractiveTimeline;
