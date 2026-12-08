import React from 'react';

/**
 * Step 2: Clean header and summary strip:
 * - Events Ingested
 * - Active Anomalies
 * - Correlated Activities
 */
export function HeaderHealthBar({
  mode,
  health,
  fallbackReason,
  eventsCount,
  activeAnomaliesCount,
  activitiesCount,
  events = [],
  activities = [],
  preferMock,
  onToggleMock,
  onRefresh,
  loading,
}) {
  const isLive = mode === 'live' && health?.status === 'ok';

  const sourceCounts = events.reduce(
    (acc, ev) => {
      if (ev?.source === 'usb') acc.usb += 1;
      else if (ev?.source === 'fs') acc.fs += 1;
      else if (ev?.source === 'eventlog') acc.eventlog += 1;
      return acc;
    },
    { usb: 0, fs: 0, eventlog: 0 }
  );
  const totalTyped = sourceCounts.usb + sourceCounts.fs + sourceCounts.eventlog;

  const criticalCount = activities.filter(
    (a) => (a?.threat_level || '').toUpperCase() === 'CRITICAL'
  ).length;

  console.info(
    `[dashboard.HeaderHealthBar] [RECEIVED] mode=${mode} events=${eventsCount} anomalies=${activeAnomaliesCount} activities=${activitiesCount} -> [PRODUCED] Rendered header and 3 summary cards`
  );

  return (
    <header className="dashboard-header" data-testid="header-health-bar">
      <div className="header-top-row">
        <div className="brand-block">
          <h1 className="brand-title">ForensiTrace</h1>
          <p className="brand-subtitle">
            Host Forensics &amp; Sequence Anomaly Console
          </p>
        </div>

        <div className="health-controls">
          <div
            className={`health-pill ${isLive ? 'health-online' : 'health-mock'}`}
            data-testid="backend-status"
            title={health?.timestamp_utc ? `Last check: ${health.timestamp_utc}` : undefined}
          >
            <span className="health-dot" aria-hidden="true" />
            <span>
              {isLive
                ? 'Backend Online (Live API)'
                : preferMock
                ? 'Mock Data Mode'
                : 'Backend Offline (Mock Fallback)'}
            </span>
          </div>

          <button
            type="button"
            className="btn-control btn-subtle"
            onClick={onToggleMock}
            data-testid="toggle-mode-btn"
          >
            {preferMock ? 'Try Live API' : 'Use Mock Data'}
          </button>

          <button
            type="button"
            className="btn-control btn-primary"
            onClick={onRefresh}
            disabled={loading}
            data-testid="refresh-btn"
          >
            {loading ? 'Refreshing...' : 'Refresh'}
          </button>
        </div>
      </div>

      {fallbackReason && !preferMock && (
        <div className="fallback-banner" role="status">
          Live API unreachable ({fallbackReason}). Rendering validated mock telemetry.
        </div>
      )}

      <div className="summary-cards-grid">
        <article className="summary-card" data-testid="card-events-ingested">
          <span className="summary-label">Events Ingested</span>
          <strong className="summary-value">{eventsCount}</strong>
          <span className="summary-hint">
            {totalTyped > 0
              ? `${sourceCounts.usb} USB · ${sourceCounts.fs} File System · ${sourceCounts.eventlog} Event Log`
              : 'USB, File System & Event Log'}
          </span>
        </article>

        <article className="summary-card" data-testid="card-active-anomalies">
          <span className="summary-label">Active Anomalies</span>
          <strong className="summary-value">{activeAnomaliesCount}</strong>
          <span className="summary-hint">ML anomaly score &ge; 0.50</span>
        </article>

        <article className="summary-card" data-testid="card-correlated-activities">
          <span className="summary-label">Correlated Activities</span>
          <strong className="summary-value">{activitiesCount}</strong>
          <span className="summary-hint">
            {activitiesCount > 0
              ? `${criticalCount} Critical across rules R1–R7`
              : 'Rule-reconstructed chains (R1–R7)'}
          </span>
        </article>
      </div>
    </header>
  );
}

export default HeaderHealthBar;
