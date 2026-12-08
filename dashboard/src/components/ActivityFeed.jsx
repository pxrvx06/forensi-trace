import React, { useState } from 'react';

const THREAT_CLASS = {
  CRITICAL: 'threat-critical',
  HIGH: 'threat-high',
  MEDIUM: 'threat-medium',
  LOW: 'threat-low',
};

function formatScore(value) {
  if (value === null || value === undefined || Number.isNaN(Number(value))) {
    return null;
  }
  return Number(value).toFixed(2);
}

function formatShortTime(tsUtc) {
  if (!tsUtc) return 'N/A';
  const tIndex = tsUtc.indexOf('T');
  if (tIndex === -1) return tsUtc;
  return tsUtc.slice(tIndex + 1).replace(/\.\d+Z$/, '').replace('Z', '');
}

function getNarrativePreview(narrative) {
  if (!narrative) {
    return {
      preview: 'No narrative generated for this activity.',
      hasMore: false,
    };
  }

  const mlMarker = '[ML Analysis:';
  const mlIndex = narrative.indexOf(mlMarker);
  const lead = mlIndex > 0 ? narrative.slice(0, mlIndex).trim() : narrative;

  if (lead.length > 135) {
    return {
      preview: `${lead.slice(0, 132).trimEnd()}...`,
      hasMore: true,
    };
  }

  return {
    preview: lead,
    hasMore: mlIndex > 0 || lead.length < narrative.length,
  };
}

/**
 * Step 3: Clean Activity Feed with:
 * - Single severity dot + label, Rule ID, and top-right Inspect Evidence button
 * - Title + UTC time span
 * - Separate Rule Confidence and ML Score (Norm. Error) values
 * - Collapsible explanation preview
 */
export function ActivityFeed({
  activities,
  selectedActivityId,
  onSelectActivity,
}) {
  const [expandedIds, setExpandedIds] = useState({});

  const toggleExpanded = (activityId) => {
    setExpandedIds((prev) => ({
      ...prev,
      [activityId]: !prev[activityId],
    }));
  };

  console.info(
    `[dashboard.ActivityFeed] [RECEIVED] ${activities.length} activities -> [PRODUCED] Rendering activity cards`
  );

  return (
    <section className="panel activity-feed-panel" aria-label="Activity Feed">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">Activity Feed</h2>
          <p className="panel-subtitle">
            Rule confidence and ML anomaly score shown separately
          </p>
        </div>
        <span className="panel-count">{activities.length} total</span>
      </div>

      {activities.length === 0 ? (
        <div className="empty-state">No correlated activities found yet.</div>
      ) : (
        <div className="activity-list" data-testid="activity-feed-list">
          {activities.map((activity) => {
            const ruleConf = formatScore(activity.confidence);
            const mlScore = formatScore(activity.ml_anomaly_score);
            const threatLevel = (activity.threat_level || 'MEDIUM').toUpperCase();
            const isSelected = selectedActivityId === activity.activity_id;
            const isExpanded = Boolean(expandedIds[activity.activity_id]);
            const { preview, hasMore } = getNarrativePreview(activity.narrative);

            return (
              <article
                key={activity.activity_id}
                className={`activity-card ${THREAT_CLASS[threatLevel] || 'threat-medium'}-card ${
                  isSelected ? 'activity-card-selected' : ''
                }`}
                data-threat={threatLevel}
                data-testid={`activity-card-${activity.activity_id}`}
              >
                <div className="activity-card-top">
                  <div className="activity-badges-row">
                    <span
                      className={`severity-inline ${THREAT_CLASS[threatLevel] || 'threat-medium'}`}
                      data-testid={`threat-level-${activity.activity_id}`}
                    >
                      <span className="severity-dot" aria-hidden="true" />
                      {threatLevel}
                    </span>

                    <span className="meta-sep" aria-hidden="true">&middot;</span>

                    <span className="rule-plain-label">Rule {activity.rule_id}</span>

                    <span className="meta-sep" aria-hidden="true">&middot;</span>

                    <span className="activity-time" title={`${activity.ts_start_utc} -> ${activity.ts_end_utc}`}>
                      {formatShortTime(activity.ts_start_utc)} &ndash; {formatShortTime(activity.ts_end_utc)} UTC
                    </span>
                  </div>

                  <button
                    type="button"
                    className="btn-inspect"
                    onClick={() => onSelectActivity(activity.activity_id)}
                    data-testid={`inspect-evidence-${activity.activity_id}`}
                  >
                    Inspect Evidence
                  </button>
                </div>

                <h3 className="activity-title">{activity.rule_name}</h3>

                <div className="scores-inline-row">
                  <div
                    className="score-inline-item"
                    data-testid={`rule-confidence-${activity.activity_id}`}
                  >
                    <span className="score-inline-label">Rule Confidence</span>
                    <strong className="score-inline-value">{ruleConf ?? 'N/A'}</strong>
                  </div>

                  <span className="score-divider" aria-hidden="true" />

                  <div
                    className="score-inline-item"
                    data-testid={`ml-score-${activity.activity_id}`}
                  >
                    <span className="score-inline-label">ML Score (Norm. Error)</span>
                    <strong className="score-inline-value">{mlScore ?? 'Unavailable'}</strong>
                  </div>
                </div>

                <div className="activity-narrative-wrap">
                  <p className="activity-narrative">
                    {isExpanded ? activity.narrative : preview}
                  </p>
                  {hasMore && (
                    <button
                      type="button"
                      className="btn-expand-narrative"
                      onClick={() => toggleExpanded(activity.activity_id)}
                      aria-expanded={isExpanded}
                      data-testid={`toggle-explanation-${activity.activity_id}`}
                    >
                      {isExpanded ? 'Hide explanation' : 'Show full explanation'}
                    </button>
                  )}
                </div>
              </article>
            );
          })}
        </div>
      )}
    </section>
  );
}

export default ActivityFeed;
