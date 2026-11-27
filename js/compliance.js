/**
 * TraceVision — Compliance Risk Scoring (DPDP Act, PCI-DSS, GDPR)
 */

import { PII_CATEGORIES } from './validators.js';

/**
 * Calculates an exposure risk score (0-100) and regulation impact counts.
 * @param {Array} entities - Detected PII entities.
 * @param {Set<string>} allowlistSet - Allowlisted values excluded from risk.
 * @returns {{ score: number, level: string, color: string, badgeClass: string, summary: string, regulations: Object }}
 */
export function calculateComplianceMetrics(entities, allowlistSet = new Set()) {
  const regulations = {
    DPDP: 0,
    'PCI-DSS': 0,
    GDPR: 0
  };

  let rawScore = 0;

  for (const entity of entities) {
    if (allowlistSet.has(entity.value)) continue;
    const meta = PII_CATEGORIES[entity.type];
    if (!meta) continue;

    rawScore += meta.weight;
    if (regulations[meta.regulation] !== undefined) {
      regulations[meta.regulation]++;
    }
  }

  const score = Math.min(100, rawScore);

  let level = 'SAFE';
  let color = '#10b981';
  let badgeClass = 'bg-emerald-500/15 text-emerald-300 border-emerald-500/25';
  let summary = 'No unmasked high-risk PII detected in active stream.';

  if (score >= 80) {
    level = 'CRITICAL';
    color = '#f43f5e';
    badgeClass = 'bg-rose-500/15 text-rose-300 border-rose-500/30';
    summary = 'Severe exposure across regulated identifiers. Immediate sanitization required.';
  } else if (score >= 55) {
    level = 'HIGH';
    color = '#f97316';
    badgeClass = 'bg-orange-500/15 text-orange-300 border-orange-500/30';
    summary = 'High-risk personal or financial identifiers detected.';
  } else if (score >= 25) {
    level = 'MODERATE';
    color = '#eab308';
    badgeClass = 'bg-yellow-500/15 text-yellow-300 border-yellow-500/30';
    summary = 'Moderate PII exposure; review before external sharing.';
  } else if (score > 0) {
    level = 'LOW';
    color = '#8faad5';
    badgeClass = 'bg-[#42699e]/25 text-[#efeee7] border-[#8faad5]/35';
    summary = 'Low-severity identifiers detected.';
  }

  return {
    score,
    level,
    color,
    badgeClass,
    summary,
    regulations
  };
}
