import type { AdmittedBundle, JsonRecord } from '../domain/types';

// Both imports call this on parsed, hygiene-checked objects before freezing them.
// Do not retain free-text decisions in the workspace or the artifact cache.
export function protectPreview<T extends AdmittedBundle & { markdown: string }>(bundle: T): T {
  let restricted = bundle.markdown.includes('**Accepted risk') || bundle.markdown.includes(' · risk accepted');
  function redact(value: unknown): void {
    if (!value || typeof value !== 'object') return;
    if (Array.isArray(value)) { value.forEach(redact); return; }
    const row = value as JsonRecord;
    if (Array.isArray(row.cwe_relations) && row.cwe_relations.some(item =>
      item && typeof item === 'object' && Object.hasOwn(item, 'frozen'))) {
      delete row.cwe_relations;
      restricted = true;
    }
    for (const key of ['accepted_risk', 'accepted_risk_review', 'accepted_risk_needs_rereview', 'mark_reason', 'frozen']) {
      if (!Object.hasOwn(row, key)) continue;
      if ((key === 'accepted_risk' || key === 'accepted_risk_needs_rereview') && row[key] === 0) continue;
      delete row[key];
      restricted = true;
    }
    Object.values(row).forEach(redact);
  }
  redact(bundle);
  if (restricted) {
    bundle.riskPreview = true;
    bundle.markdown = 'Historical preview only. Private decisions and linked artifacts are hidden.';
  }
  return bundle;
}
