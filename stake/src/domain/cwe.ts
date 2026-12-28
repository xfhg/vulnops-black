import type { CweRelation, RawFinding } from './types';

export const isCweId = (value: unknown): value is number =>
  typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
export const cweUrl = (id: number): string => `https://cwe.mitre.org/data/definitions/${id}.html`;

// Stake shows the recorded labels. Source review and replay remain with Black.
export function cweRelations(raw: RawFinding): CweRelation[] {
  const values = raw.cwe_relations;
  if (!Array.isArray(values)) return [];
  return values.filter((r): r is CweRelation => {
    if (!r || typeof r !== 'object' || Array.isArray(r)) return false;
    if (!['primary', 'step', 'advisory'].includes(r.role) || !['model', 'advisory', 'secret_table'].includes(r.source)) return false;
    if (r.role === 'step' && typeof r.primitive_id !== 'string') return false;
    if (r.review === 'no_precise_cwe') return r.cwe_id === null;
    return ['confirmed', 'corrected'].includes(r.review) && isCweId(r.cwe_id);
  });
}
