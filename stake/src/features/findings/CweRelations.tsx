import type { CweRelation } from '../../domain/types';
import { cweUrl, isCweId } from '../../domain/cwe';
import { Badge } from '../../components/ui';

export function CweLink({ id }: { id: number }) {
  return <a href={cweUrl(id)} target="_blank" rel="noopener noreferrer">CWE-{id}</a>;
}

export function CweBadges({ ids }: { ids: number[] }) {
  if (!ids.length) return null;
  return <>{ids.map(id => <Badge key={id}><CweLink id={id} /></Badge>)}</>;
}

export function CweRelationsPanel({ relations }: { relations: CweRelation[] }) {
  if (!relations.length) return null;
  return <><p className="small muted">Recorded by the source report. Stake does not independently verify labels.</p><ul className="cwe-relations" aria-label="Weaknesses (CWE)">{relations.map((r, i) => {
    const valid = isCweId(r.cwe_id);
    return <li key={i}>
      {r.role === 'step' && typeof r.primitive_id === 'string' && r.primitive_id ? `${r.primitive_id}: ` : ''}
      {valid ? <CweLink id={r.cwe_id as number} /> : (r.review === 'no_precise_cwe' && r.cwe_id === null ? <span>No precise CWE</span> : <span>Invalid CWE</span>)}
      {typeof r.review === 'string' && r.review && r.review !== 'no_precise_cwe' ? ` · ${r.review.replace(/_/g, ' ')}` : ''}
      {isCweId(r.corrected_from) && <> · corrected from <CweLink id={r.corrected_from} /></>}
      {r.source === 'advisory' ? ' · per advisory' : r.source === 'secret_table' ? ' · secret rule' : r.source === 'model' ? ' · model review' : ''}
      {typeof r.rationale === 'string' && r.rationale ? ` · ${r.rationale}` : ''}
    </li>;
  })}</ul></>;
}
