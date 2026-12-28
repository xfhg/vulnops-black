// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest';
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, expect, it } from 'vitest';
import { CweBadges, CweRelationsPanel } from '../src/features/findings/CweRelations';
afterEach(cleanup);

it('links each CWE to MITRE in a new tab without referrer', () => {
  render(<CweBadges ids={[89, 639]} />);
  const link = screen.getByRole('link', { name: 'CWE-89' });
  expect(link).toHaveAttribute('href', 'https://cwe.mitre.org/data/definitions/89.html');
  expect(link).toHaveAttribute('target', '_blank');
  expect(link).toHaveAttribute('rel', 'noopener noreferrer');
});
it('renders no link for invalid ids', () => {
  render(<CweRelationsPanel relations={[{ cwe_id: 'CWE-89' as never, role: 'primary' }, { cwe_id: 0, role: 'primary' }]} />);
  expect(screen.queryAllByRole('link')).toHaveLength(0);
});
it('renders nothing for empty relations and ids', () => {
  const { container } = render(<><CweBadges ids={[]} /><CweRelationsPanel relations={[]} /></>);
  expect(container).toBeEmptyDOMElement();
});
it('omits non-string review, rationale and primitive_id instead of crashing', () => {
  render(<CweRelationsPanel relations={[{ cwe_id: 89, role: 'step', primitive_id: 7, review: 5, rationale: { a: 1 } } as never]} />);
  expect(screen.getByRole('link', { name: 'CWE-89' })).toBeInTheDocument();
});
