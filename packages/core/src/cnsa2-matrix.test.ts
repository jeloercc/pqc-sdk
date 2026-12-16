/**
 * Keeps docs/compliance/CNSA-2.0-MATRIX.md honest: every requirement row is
 * either `cumple` (and cites a test file that exists) or `no aplica`, nothing
 * is left pending, and the document never claims certification.
 */
import { existsSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');
const text = readFileSync(resolve(root, 'docs/compliance/CNSA-2.0-MATRIX.md'), 'utf8');

const rows = text
  .split('\n')
  .filter((line) => /^\| C2-\d+ /.test(line))
  .map((line) => line.split('|').map((cell) => cell.trim()))
  .map(([, id, requirement, status, evidence]) => ({
    id: id ?? '',
    requirement: requirement ?? '',
    status: status ?? '',
    evidence: evidence ?? '',
  }));

describe('CNSA 2.0 compliance matrix', () => {
  it('lists the requirements, with unique ids', () => {
    expect(rows.length).toBeGreaterThanOrEqual(15);
    expect(new Set(rows.map((r) => r.id)).size).toBe(rows.length);
  });

  it('uses only the statuses cumple and no aplica', () => {
    for (const row of rows) expect(['cumple', 'no aplica']).toContain(row.status);
  });

  it('explains every row', () => {
    for (const row of rows) expect(row.evidence.length).toBeGreaterThan(40);
  });

  it('cites, for each cumple row, at least one test file that exists', () => {
    for (const row of rows.filter((r) => r.status === 'cumple')) {
      const cited = [...row.evidence.matchAll(/`(packages\/[^`]+\.test\.ts)`/g)].map((m) => m[1]);
      expect(cited.length, row.id).toBeGreaterThan(0);
      for (const file of cited) expect(existsSync(resolve(root, file ?? '')), file).toBe(true);
    }
  });

  it('cites only files that exist, wherever they appear', () => {
    for (const match of text.matchAll(/`((?:packages|examples)\/[^`\s]+\.[a-z]+)`/g)) {
      expect(existsSync(resolve(root, match[1] ?? '')), match[1]).toBe(true);
    }
  });

  it('leaves nothing pending and claims no certification', () => {
    expect(text).not.toMatch(/pendiente|pending|TODO|TBD/i);
    expect(text).not.toMatch(/CNSA 2\.0[- ]compliant|is certified|has been certified/i);
    expect(text).toMatch(/not a certification and not a CMVP validation/);
  });
});
