import { describe, expect, it } from 'vitest';
import { allRules } from '../src/rules/index.js';
import { scan } from '../src/scan.js';

describe('examples/vulnerable-server', () => {
  it('is graded F and shows every kind of problem', async () => {
    const result = await scan('examples/vulnerable-server', { fetchServers: false });
    const found = new Set(result.findings.map((f) => f.ruleId));
    expect([...found].sort()).toEqual([
      'CF001', 'CF002', 'CF003', 'CI001', 'CI003', 'PE001', 'PE003', 'PT001', 'PT002',
      'SC001', 'SC002', 'SC003', 'SE001', 'SE002', 'TP001', 'TP002', 'TP003', 'TP004',
    ]);
    expect(result.grade).toBe('F');
  });

  it('has a test for every rule', async () => {
    const { readdir, readFile } = await import('node:fs/promises');
    const names = (await readdir('test')).filter((n) => n.endsWith('.test.ts') && n !== 'example.test.ts');
    const tests = (await Promise.all(names.map((n) => readFile(`test/${n}`, 'utf8')))).join('\n');
    expect(allRules.filter((r) => !tests.includes(r.id)).map((r) => r.id)).toEqual([]);
  });
});
