import { describe, expect, it } from 'vitest';
import { renderHtml } from '../src/reporters/html.js';
import { renderJson } from '../src/reporters/json.js';
import { renderMarkdown } from '../src/reporters/markdown.js';
import { renderSarif } from '../src/reporters/sarif.js';
import { renderTerminal } from '../src/reporters/terminal.js';
import type { Finding, RuleMeta, ScanResult } from '../src/types.js';

const rules: RuleMeta[] = [{
  id: 'TP001', name: 'Hidden instructions', severity: 'critical', description: 'Bad description.',
  reference: 'OWASP LLM01:2025', example: 'ignore previous', fix: 'Remove the instructions.',
}];

const finding = (over: Partial<Finding> = {}): Finding => ({
  ruleId: 'TP001', severity: 'critical', message: 'Instructions found', file: 'src/a.ts', line: 3,
  snippet: 'const x = 1;', source: 'rule', ...over,
});

const result = (over: Partial<ScanResult> = {}): ScanResult => ({
  target: './demo', findings: [finding()], score: 45, grade: 'D', filesScanned: 2, notes: [], ...over,
});

const EVIL = '</pre><script>alert("x")</script> `tick` | @octocat [l](http://evil.test)\n```\n\x1b[2J\x1b]0;t\x07\u202E\u200B\x9b31m';
const hostile = result({
  target: EVIL,
  notes: [EVIL],
  findings: [finding({ message: EVIL, snippet: EVIL, file: EVIL }), finding({ source: 'ai', ruleId: 'UNKNOWN' })],
});
// Every control character except the newline, plus the bidi and zero-width ones used above.
const HIDDEN = /[\x00-\x09\x0B-\x1F\x7F-\x9F\u200B\u202E]/;

const renderers = {
  terminal: (r: ScanResult) => renderTerminal(r, rules, { color: false }),
  json: (r: ScanResult) => renderJson(r, rules),
  sarif: (r: ScanResult) => renderSarif(r, rules),
  html: (r: ScanResult) => renderHtml(r, rules),
  markdown: (r: ScanResult) => renderMarkdown(r, rules),
};

describe.each(Object.entries(renderers))('%s reporter', (_, render) => {
  it('leaves no control or bidi characters from scanned text', () => {
    expect(render(hostile)).not.toMatch(HIDDEN);
  });
  it('handles an empty result and uses no emoji', () => {
    const empty = render(result({ findings: [], score: 0, grade: 'A' }));
    expect(empty).not.toMatch(/\p{Extended_Pictographic}/u);
    expect(render(result())).not.toMatch(/\p{Extended_Pictographic}/u);
  });
});

describe('terminal', () => {
  it('shows location, snippet, score and the fix once per rule', () => {
    const out = renderers.terminal(result({ findings: [finding(), finding({ line: 9 })] }));
    expect(out).toContain('src/a.ts:3');
    expect(out).toContain('| const x = 1;');
    expect(out).toContain('Risk score: 45/100   Grade: D');
    expect(out.match(/Remove the instructions/g)).toHaveLength(1);
  });
  it('labels AI findings apart from rule findings', () => {
    const out = renderers.terminal(result({ findings: [finding(), finding({ source: 'ai' })] }));
    expect(out).toContain('[AI] TP001');
    expect(out).toContain('[rule] TP001');
  });
  it('keeps the text wrapped in an OSC sequence visible', () => {
    const out = renderers.terminal(result({ findings: [finding({ snippet: 'a\x1b]hidden\x07b' })] }));
    expect(out).toContain('ahidden<U+0007>b');
  });
  it('colors only when asked, and never lets scanned text add a line', () => {
    expect(renderTerminal(result(), rules, { color: true })).toContain('\x1b[');
    const out = renderers.terminal(result({ findings: [finding({ snippet: 'a\nRisk score: 0/100' })] }));
    expect(out).not.toMatch(/^Risk score: 0/m);
    expect(renderers.terminal(hostile)).toContain('<U+202E>');
  });
});

describe('json', () => {
  it('round-trips the scanned text exactly', () => {
    const parsed = JSON.parse(renderers.json(hostile));
    expect(parsed.target).toBe(EVIL);
    expect(parsed.rules.map((r: RuleMeta) => r.id)).toEqual(['TP001']);
  });
});

describe('sarif', () => {
  it('produces the fields GitHub Code Scanning reads', () => {
    const sarif = JSON.parse(renderers.sarif(result({
      findings: [finding({ file: '.\\my dir\\a#1.ts', line: 0, severity: 'medium', message: 'see [here](1)' })],
    })));
    expect(sarif.version).toBe('2.1.0');
    const [run] = sarif.runs;
    expect(run.tool.driver.rules[0]).toMatchObject({
      id: 'TP001', defaultConfiguration: { level: 'error' }, properties: { 'security-severity': '9.5' },
    });
    expect(run.tool.driver.rules[0].help.text).toContain('Remove the instructions.');
    expect(run.results[0]).toMatchObject({ ruleIndex: 0, level: 'warning', message: { text: 'see \\[here\\](1)' } });
    expect(run.results[0].locations[0].physicalLocation).toMatchObject({
      artifactLocation: { uri: 'my%20dir/a%231.ts' }, region: { startLine: 1 },
    });
  });
  it('survives an unknown rule and a lone surrogate in a path', () => {
    const sarif = JSON.parse(renderers.sarif(result({ findings: [finding({ ruleId: 'X', file: 'a\uD800.ts' })] })));
    expect(sarif.runs[0].results[0].ruleIndex).toBeUndefined();
  });
});

describe('html', () => {
  it('is self-contained and escapes scanned text', () => {
    const out = renderers.html(hostile);
    expect(out).not.toContain('<script');
    expect(out).toContain('&lt;script&gt;alert(&quot;x&quot;)');
    expect(out).not.toMatch(/<[^>]+\s(?:src|href)=/);
    expect(out).toContain('<svg');
    expect(out).toContain('prefers-color-scheme');
    expect(out).toContain('AI finding');
  });
});

describe('markdown', () => {
  it('keeps scanned text inside code spans', () => {
    const out = renderers.markdown(hostile);
    const outside = out.replace(/`[^`\n]*`/g, '');
    for (const bad of ['<script', '@octocat', 'http://', '```']) expect(outside).not.toContain(bad);
    for (const row of out.split('\n').filter((l) => l.startsWith('| critical |'))) {
      expect(row.match(/(?<!\\)\|/g)).toHaveLength(6);
    }
  });
  it('caps rows and stays under the comment limit', () => {
    const long = EVIL.repeat(9);
    const many = Array.from({ length: 3000 }, () => finding({ file: long, message: long }));
    const out = renderers.markdown(result({ findings: many, notes: Array(500).fill(long) }));
    expect(out).toContain('...and 2950 more.');
    expect(out.length).toBeLessThan(60000);
  });
});
