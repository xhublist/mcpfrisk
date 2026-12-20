/**
 * Statically scans popular public MCP servers and writes an aggregated table.
 *
 * Usage: npm run scan-popular [-- targets.json]
 *
 * Nothing is executed. Output goes to reports/ (git-ignored) because it can
 * contain unconfirmed or unfixed vulnerabilities. Review every finding by hand
 * and report real ones to the maintainers before publishing anything that
 * names a project.
 */
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { scan } from '../dist/scan.js';
import type { ScanResult } from '../dist/types.js';

const DEFAULT_TARGETS = [
  'npm:@modelcontextprotocol/server-filesystem',
  'npm:@modelcontextprotocol/server-memory',
  'npm:@modelcontextprotocol/server-sequential-thinking',
  'npm:@modelcontextprotocol/server-everything',
  'npm:@playwright/mcp',
  'npm:@upstash/context7-mcp',
  'npm:chrome-devtools-mcp',
  'npm:@notionhq/notion-mcp-server',
  'npm:firecrawl-mcp',
  'npm:@supabase/mcp-server-supabase',
  'npm:tavily-mcp',
  'npm:exa-mcp-server',
];

const targets: string[] = process.argv[2]
  ? JSON.parse(await readFile(process.argv[2], 'utf8'))
  : DEFAULT_TARGETS;

const results: ScanResult[] = [];
const failed: string[] = [];
for (const target of targets) {
  try {
    const result = await scan(target, { fetchServers: false });
    results.push(result);
    console.error(`${result.grade}  ${String(result.score).padStart(3)}  ${target}`);
  } catch (error) {
    failed.push(`${target}: ${(error as Error).message}`);
    console.error(`failed  ${target}`);
  }
}

const count = (r: ScanResult, severity: string) => r.findings.filter((f) => f.severity === severity).length;
const rules = new Map<string, number>();
for (const r of results) {
  for (const id of new Set(r.findings.map((f) => f.ruleId))) rules.set(id, (rules.get(id) ?? 0) + 1);
}

const table = [
  `# Scan of ${results.length} MCP servers (${new Date().toISOString().slice(0, 10)})`,
  '',
  'Unverified static analysis results. Do not publish before manual review and disclosure.',
  '',
  '| Server | Grade | Score | Critical | High | Medium | Low |',
  '| --- | --- | --- | --- | --- | --- | --- |',
  ...results.map((r) => `| ${r.target} | ${r.grade} | ${r.score} | ${count(r, 'critical')} | ${count(r, 'high')} | ${count(r, 'medium')} | ${count(r, 'low')} |`),
  '',
  '## Rules by number of servers affected',
  '',
  '| Rule | Servers |',
  '| --- | --- |',
  ...[...rules].sort((a, b) => b[1] - a[1]).map(([id, n]) => `| ${id} | ${n} |`),
  ...(failed.length ? ['', '## Not scanned', '', ...failed.map((f) => `- ${f}`)] : []),
  '',
].join('\n');

await mkdir('reports', { recursive: true });
await writeFile('reports/popular.md', table);
await writeFile('reports/popular.json', JSON.stringify(results, null, 2));
console.log(table);
