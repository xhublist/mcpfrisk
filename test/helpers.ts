import type { Finding, McpServerConfig, Rule, ScanContext, SourceFile } from '../src/types.js';

export function file(path: string, content: string): SourceFile {
  const lang = /\.[cm]?tsx?$/.test(path) ? 'ts' : /\.[cm]?jsx?$/.test(path) ? 'js'
    : path.endsWith('.py') ? 'py' : path.endsWith('.json') ? 'json' : 'other';
  return { path, content, lang };
}

export function server(partial: Partial<McpServerConfig>): McpServerConfig {
  return { name: 'demo', args: [], env: {}, headers: {}, file: '.mcp.json', line: 1, ...partial };
}

export function run(rules: Rule[], id: string, ctx: Partial<ScanContext>): Finding[] {
  const rule = rules.find((r) => r.id === id);
  if (!rule) throw new Error(`unknown rule ${id}`);
  return rule.check({ files: [], servers: [], ...ctx });
}
