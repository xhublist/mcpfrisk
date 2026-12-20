#!/usr/bin/env node
import { existsSync, readFileSync, statSync } from 'node:fs';
import { writeFile } from 'node:fs/promises';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { aiRule } from './ai/review.js';
import { exceeds } from './engine.js';
import { renderHtml } from './reporters/html.js';
import { renderJson } from './reporters/json.js';
import { renderMarkdown } from './reporters/markdown.js';
import { renderSarif } from './reporters/sarif.js';
import { renderTerminal } from './reporters/terminal.js';
import { allRules } from './rules/index.js';
import { scan } from './scan.js';
import { SEVERITIES, type RuleMeta, type ScanResult, type Severity } from './types.js';

const HELP = `mcpfrisk - static security scanner for MCP servers

Usage: mcpfrisk <target> [options]

Targets:
  ./dir                        local MCP server source
  https://github.com/o/repo    GitHub repository
  .mcp.json                    MCP config: every configured server
  npm:<package>[@version]      npm package (downloaded, never executed)

Options:
  --json | --sarif | --markdown   print that format instead of the terminal report
  --html                          write an HTML report (default mcpfrisk-report.html)
  -o, --output <file>             write the selected format to a file
  --report <format>=<file>        also write another format (repeatable)
  --fail-on <severity|none>       exit 1 at or above this severity (default: high)
  --ai                            review tool descriptions with Claude (needs ANTHROPIC_API_KEY)
  --no-fetch                      for configs: do not download the configured packages
  --no-color                      plain terminal output
  --list-rules                    print all rules
  -v, --version                   print the version
  -h, --help                      show this help
`;

const renderers = {
  terminal: (r: ScanResult, m: RuleMeta[]) => renderTerminal(r, m, { color: false }),
  json: renderJson,
  sarif: renderSarif,
  html: renderHtml,
  markdown: renderMarkdown,
};
type Format = keyof typeof renderers;
const isFormat = (s: string): s is Format => Object.hasOwn(renderers, s);

/** SARIF and PR comments need paths relative to the repository, not to the scanned folder. */
function rebase(result: ScanResult, target: string): ScanResult {
  if (!existsSync(target)) return result;
  const root = statSync(target).isDirectory() ? target : path.dirname(target);
  const prefix = path.relative(process.cwd(), path.resolve(root)).split(path.sep).join('/');
  if (!prefix || prefix.startsWith('..') || path.isAbsolute(prefix)) return result;
  return { ...result, findings: result.findings.map((f) => ({ ...f, file: `${prefix}/${f.file}` })) };
}

async function main(): Promise<number> {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      json: { type: 'boolean' },
      sarif: { type: 'boolean' },
      html: { type: 'boolean' },
      markdown: { type: 'boolean' },
      output: { type: 'string', short: 'o' },
      report: { type: 'string', multiple: true },
      'fail-on': { type: 'string', default: 'high' },
      ai: { type: 'boolean' },
      'no-fetch': { type: 'boolean' },
      'no-color': { type: 'boolean' },
      'list-rules': { type: 'boolean' },
      version: { type: 'boolean', short: 'v' },
      help: { type: 'boolean', short: 'h' },
    },
  });

  if (values.version) {
    const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
    console.log(pkg.version);
    return 0;
  }
  if (values['list-rules']) {
    for (const r of [...allRules, aiRule]) console.log(`${r.id}  ${r.severity.padEnd(8)}  ${r.name}`);
    return 0;
  }
  if (values.help || positionals.length !== 1) {
    console.log(HELP);
    return values.help ? 0 : 2;
  }

  const failOn = values['fail-on']!;
  if (failOn !== 'none' && !(SEVERITIES as readonly string[]).includes(failOn)) {
    throw new Error(`--fail-on must be one of: ${SEVERITIES.join(', ')}, none`);
  }
  const extra = (values.report ?? []).map((spec) => {
    const eq = spec.indexOf('=');
    const format = spec.slice(0, eq);
    if (eq < 0 || !isFormat(format)) throw new Error(`Invalid --report "${spec}", expected <format>=<file>`);
    return { format, file: spec.slice(eq + 1) };
  });
  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (values.ai && !apiKey) throw new Error('--ai needs the ANTHROPIC_API_KEY environment variable');

  const target = positionals[0];
  const result = await scan(target, {
    fetchServers: !values['no-fetch'],
    ai: values.ai ? { apiKey: apiKey!, model: process.env.MCPFRISK_AI_MODEL } : undefined,
  });
  const rules: RuleMeta[] = values.ai ? [...allRules, aiRule] : allRules;
  const render = (format: Format): string => {
    const input = format === 'sarif' || format === 'markdown' ? rebase(result, target) : result;
    return renderers[format](input, rules);
  };

  const format: Format = values.json ? 'json' : values.sarif ? 'sarif' : values.html ? 'html'
    : values.markdown ? 'markdown' : 'terminal';
  const output = values.output ?? (format === 'html' ? 'mcpfrisk-report.html' : undefined);
  if (output) {
    await writeFile(output, render(format));
    console.error(`Report written to ${output}`);
  } else if (format === 'terminal') {
    const color = !values['no-color'] && !process.env.NO_COLOR && Boolean(process.stdout.isTTY || process.env.FORCE_COLOR);
    process.stdout.write(`${renderTerminal(result, rules, { color })}\n`);
  } else {
    process.stdout.write(`${render(format)}\n`);
  }
  for (const r of extra) await writeFile(r.file, render(r.format));

  return failOn !== 'none' && exceeds(result.findings, failOn as Severity) ? 1 : 0;
}

main().then(
  (code) => { process.exitCode = code; },
  (error: Error) => {
    console.error(`mcpfrisk: ${error.message}`);
    process.exitCode = 2;
  },
);
