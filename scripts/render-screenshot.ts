/**
 * Renders the real terminal report of the example server to docs/screenshot.svg.
 * Run after `npm run build`: node scripts/render-screenshot.ts
 */
import { writeFile } from 'node:fs/promises';
import { renderTerminal } from '../dist/reporters/terminal.js';
import { allRules } from '../dist/rules/index.js';
import { scan } from '../dist/scan.js';

const PER_SEVERITY = 2;
const COLORS: Record<string, string> = {
  '1': '#f0f6fc', '31': '#ff7b72', '32': '#7ee787', '33': '#e3b341', '36': '#76e3ea', '90': '#8b949e',
  '1;31': '#ff7b72', '1;32': '#7ee787', '1;33': '#e3b341', '1;34': '#79c0ff', '1;35': '#d2a8ff',
};

const result = await scan('examples/vulnerable-server', { fetchServers: false });
const lines = renderTerminal(result, allRules, { color: true }).trimEnd().split('\n');

// Keep the first findings of each severity so the picture stays readable.
const shown: string[] = [];
let inGroup = 0;
let skipping = false;
for (const line of lines) {
  if (line.includes('── ')) inGroup = 0;
  if (line.includes('[rule]')) skipping = ++inGroup > PER_SEVERITY;
  if (line.includes('Risk score') || line.includes('── ')) skipping = false;
  if (!skipping) shown.push(line);
}
shown.unshift('\x1b[90m$ npx mcpfrisk examples/vulnerable-server\x1b[0m', '');

const escape = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const rows = shown.map((line, row) => {
  const clipped: string[] = [];
  let room = 104;
  // Splitting on colour codes yields text, code, text, code, ...
  const parts = line.split(/\x1b\[([0-9;]*)m/);
  for (let i = 0; i < parts.length && room > 0; i += 2) {
    const text = parts[i].slice(0, room);
    room -= text.length;
    const code = i ? parts[i - 1] : '';
    if (text) clipped.push(`<tspan fill="${COLORS[code] ?? '#c9d1d9'}">${escape(text)}</tspan>`);
  }
  return `<text x="20" y="${56 + row * 18}" xml:space="preserve">${clipped.join('')}</text>`;
});

const height = 72 + shown.length * 18;
await writeFile('docs/screenshot.svg', `<svg xmlns="http://www.w3.org/2000/svg" width="880" height="${height}" viewBox="0 0 880 ${height}" role="img" aria-label="mcpfrisk terminal report for the example vulnerable server">
<rect width="880" height="${height}" rx="10" fill="#0d1117"/>
<circle cx="22" cy="20" r="6" fill="#ff5f56"/><circle cx="42" cy="20" r="6" fill="#ffbd2e"/><circle cx="62" cy="20" r="6" fill="#27c93f"/>
<g font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="13">
${rows.join('\n')}
</g>
</svg>
`);
