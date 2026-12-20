import { sortFindings } from '../engine.js';
import type { RuleMeta, ScanResult, Severity } from '../types.js';
import { safeStringify } from './json.js';
import { printable } from './terminal.js';

const LEVEL: Record<Severity, 'error' | 'warning' | 'note'> =
  { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' };
const SECURITY_SEVERITY: Record<Severity, string> =
  { critical: '9.5', high: '8.0', medium: '5.5', low: '2.0', info: '0.0' };

/** Square brackets are SARIF link syntax, so scanned text must not supply them unescaped. */
const text = (s: string): string => printable(s).replace(/[\\[\]]/g, '\\$&');

const uri = (path: string): string => path.replace(/\\/g, '/').replace(/^(?:\.\/)+/, '')
  .replace(/\p{Cs}/gu, '\uFFFD').split('/').map(encodeURIComponent).join('/');

function descriptor(r: RuleMeta) {
  const html = (s: string): string => s.replace(/</g, '&lt;');
  return {
    id: r.id,
    name: r.name,
    shortDescription: { text: r.name },
    fullDescription: { text: r.description },
    help: {
      text: `${r.description}\n\nReference: ${r.reference}\nFix: ${r.fix}\nVulnerable example: ${r.example}`,
      markdown: `${html(r.description)}\n\n**Reference:** ${r.reference}\n\n**Fix:** ${html(r.fix)}\n\n`
        + `**Vulnerable example:**\n\n\`\`\`\n${r.example}\n\`\`\``,
    },
    defaultConfiguration: { level: LEVEL[r.severity] },
    properties: { 'security-severity': SECURITY_SEVERITY[r.severity], tags: ['security'] },
  };
}

export function renderSarif(result: ScanResult, rules: RuleMeta[]): string {
  const ids = rules.map((r) => r.id);
  const results = sortFindings(result.findings).map((f) => ({
    ruleId: f.ruleId,
    ...(ids.includes(f.ruleId) && { ruleIndex: ids.indexOf(f.ruleId) }),
    level: LEVEL[f.severity],
    message: { text: (f.source === 'ai' ? 'AI finding: ' : '') + text(f.message) },
    locations: [{
      physicalLocation: {
        artifactLocation: { uri: uri(f.file), uriBaseId: '%SRCROOT%' },
        region: { startLine: Math.max(1, Math.trunc(f.line) || 1) },
      },
    }],
    properties: { source: f.source, severity: f.severity },
  }));
  return safeStringify({
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'mcpfrisk', rules: rules.map(descriptor) } },
      results,
      invocations: [{
        executionSuccessful: true,
        toolExecutionNotifications: result.notes.map((n) => ({ level: 'note', message: { text: text(n) } })),
      }],
    }],
  });
}
