import { sortFindings } from '../engine.js';
import { SEVERITIES, type RuleMeta, type ScanResult } from '../types.js';
import { printable } from './terminal.js';

// With these limits the comment stays well under GitHub's 65536 characters.
const MAX_ROWS = 50;
const MAX_NOTES = 10;

/**
 * Scanned text only ever appears inside a code span, where GitHub renders no
 * HTML, links or mentions. Backticks and pipes would break out of it.
 */
function code(text: string, max = 200): string {
  const clean = printable(text).replace(/`/g, "'");
  const cut = clean.length > max ? `${clean.slice(0, max).replace(/[\uD800-\uDBFF]$/, '')}...` : clean;
  return `\`${cut.replace(/\|/g, '\\|').trim() || '-'}\``;
}

export function renderMarkdown(result: ScanResult, rules: RuleMeta[]): string {
  const names = new Map(rules.map((r) => [r.id, r.name]));
  const findings = sortFindings(result.findings);
  const out = [
    '## mcpfrisk security scan',
    '',
    `**Grade ${result.grade}** - risk score ${result.score}/100 - ${findings.length} findings in ${result.filesScanned} files`,
    '',
    `Target: ${code(result.target)}`,
    '',
    `| ${SEVERITIES.join(' | ')} |`,
    `|${' --- |'.repeat(SEVERITIES.length)}`,
    `| ${SEVERITIES.map((s) => findings.filter((f) => f.severity === s).length).join(' | ')} |`,
  ];
  if (findings.length) {
    out.push('', '| Severity | Rule | Location | Finding | Source |', '| --- | --- | --- | --- | --- |');
    for (const f of findings.slice(0, MAX_ROWS)) {
      const rule = `${f.ruleId} ${names.get(f.ruleId) ?? ''}`.trim();
      const source = f.source === 'ai' ? '**AI**' : 'rule';
      out.push(`| ${f.severity} | ${rule} | ${code(`${f.file}:${f.line}`, 120)} | ${code(f.message)} | ${source} |`);
    }
    if (findings.length > MAX_ROWS) out.push('', `...and ${findings.length - MAX_ROWS} more.`);
  }
  if (result.notes.length) {
    out.push('', '**Notes**', '', ...result.notes.slice(0, MAX_NOTES).map((n) => `- ${code(n)}`));
    if (result.notes.length > MAX_NOTES) out.push(`- and ${result.notes.length - MAX_NOTES} more`);
  }
  return out.join('\n') + '\n';
}
