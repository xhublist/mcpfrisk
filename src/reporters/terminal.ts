import { sortFindings } from '../engine.js';
import { SEVERITIES, type RuleMeta, type ScanResult, type Severity } from '../types.js';

// CSI and two-byte escape sequences. OSC payloads are kept: they could hide evidence.
const ANSI = /(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]|\x1b[@-_]/g;
// Controls, format characters (bidi, zero-width, tags), line separators and lone surrogates.
export const UNPRINTABLE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}]/gu;

/**
 * Makes scanned text safe to show on one line: whitespace is collapsed and
 * invisible characters are shown as code points, so the evidence stays visible.
 */
export function printable(text: string): string {
  return text.replace(/[\t\r\n]+/g, ' ')
    .replace(UNPRINTABLE, (c) => `<U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}>`);
}

const COLOR: Record<Severity, string> = { critical: '1;35', high: '31', medium: '33', low: '36', info: '90' };

export function renderTerminal(result: ScanResult, rules: RuleMeta[], opts: { color: boolean }): string {
  const paint = (code: string, s: string): string => (opts.color ? `\x1b[${code}m${s}\x1b[0m` : s);
  const clean = (s: string): string => printable(s.replace(ANSI, ''));
  const meta = new Map(rules.map((r) => [r.id, r]));
  const findings = sortFindings(result.findings);
  const out = [paint('1', `mcpfrisk report: ${clean(result.target)}`), ''];
  const explained = new Set<string>();

  for (const severity of SEVERITIES) {
    const group = findings.filter((f) => f.severity === severity);
    if (!group.length) continue;
    out.push(paint(COLOR[severity], `── ${severity.toUpperCase()} (${group.length}) ${'─'.repeat(40)}`));
    for (const f of group) {
      const rule = meta.get(f.ruleId);
      const origin = f.source === 'ai' ? paint('1;34', '[AI]') : '[rule]';
      out.push(`  ${origin} ${paint('1', `${f.ruleId} ${rule?.name ?? ''}`.trim())}`);
      out.push(`    ${clean(f.file)}:${f.line}`);
      out.push(`    ${clean(f.message)}`);
      if (f.snippet) out.push(paint('90', `    | ${clean(f.snippet)}`));
      if (rule && !explained.has(rule.id)) {
        explained.add(rule.id);
        out.push(paint('32', `    fix: ${rule.fix}`));
      }
      out.push('');
    }
  }

  if (!findings.length) out.push('No findings.', '');
  const gradeColor = result.grade <= 'B' ? '1;32' : result.grade === 'C' ? '1;33' : '1;31';
  out.push(paint(gradeColor, `Risk score: ${result.score}/100   Grade: ${result.grade}`));
  const counts = SEVERITIES.map((s) => `${findings.filter((f) => f.severity === s).length} ${s}`).join(', ');
  out.push(`${findings.length} findings (${counts}) in ${result.filesScanned} files`);
  if (findings.some((f) => f.source === 'ai')) out.push('[AI] findings are a model judgement: verify them by hand.');
  if (result.notes.length) out.push('', 'Notes:', ...result.notes.map((n) => `  - ${clean(n)}`));
  return out.join('\n') + '\n';
}
