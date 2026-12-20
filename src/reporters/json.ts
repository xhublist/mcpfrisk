import { sortFindings } from '../engine.js';
import type { RuleMeta, ScanResult } from '../types.js';
import { UNPRINTABLE } from './terminal.js';

/**
 * JSON with invisible characters written as \u escapes: same data once parsed,
 * but nothing can reorder or hide text when the file is viewed. The newlines
 * added by indentation are the only control characters left untouched.
 */
export function safeStringify(value: unknown): string {
  return JSON.stringify(value, null, 2).replace(UNPRINTABLE, (c) => (c === '\n' ? c
    : Array.from({ length: c.length }, (_, i) => `\\u${c.charCodeAt(i).toString(16).padStart(4, '0')}`).join(''))) + '\n';
}

export function renderJson(result: ScanResult, rules: RuleMeta[]): string {
  const fired = new Set(result.findings.map((f) => f.ruleId));
  return safeStringify({
    ...result,
    findings: sortFindings(result.findings),
    rules: rules.filter((r) => fired.has(r.id))
      .map(({ id, name, severity, description, reference, fix }) => ({ id, name, severity, description, reference, fix })),
  });
}
