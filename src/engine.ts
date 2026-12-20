import { knownSecrets, redact } from './rules/secrets.js';
import { SEVERITIES, type Finding, type Rule, type ScanContext, type ScanResult, type Severity } from './types.js';

const WEIGHT: Record<Severity, number> = { critical: 40, high: 20, medium: 8, low: 3, info: 0 };

export function runRules(rules: Rule[], ctx: ScanContext): Finding[] {
  return rules.flatMap((r) => r.check(ctx)).map(hideSecrets);
}

/** Any rule may quote a line that also holds a key: reports must never repeat it. */
export function hideSecrets(f: Finding): Finding {
  const hide = (text: string): string =>
    knownSecrets(text).reduce((out, s) => out.replaceAll(s.value, redact(s.value)), text);
  return { ...f, message: hide(f.message), snippet: f.snippet === undefined ? undefined : hide(f.snippet).slice(0, 160) };
}

export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) =>
    SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity)
    || a.ruleId.localeCompare(b.ruleId)
    || a.file.localeCompare(b.file)
    || a.line - b.line);
}

/**
 * Risk score: each rule that fires adds its severity weight, repeats add a
 * quarter of it up to double, so one noisy rule cannot dominate. Capped at 100.
 */
export function score(findings: Finding[]): { score: number; grade: ScanResult['grade'] } {
  const groups = new Map<string, { weight: number; count: number }>();
  for (const f of findings) {
    const key = `${f.ruleId}:${f.severity}`;
    const g = groups.get(key) ?? { weight: WEIGHT[f.severity], count: 0 };
    g.count++;
    groups.set(key, g);
  }
  let total = 0;
  for (const g of groups.values()) total += g.weight * Math.min(2, 1 + (g.count - 1) * 0.25);
  // A single critical finding is never better than D.
  if (findings.some((f) => f.severity === 'critical')) total = Math.max(total, 45);
  const value = Math.min(100, Math.round(total));
  const grade = value < 10 ? 'A' : value < 25 ? 'B' : value < 45 ? 'C' : value < 70 ? 'D' : 'F';
  return { score: value, grade };
}

export function exceeds(findings: Finding[], threshold: Severity): boolean {
  return findings.some((f) => SEVERITIES.indexOf(f.severity) <= SEVERITIES.indexOf(threshold));
}
