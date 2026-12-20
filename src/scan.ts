import { reviewDescriptions } from './ai/review.js';
import { hideSecrets, runRules, score, sortFindings } from './engine.js';
import { allRules } from './rules/index.js';
import { loadTarget, type LoadOptions } from './scanners/target.js';
import type { ScanResult } from './types.js';

export interface ScanOptions extends LoadOptions {
  ai?: { apiKey: string; model?: string };
}

/** Scans a target statically. Nothing from the target is ever executed. */
export async function scan(target: string, options: ScanOptions): Promise<ScanResult> {
  const ctx = await loadTarget(target, options);
  const findings = runRules(allRules, ctx);
  const notes = [...ctx.notes];
  if (!ctx.files.length) notes.push('No scannable files found');
  if (options.ai) {
    const review = await reviewDescriptions(ctx.files, options.ai);
    findings.push(...review.findings.map(hideSecrets));
    notes.push(...review.notes);
  }
  return { target, findings: sortFindings(findings), ...score(findings), filesScanned: ctx.files.length, notes };
}
