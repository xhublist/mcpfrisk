import type { Finding, RuleMeta } from '../types.js';

export function lineAt(content: string, index: number): number {
  let line = 1;
  for (let i = content.indexOf('\n'); i !== -1 && i < index; i = content.indexOf('\n', i + 1)) line++;
  return line;
}

export function snippetAt(content: string, line: number): string {
  return (content.split('\n')[line - 1] ?? '').trim().slice(0, 400);
}

export function finding(
  rule: RuleMeta,
  file: { path: string; content: string },
  line: number,
  message: string,
  snippet: string = snippetAt(file.content, line),
): Finding {
  return { ruleId: rule.id, severity: rule.severity, message, file: file.path, line, snippet, source: 'rule' };
}
