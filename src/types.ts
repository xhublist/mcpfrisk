export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
export type Severity = (typeof SEVERITIES)[number];

export type Lang = 'js' | 'ts' | 'py' | 'json' | 'other';

export interface SourceFile {
  /** Path relative to the scan root, always with forward slashes. */
  path: string;
  content: string;
  lang: Lang;
}

export interface McpServerConfig {
  name: string;
  command?: string;
  args: string[];
  env: Record<string, string>;
  headers: Record<string, string>;
  url?: string;
  /** Config file that declares the server, relative like SourceFile.path. */
  file: string;
  /** 1-based line of the server entry in that file. */
  line: number;
}

export interface ScanContext {
  files: SourceFile[];
  servers: McpServerConfig[];
}

export interface Finding {
  ruleId: string;
  severity: Severity;
  message: string;
  file: string;
  line: number;
  snippet?: string;
  source: 'rule' | 'ai';
}

export interface RuleMeta {
  id: string;
  name: string;
  severity: Severity;
  description: string;
  /** CWE or OWASP identifier. */
  reference: string;
  /** Short vulnerable example. */
  example: string;
  fix: string;
}

export interface Rule extends RuleMeta {
  check(ctx: ScanContext): Finding[];
}

export interface ScanResult {
  target: string;
  findings: Finding[];
  /** 0 (nothing found) to 100 (worst). */
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  filesScanned: number;
  /** Things the scan could not cover (skipped files, unfetched servers, AI errors). */
  notes: string[];
}
