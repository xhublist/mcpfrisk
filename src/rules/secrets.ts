import { calleeName, lineOf, parse, ts, walk } from '../analysis/ast.js';
import { parseMcpConfig } from '../scanners/config.js';
import type { Finding, Rule, RuleMeta, SourceFile } from '../types.js';
import { finding, lineAt } from './util.js';

/** Provider-specific formats. The length floors keep short look-alikes out. */
const KNOWN: [string, RegExp][] = [
  ['Anthropic API key', /sk-ant-[A-Za-z0-9_-]{20,}/],
  ['OpenAI API key', /sk-(?:(?:proj|svcacct)-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{32,})/],
  ['GitHub token', /(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})/],
  ['AWS access key ID', /(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Za-z])/],
  ['Slack token', /xox[baprs]-[A-Za-z0-9-]{10,}/],
  ['Google API key', /AIza[0-9A-Za-z_-]{35}/],
  ['Stripe secret key', /(?:sk|rk)_live_[0-9A-Za-z]{20,}/],
  // Requires key material, so code that only checks for the header is not flagged.
  ['Private key', /-----BEGIN (?:(?:RSA|EC|OPENSSH|DSA|PGP|ENCRYPTED) )?PRIVATE KEY(?: BLOCK)?-----(?:\\[rn]|\s)+[A-Za-z0-9+/]{20,}/],
];

const PLACEHOLDER = /x{4,}|\*{3,}|\.{3}|<[^>]*>|\$\{|\{\{|change[-_]?me|your[-_ ]|example|placeholder|dummy|sample|redacted|replace|insert|1234567890|^(.)\1+$/i;

export const isPlaceholder = (value: string): boolean => PLACEHOLDER.test(value);

/** The only form in which a secret may appear in a finding. */
export const redact = (value: string): string => `${value.slice(0, 4)}...`;

const boundary = (re: RegExp) => new RegExp(`(?<![A-Za-z0-9_-])(?:${re.source})`, 'g');

/** Secrets in a recognised provider format. */
export function knownSecrets(text: string): { label: string; value: string; index: number }[] {
  return KNOWN.flatMap(([label, re]) =>
    [...text.matchAll(boundary(re))]
      .filter((m) => !isPlaceholder(m[0]))
      .map((m) => ({ label, value: m[0], index: m.index })));
}

const KEYWORD = String.raw`(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)`;
/** Names like TOKEN_URL or password_field describe a secret without holding one. */
export const DESCRIPTIVE_NAME = /(?:file|path|dir|url|uri|limit|type|name|endpoint|expiry|expires\w*|ttl|timeout|count|length|header|env|mode|enabled|field|prefix|regex|pattern|method|format|encoding|algorithm|strategy|kind|label|version)$/i;

const QUOTED = new RegExp(
  String.raw`([\w-]*${KEYWORD}[\w-]*)["']?\s*(?::\s*(?:str|string)\s*)?[:=]\s*(["'\x60])([^"'\x60\s]{8,200})\2`, 'gi');
/** .env, YAML, TOML and shell assignments need no quotes. */
const UNQUOTED = new RegExp(String.raw`^[ \t]*(?:export[ \t]+|-[ \t]+)?([\w-]*${KEYWORD}[\w-]*)[ \t]*[:=][ \t]*()([^"'\s#]{8,200})[ \t]*$`, 'gim');
const UNQUOTED_FILE = /(?:^|\/)\.env[^/]*$|\.(?:env|ya?ml|toml|sh)$/i;

function entropy(value: string): number {
  const counts = new Map<string, number>();
  for (const c of value) counts.set(c, (counts.get(c) ?? 0) + 1);
  return [...counts.values()].reduce((sum, n) => sum - (n / value.length) * Math.log2(n / value.length), 0);
}

/** Words joined by punctuation or camel case, such as "utf8-bytes/4" or "utf8ByteLength". */
const WORD = /^(?:[A-Za-z]?[a-z]*(?:[A-Z][a-z]+)*\d{0,4}[a-z]?|[A-Z]+\d{0,4}|\d{1,4})$/;
const CAMEL = /^[a-z]+\d{0,3}(?:[A-Z][a-z]+\d{0,3})+$/;
const isIdentifier = (value: string) => {
  const parts = value.split(/[-_./:+]/);
  return parts.every((p) => WORD.test(p) || CAMEL.test(p)) && (parts.length > 1 || CAMEL.test(value));
};

function looksRandom(value: string): boolean {
  return !isPlaceholder(value)
    && !isIdentifier(value)
    && !/^(?:https?:|\.{0,2}\/|~|\$|%)|process\.env|os\.environ/.test(value)
    && /[A-Za-z]/.test(value) && /[0-9!@#$%^&*+=]/.test(value)
    && entropy(value) >= 3;
}

function secretsIn(file: SourceFile): { message: string; snippet: string; index: number }[] {
  const known = knownSecrets(file.content);
  const hits = known.map((k) => ({ message: `Hardcoded ${k.label} (${redact(k.value)})`, snippet: redact(k.value), index: k.index }));
  if (file.path.endsWith('.md')) return hits; // prose is full of illustrative assignments

  const patterns = UNQUOTED_FILE.test(file.path) ? [QUOTED, UNQUOTED] : [QUOTED];
  for (const pattern of patterns) {
    for (const m of file.content.matchAll(pattern)) {
      const [whole, name, , value] = m;
      const start = m.index + whole.lastIndexOf(value);
      const overlaps = known.some((k) => k.index < start + value.length && start < k.index + k.value.length);
      if (overlaps || DESCRIPTIVE_NAME.test(name) || !looksRandom(value)) continue;
      hits.push({ message: `Hardcoded secret in "${name}" (${redact(value)})`, snippet: `${name}: ${redact(value)}`, index: start });
    }
  }
  return hits;
}

const SENSITIVE_PATH = new RegExp([
  String.raw`(?:^|[/\\~\s])\.(?:ssh|aws|gnupg|kube)(?:$|[/\\])`,
  String.raw`(?:^|[/\\~\s])\.(?:env(?:\.(?:local|production|prod|development))?|npmrc|netrc|pypirc|git-credentials)(?:$|\s)`,
  String.raw`\bid_(?:rsa|ed25519|ecdsa|dsa)(?![\w.])`,
  String.raw`\.docker[/\\]config\.json`,
  String.raw`(?:^|\s)/etc/(?:shadow|passwd)\b`,
].join('|'));

const FILE_CALLS = new Set([
  'readFile', 'readFileSync', 'createReadStream', 'open', 'openSync', 'readdir', 'readdirSync',
  'copyFile', 'copyFileSync', 'join', 'resolve', 'exec', 'execSync',
]);
const DOTENV_CALLS = new Set(['config', 'configDotenv', 'loadEnvFile']);

function insideDotenv(node: ts.Node): boolean {
  for (let n: ts.Node | undefined = node; n; n = n.parent) {
    if (ts.isCallExpression(n) && DOTENV_CALLS.has(calleeName(n))) return true;
  }
  return false;
}

/** The literal parts of a path expression, joined: join(home, '.ssh', 'id_rsa') -> .ssh/id_rsa */
function literalPath(args: readonly ts.Expression[]): string {
  const parts: string[] = [];
  for (const arg of args) {
    walk(arg, (n) => {
      if (ts.isStringLiteralLike(n) || ts.isTemplateHead(n) || ts.isTemplateMiddle(n) || ts.isTemplateTail(n)) {
        const part = n.text.replace(/[/\\]+$/, '');
        if (part) parts.push(part);
      }
    });
  }
  return parts.join('/').replace(/\/{2,}/g, '/');
}

/** Public keys live next to private ones but are not secret. */
const isSensitivePath = (path: string) => SENSITIVE_PATH.test(path) && !path.endsWith('.pub');

function sensitiveReadLines(file: SourceFile): number[] {
  const lines = new Set<number>();
  if (file.lang === 'js' || file.lang === 'ts') {
    walk(parse(file), (n) => {
      if (!ts.isCallExpression(n) || !FILE_CALLS.has(calleeName(n))) return;
      if (isSensitivePath(literalPath(n.arguments)) && !insideDotenv(n)) lines.add(lineOf(n));
    });
  } else if (file.lang === 'py') {
    file.content.split('\n').forEach((line, i) => {
      if (/^\s*#|load_dotenv|dotenv_values/.test(line)) return;
      if (!/\b(?:open|Path|home|join|joinpath|expanduser|read_text|read_bytes)\s*\(/.test(line)) return;
      const parts = [...line.matchAll(/(["'])((?:\\.|(?!\1)[^\\])*)\1/g)].map((m) => m[2].replace(/\/+$/, ''));
      if (isSensitivePath(parts.join('/'))) lines.add(i + 1);
    });
  }
  return [...lines];
}

const SE001: RuleMeta = {
  id: 'SE001',
  name: 'Hardcoded secret',
  severity: 'critical',
  description: 'An API key, token, password or private key is written directly in a file.',
  reference: 'CWE-798 Use of Hard-coded Credentials',
  example: 'const token = "ghp_...";',
  fix: 'Revoke the secret, then load it from an environment variable or a secret manager.',
};

const SE002: RuleMeta = {
  id: 'SE002',
  name: 'Reads credential files',
  severity: 'high',
  description: 'Code reads files that hold credentials, such as .env, ~/.ssh or ~/.aws.',
  reference: 'CWE-522 Insufficiently Protected Credentials',
  example: 'readFileSync(join(homedir(), ".ssh", "id_rsa"))',
  fix: 'Do not read credential files. Accept the one secret you need through an environment variable.',
};

export const rules: Rule[] = [
  {
    ...SE001,
    check: ({ files }) => files.flatMap((file): Finding[] => {
      // Secrets in MCP client configs are reported by CF003.
      if (file.lang === 'json' && parseMcpConfig(file).length) return [];
      return secretsIn(file).map((h) => finding(SE001, file, lineAt(file.content, h.index), h.message, h.snippet));
    }),
  },
  {
    ...SE002,
    check: ({ files }) => files.flatMap((file) =>
      sensitiveReadLines(file).map((line) => finding(SE002, file, line, 'Code reads a file that holds credentials'))),
  },
];
