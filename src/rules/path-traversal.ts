import { calleeName, ts, walk } from '../analysis/ast.js';
import type { Rule, SourceFile } from '../types.js';
import {
  jsHit, keyword, maskPython, mentions, positional, pyCalls, pyFunctions, pyReachable, pyTainted, pyToolInputs, pyToolNames,
  rule, type Hit, type JsFile,
} from './command-injection.js';
import { lineAt } from './util.js';

// ---- Guard detection shared with the permissions rules ----

export interface Guards {
  resolves: boolean;
  contained: boolean;
  relative: boolean;
  allowlist: boolean;
  hostCheck: boolean;
}

const ALLOW = /allow|whitelist|permitted|trusted/i;

/** Functions declared in the file, by name, so that guard helpers can be followed. */
const helperCache = new WeakMap<ts.SourceFile, Map<string, ts.Node>>();

function helpers(sf: ts.SourceFile): Map<string, ts.Node> {
  const cached = helperCache.get(sf);
  if (cached) return cached;
  const out = new Map<string, ts.Node>();
  walk(sf, (n) => {
    if ((ts.isFunctionDeclaration(n) || ts.isMethodDeclaration(n)) && n.name && ts.isIdentifier(n.name)) {
      out.set(n.name.text, n);
    } else if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer
      && (ts.isArrowFunction(n.initializer) || ts.isFunctionExpression(n.initializer))) {
      out.set(n.name.text, n.initializer);
    }
  });
  helperCache.set(sf, out);
  return out;
}

/** Checks found in the functions around `site`, and in the same-file helpers they call. */
export function guardsAround(site: ts.Node, js: JsFile): Guards {
  const g: Guards = { resolves: false, contained: false, relative: false, allowlist: false, hostCheck: false };
  const functions = helpers(site.getSourceFile());
  const seen = new Set<ts.Node>();
  const isHost = (e: ts.Node): boolean => ts.isPropertyAccessExpression(e) && /^(?:hostname|host|origin)$/.test(e.name.text);
  const scan = (node: ts.Node, depth: number): void => {
    // Sibling callbacks are unrelated handlers: only follow functions that contain the site.
    if (ts.isFunctionLike(node) && !seen.has(node) && !(node.pos <= site.pos && node.end >= site.end)) return;
    if (ts.isCallExpression(node)) {
      const name = calleeName(node);
      const ref = js.resolve(node.expression);
      if (/^(?:resolve|normalize|realpath|realpathSync)$/.test(name) && /^(?:path|fs)/.test(ref?.module ?? '')) g.resolves = true;
      if (name === 'startsWith') g.contained = true;
      if (name === 'relative' && ref?.module.startsWith('path')) g.relative = true;
      if (ts.isPropertyAccessExpression(node.expression) && /^(?:includes|has|some|find)$/.test(name)) {
        if (ALLOW.test(node.expression.expression.getText())) g.allowlist = true;
        if (node.arguments.some(isHost)) g.hostCheck = true;
      }
      const target = functions.get(name);
      if (target && depth < 3 && !seen.has(target)) {
        seen.add(target);
        scan(target, depth + 1);
      }
    }
    if (ts.isBinaryExpression(node) && /^[!=]==?$/.test(node.operatorToken.getText())
      && (isHost(node.left) || isHost(node.right))) g.hostCheck = true;
    ts.forEachChild(node, (c) => scan(c, depth));
  };
  for (let n: ts.Node | undefined = site.parent; n; n = n.parent) {
    if (ts.isFunctionLike(n)) scan(n, 0);
  }
  return g;
}

// ---- Rules ----

const FS_OPS = new Set([
  'readFile', 'writeFile', 'appendFile', 'readdir', 'opendir', 'unlink', 'rm', 'rmdir', 'mkdir', 'open',
  'createReadStream', 'createWriteStream', 'rename', 'copyFile', 'cp', 'truncate', 'chmod', 'chown', 'symlink', 'link',
]);
const TWO_PATHS = new Set(['rename', 'copyFile', 'cp', 'symlink', 'link']);
const FS_MODULES = new Set(['fs', 'fs/promises', 'fs-extra']);

function jsHits(_: SourceFile, js: JsFile): Hit[] {
  return js.calls.flatMap((call) => {
    const ref = js.resolve(call.expression);
    const op = ref?.name?.replace(/Sync$/, '');
    if (!ref || !op || !FS_MODULES.has(ref.module) || !FS_OPS.has(op)) return [];
    const paths = (call.arguments ?? []).slice(0, TWO_PATHS.has(op) ? 2 : 1);
    if (!paths.some(js.dirty)) return [];
    const g = guardsAround(call, js);
    if (g.allowlist || g.relative || (g.resolves && g.contained)) return [];
    const message = `Path from input reaches ${call.expression.getText()} without a containment check`;
    return [jsHit(call, message, !paths.some(js.fromTool))];
  });
}

const PY_SINKS = /(?<![\w.])(?:open|io\.open|aiofiles\.open|os\.(?:remove|unlink|rmdir|listdir|scandir|makedirs|mkdir|rename|replace)|shutil\.(?:rmtree|copy|copy2|copyfile|copytree|move))\s*\(/g;
const PY_METHODS = /(?<![\w.])(?:(?:Path\s*)?\((?:[^()\n]|\((?:[^()\n]|\([^()\n]*\))*\))*\)|[A-Za-z_]\w*)\s*\.\s*(?:read_text|read_bytes|write_text|write_bytes|unlink|iterdir|rmdir|open)\s*\(/g;
const PY_RESOLVE = /\b(?:realpath|resolve|abspath|normpath)\s*\(/;
const PY_CONTAINED = /\.startswith\s*\(/;
const PY_STRICT = /\b(?:is_relative_to|relative_to|commonpath)\s*\(|\bin\s+\w*(?:ALLOW|allow|WHITELIST|whitelist)\w*/;

function pythonHits(file: SourceFile): Hit[] {
  const src = file.content;
  const masked = maskPython(src);
  const scopes = pyFunctions(masked);
  const inputs = pyToolInputs(src, masked, scopes);
  return scopes.flatMap((scope) => {
    const reachable = pyReachable(scope, scopes);
    if (PY_STRICT.test(reachable) || (PY_RESOLVE.test(reachable) && PY_CONTAINED.test(reachable))) return [];
    const tainted = pyTainted(src, scope);
    const inScope = (i: number): boolean => i >= scope.start && i < scope.end;
    const fromTool = pyToolNames(src, inputs, scope.start);
    const hit = (index: number, what: string, values: string[]): Hit => ({
      line: lineAt(src, index),
      message: `Path from input reaches ${what} without a containment check`,
      unconfirmed: !values.some((v) => mentions(v, fromTool)),
    });
    const direct = pyCalls(src, masked, PY_SINKS).filter((c) => inScope(c.index)).flatMap((c) => {
      const paths = [...positional(c).slice(0, /rename|replace|copy|move/.test(c.callee) ? 2 : 1), keyword(c, 'file') ?? ''];
      return paths.some((p) => mentions(p, tainted)) ? [hit(c.index, c.callee, paths)] : [];
    });
    const methods = [...masked.matchAll(PY_METHODS)].filter((m) => inScope(m.index)).flatMap((m) => {
      const original = src.slice(m.index, m.index + m[0].length);
      const receiver = original.slice(0, original.lastIndexOf('.'));
      return mentions(receiver, tainted) ? [hit(m.index, original.replace(/\s*\($/, ''), [receiver])] : [];
    });
    return [...direct, ...methods];
  });
}

export const rules: Rule[] = [
  rule({
    id: 'PT001',
    name: 'File path built from tool input',
    severity: 'high',
    description: 'A JS/TS filesystem call uses a path from tool input without confining it to an allowed directory.',
    reference: 'CWE-22 Path Traversal',
    example: 'fs.readFile(path.join(root, userPath))',
    fix: 'Resolve the path with path.resolve or fs.realpath and reject it unless it starts with the allowed directory plus path.sep.',
  }, { js: jsHits }),
  rule({
    id: 'PT002',
    name: 'Python file path built from tool input',
    severity: 'high',
    description: 'A Python file operation uses a path from a function argument without confining it to an allowed directory.',
    reference: 'CWE-22 Path Traversal',
    example: 'open(os.path.join(ROOT, name)).read()',
    fix: 'Resolve with os.path.realpath or Path.resolve and check is_relative_to (or commonpath) against the allowed directory.',
  }, { py: pythonHits }),
];
