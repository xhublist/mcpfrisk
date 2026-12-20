import { lineOf, parse, ts, walk } from '../analysis/ast.js';
import { isTainted, taintedNames } from '../analysis/taint.js';
import type { Finding, Rule, RuleMeta, SourceFile } from '../types.js';
import { finding, lineAt } from './util.js';

// ---- JS/TS analysis shared with the path-traversal and permissions rules ----

/** What a local name (or expression) refers to in an imported module. No `name` means the module itself. */
export interface Ref {
  module: string;
  name?: string;
}

export interface JsFile {
  calls: (ts.CallExpression | ts.NewExpression)[];
  declarations: ts.VariableDeclaration[];
  resolve(e: ts.Expression): Ref | undefined;
  /** True when the expression may carry tool input. */
  dirty(e: ts.Node): boolean;
}

const moduleName = (s: string): string => s.replace(/^node:/, '');

function member(base: Ref, name: string): Ref | undefined {
  if (name === 'promises' && base.module === 'fs' && !base.name) return { module: 'fs/promises' };
  return base.name ? undefined : { module: base.module, name };
}

const cache = new WeakMap<SourceFile, JsFile>();

export function analyzeJs(file: SourceFile): JsFile {
  const cached = cache.get(file);
  if (cached) return cached;
  const sf = parse(file);
  const bindings = new Map<string, Ref>();
  const calls: JsFile['calls'] = [];
  const declarations: ts.VariableDeclaration[] = [];
  const parameters = new Set<string>();

  const resolve = (e: ts.Expression): Ref | undefined => {
    if (ts.isIdentifier(e)) return bindings.get(e.text);
    if (ts.isParenthesizedExpression(e) || ts.isAwaitExpression(e)) return resolve(e.expression);
    if (ts.isPropertyAccessExpression(e)) {
      const base = resolve(e.expression);
      return base && member(base, e.name.text);
    }
    if (ts.isCallExpression(e)) {
      const [arg] = e.arguments;
      if (!arg) return undefined;
      const callee = e.expression;
      if ((callee.kind === ts.SyntaxKind.ImportKeyword || (ts.isIdentifier(callee) && callee.text === 'require'))
        && ts.isStringLiteralLike(arg)) return { module: moduleName(arg.text) };
      // promisify(exec) behaves like exec
      const name = ts.isIdentifier(callee) ? callee.text : ts.isPropertyAccessExpression(callee) ? callee.name.text : '';
      if (name === 'promisify') return resolve(arg);
    }
    return undefined;
  };

  walk(sf, (n) => {
    if (ts.isCallExpression(n) || ts.isNewExpression(n)) calls.push(n);
    if (ts.isParameter(n) && ts.isIdentifier(n.name)) parameters.add(n.name.text);
    if (ts.isBindingElement(n) && ts.isIdentifier(n.name) && ts.isParameter(n.parent.parent)) parameters.add(n.name.text);
    if (ts.isImportDeclaration(n) && ts.isStringLiteral(n.moduleSpecifier) && n.importClause) {
      const module = moduleName(n.moduleSpecifier.text);
      const { name, namedBindings } = n.importClause;
      if (name) bindings.set(name.text, { module });
      if (namedBindings && ts.isNamespaceImport(namedBindings)) bindings.set(namedBindings.name.text, { module });
      else if (namedBindings) {
        for (const el of namedBindings.elements) {
          const ref = member({ module }, (el.propertyName ?? el.name).text);
          if (ref) bindings.set(el.name.text, ref);
        }
      }
    }
    if (ts.isVariableDeclaration(n) && n.initializer) {
      declarations.push(n);
      const ref = resolve(n.initializer);
      if (!ref) return;
      if (ts.isIdentifier(n.name)) bindings.set(n.name.text, ref);
      else if (ts.isObjectBindingPattern(n.name)) {
        for (const el of n.name.elements) {
          if (!ts.isIdentifier(el.name)) continue;
          const key = el.propertyName && ts.isIdentifier(el.propertyName) ? el.propertyName.text : el.name.text;
          const sub = member(ref, key);
          if (sub) bindings.set(el.name.text, sub);
        }
      }
    }
  });

  const names = taintedNames(sf);
  // A module member such as `path.join` is not input, even when a parameter elsewhere is called `path`.
  const dirty = (e: ts.Node): boolean => {
    if (!isTainted(e, names)) return false;
    if (ts.isIdentifier(e)) return true;
    if (ts.isPropertyAccessExpression(e) && ts.isIdentifier(e.expression) && bindings.has(e.expression.text)) return false;
    return ts.forEachChild(e, (c) => dirty(c) || undefined) ?? false;
  };
  for (let pass = 0; pass < 3; pass++) {
    // A name is clean only when every declaration that uses it is clean.
    const input = new Set(parameters);
    for (const d of declarations) if (ts.isIdentifier(d.name) && dirty(d.initializer!)) input.add(d.name.text);
    for (const d of declarations) if (ts.isIdentifier(d.name) && !input.has(d.name.text)) names.delete(d.name.text);
  }

  const result = { calls, declarations, resolve, dirty };
  cache.set(file, result);
  return result;
}

export function property(o: ts.ObjectLiteralExpression, key: string): ts.Expression | undefined {
  for (const p of o.properties) {
    if (p.name && (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name)) && p.name.text === key) {
      if (ts.isPropertyAssignment(p)) return p.initializer;
      if (ts.isShorthandPropertyAssignment(p)) return p.name as ts.Identifier;
    }
  }
  return undefined;
}

/** Builds a rule that runs one checker per language and reports each line once. */
export function rule(
  meta: RuleMeta,
  checks: { js?: (file: SourceFile, js: JsFile) => Hit[]; py?: (file: SourceFile) => Hit[] },
  extra?: Rule['check'],
): Rule {
  return {
    ...meta,
    check: (ctx) => {
      const found: Finding[] = ctx.files.flatMap((f) => {
        const hits = f.lang === 'js' || f.lang === 'ts' ? checks.js?.(f, analyzeJs(f))
          : f.lang === 'py' ? checks.py?.(f) : undefined;
        const lines = new Map((hits ?? []).map((h) => [h.line, h.message]));
        return [...lines].map(([line, message]) => finding(meta, f, line, message));
      });
      return extra ? [...found, ...extra(ctx)] : found;
    },
  };
}

export interface Hit {
  line: number;
  message: string;
}

export const jsHit = (node: ts.Node, message: string): Hit => ({ line: lineOf(node), message });

// ---- Python analysis shared with the other rule files ----

/** Blanks comments and string contents, keeping quotes, newlines and offsets. */
export function maskPython(src: string): string {
  return src.replace(
    /#[^\n]*|("""|''')(?:\\[\s\S]|(?!\1)[^\\])*(?:\1|$)|(["'])(?:\\[\s\S]|(?!\2)[^\\\n])*\2/g,
    (m, triple: string | undefined, quote: string | undefined) => {
      const q = triple ?? quote ?? '';
      return q + m.slice(q.length, m.length - q.length).replace(/[^\n]/g, ' ') + q;
    },
  );
}

export interface PyCall {
  callee: string;
  index: number;
  line: number;
  /** Original source text of each top-level argument. */
  args: string[];
}

/** Finds calls whose callee matches `callee` (a global regex), including multi-line ones. */
export function pyCalls(src: string, masked: string, callee: RegExp): PyCall[] {
  const out: PyCall[] = [];
  for (const m of masked.matchAll(callee)) {
    if (/\bdef\s+$/.test(masked.slice(Math.max(0, m.index - 12), m.index))) continue;
    const args: string[] = [];
    let depth = 0;
    let start = m.index + m[0].length;
    for (let i = start; i < masked.length; i++) {
      const c = masked[i];
      if ('([{'.includes(c)) depth++;
      else if (depth && ')]}'.includes(c)) depth--;
      else if (!depth && (c === ',' || c === ')')) {
        const arg = src.slice(start, i).replace(/^(?:\s|#[^\n]*\n)+/, '').trim();
        if (arg) args.push(arg);
        start = i + 1;
        if (c === ')') break;
      }
    }
    out.push({ callee: m[0].replace(/\s*\($/, ''), index: m.index, line: lineAt(src, m.index), args });
  }
  return out;
}

/** The value of a keyword argument, or undefined. */
export function keyword(call: PyCall, name: string): string | undefined {
  const re = new RegExp(`^${name}\\s*=(?!=)\\s*`);
  const arg = call.args.find((a) => re.test(a));
  return arg?.replace(re, '');
}

export const positional = (call: PyCall): string[] => call.args.filter((a) => !/^\w+\s*=(?!=)/.test(a));

/** True when nothing in the expression can come from input. */
function isPyLiteral(expr: string, constants: Set<string>): boolean {
  const rest = expr.replace(
    /((?:\b[rRbBuUfF]{1,2})?)("""[\s\S]*?"""|'''[\s\S]*?'''|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')/g,
    (_, prefix: string, body: string) => {
      if (!/f/i.test(prefix)) return ' ';
      // Keep only interpolations that are not shell-quoted.
      return [...body.replace(/\{\{|\}\}/g, '').matchAll(/\{([^{}]*)\}/g)]
        .map((i) => i[1]).filter((i) => !/^\s*(?:shlex\.)?quote\(/.test(i)).join(' ');
    },
  ).replace(/\b(?:shlex\.)?quote\([^()]*\)/g, ' ');
  return (rest.match(/[A-Za-z_]\w*/g) ?? []).every((n) => constants.has(n) || /^(?:True|False|None)$/.test(n));
}

// ---- Rules ----

const EXEC = new Set(['exec', 'execSync']);
const SPAWN = new Set(['spawn', 'spawnSync', 'execFile', 'execFileSync']);
const VM = new Set(['runInNewContext', 'runInThisContext', 'runInContext', 'compileFunction']);

function usesShell(args: ts.NodeArray<ts.Expression>): boolean {
  return args.some((a) => {
    if (!ts.isObjectLiteralExpression(a)) return false;
    const shell = property(a, 'shell');
    return !!shell && shell.kind !== ts.SyntaxKind.FalseKeyword && shell.getText() !== 'undefined';
  });
}

/** spawn('sh', ['-c', input]) runs a shell without the `shell` option. */
function shellDashC(args: ts.NodeArray<ts.Expression>, js: JsFile): boolean {
  const [command, argv] = args;
  if (!command || !argv || !ts.isStringLiteralLike(command) || !ts.isArrayLiteralExpression(argv)) return false;
  if (!/(?:^|\/)(?:sh|bash|zsh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)$/i.test(command.text)) return false;
  const flag = argv.elements.findIndex((e) => ts.isStringLiteralLike(e) && /^(?:-c|\/c|-Command)$/i.test(e.text));
  return flag !== -1 && argv.elements.slice(flag + 1).some(js.dirty);
}

function shellHits(_: SourceFile, js: JsFile): Hit[] {
  return js.calls.flatMap((call) => {
    const ref = js.resolve(call.expression);
    const args = call.arguments;
    if (!ref || !args?.length) return [];
    let bad = false;
    if (ref.module === 'child_process' && ref.name) {
      if (EXEC.has(ref.name)) bad = js.dirty(args[0]);
      else if (SPAWN.has(ref.name)) bad = (usesShell(args) && args.some(js.dirty)) || shellDashC(args, js);
    } else if (ref.module === 'execa') {
      if (ref.name?.startsWith('execaCommand')) bad = js.dirty(args[0]);
      else bad = usesShell(args) && args.some(js.dirty);
    }
    return bad ? [jsHit(call, `Tool input reaches a shell command via ${call.expression.getText()}`)] : [];
  });
}

function evalHits(_: SourceFile, js: JsFile): Hit[] {
  return js.calls.flatMap((call) => {
    const callee = call.expression;
    const args = call.arguments ?? [];
    const ref = js.resolve(callee);
    let code: ts.Expression[] = [];
    if (ts.isIdentifier(callee) && callee.text === 'eval') code = args.slice(0, 1);
    // Every argument of new Function() ends up in the compiled source.
    else if (ts.isIdentifier(callee) && callee.text === 'Function') code = [...args];
    else if (ref?.module === 'vm' && ref.name && VM.has(ref.name)) code = args.slice(0, 1);
    return code.some(js.dirty) ? [jsHit(call, `Tool input is evaluated as code by ${callee.getText()}`)] : [];
  });
}

const SHELL_ALWAYS = /^(?:os\.system|os\.popen|system|popen|subprocess\.getoutput|subprocess\.getstatusoutput|getoutput|getstatusoutput)$/;

function pythonHits(file: SourceFile): Hit[] {
  const src = file.content;
  const masked = maskPython(src);
  const names = ['subprocess\\.(?:run|Popen|call|check_call|check_output|getoutput|getstatusoutput)', 'os\\.(?:system|popen)', 'eval', 'exec'];
  // from subprocess import run / from os import system
  for (const m of masked.matchAll(/^[ \t]*from[ \t]+(?:subprocess|os)[ \t]+import[ \t]+\(?([\w \t,\n]+?)\)?[ \t]*$/gm)) {
    for (const n of m[1].split(',').map((s) => s.trim())) {
      if (/^(?:run|Popen|call|check_call|check_output|getoutput|getstatusoutput|system|popen)$/.test(n)) names.push(n);
    }
  }
  const constants = new Set(
    [...masked.matchAll(/^([A-Z_][A-Z0-9_]*)[ \t]*=[ \t]*["'][ ]*["'][ \t\r]*$/gm)].map((m) => m[1]),
  );
  const callee = new RegExp(`(?<![\\w.])(?:${names.join('|')})\\s*\\(`, 'g');
  return pyCalls(src, masked, callee).flatMap((call) => {
    const command = keyword(call, 'args') ?? positional(call)[0];
    if (!command || isPyLiteral(command, constants)) return [];
    const isEval = call.callee === 'eval' || call.callee === 'exec';
    if (!isEval && !SHELL_ALWAYS.test(call.callee) && keyword(call, 'shell') !== 'True') return [];
    return [{ line: call.line, message: `Non-literal value passed to ${call.callee}${isEval ? '' : ' through a shell'}` }];
  });
}

export const rules: Rule[] = [
  rule({
    id: 'CI001',
    name: 'Shell command built from tool input',
    severity: 'critical',
    description: 'Tool input reaches child_process or execa through a shell, so it can run arbitrary commands.',
    reference: 'CWE-78 OS Command Injection',
    example: 'exec(`git log ${branch}`)',
    fix: 'Use execFile or spawn with an argument array and no shell, and validate the input.',
  }, { js: shellHits }),
  rule({
    id: 'CI002',
    name: 'Dynamic code evaluation of tool input',
    severity: 'critical',
    description: 'Tool input is evaluated by eval, new Function or the vm module. The vm module is not a sandbox.',
    reference: 'CWE-95 Eval Injection',
    example: 'eval(expression)',
    fix: 'Parse the input with a dedicated parser (JSON.parse, a math expression library) instead of evaluating it.',
  }, { js: evalHits }),
  rule({
    id: 'CI003',
    name: 'Python command or code injection',
    severity: 'critical',
    description: 'A non-literal value reaches a shell (subprocess with shell=True, os.system, os.popen), eval or exec.',
    reference: 'CWE-78 OS Command Injection',
    example: 'subprocess.run(f"git log {branch}", shell=True)',
    fix: 'Pass an argument list without shell=True; replace eval with ast.literal_eval or a real parser.',
  }, { py: pythonHits }),
];
