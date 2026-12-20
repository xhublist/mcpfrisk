import { lineOf, parse, ts, walk } from '../analysis/ast.js';
import { isTainted, taintedNames, toolInput } from '../analysis/taint.js';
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
  /** True when the expression may carry input: any function parameter counts. */
  dirty(e: ts.Node): boolean;
  /** True when the expression provably carries MCP client input. */
  fromTool(e: ts.Node): boolean;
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

  const anyParameter = (names: Set<string>) => {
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
    return dirty;
  };
  const dirty = anyParameter(taintedNames(sf));
  const fromTool = toolInput(sf);

  const result = { calls, declarations, resolve, dirty, fromTool };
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
        const lines = new Map<number, Hit>();
        // One finding per line; a confirmed hit wins over an unconfirmed one.
        for (const h of hits ?? []) if (!lines.has(h.line) || !h.unconfirmed) lines.set(h.line, h);
        return [...lines.values()].map((h) => {
          if (!h.unconfirmed) return finding(meta, f, h.line, h.message);
          const severity = meta.id.startsWith('CI') ? 'medium' : 'low';
          return finding({ ...meta, severity }, f, h.line, `${h.message} (not confirmed to be tool input)`);
        });
      });
      return extra ? [...found, ...extra(ctx)] : found;
    },
  };
}

export interface Hit {
  line: number;
  message: string;
  /** The value is some function parameter, not provably MCP client input. */
  unconfirmed?: boolean;
}

export const jsHit = (node: ts.Node, message: string, unconfirmed = false): Hit =>
  ({ line: lineOf(node), message, unconfirmed });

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

export interface PyScope {
  start: number;
  end: number;
  params: string[];
  /** Source of the function with strings and comments blanked. */
  body: string;
  name: string;
}

export function pyFunctions(masked: string): PyScope[] {
  return [...masked.matchAll(/^([ \t]*)(?:async[ \t]+)?def[ \t]+(\w+)[ \t]*\(/gm)].map((m) => {
    const open = m.index + m[0].length;
    let i = open;
    for (let depth = 1; i < masked.length && depth; i++) {
      if ('([{'.includes(masked[i])) depth++;
      else if (')]}'.includes(masked[i])) depth--;
    }
    const params = splitTopLevel(masked.slice(open, i - 1))
      .map((p) => /^\s*\**(\w+)/.exec(p)?.[1] ?? '')
      .filter((p) => p && !/^(?:self|cls|ctx|context)$/.test(p));
    let end = masked.indexOf('\n', i);
    while (end !== -1) {
      const line = /^([ \t]*)(\S)?/.exec(masked.slice(end + 1, end + 400))!;
      if (line[2] && line[1].length <= m[1].length) break;
      end = masked.indexOf('\n', end + 1);
    }
    if (end === -1) end = masked.length;
    return { start: m.index, end, params, body: masked.slice(i, end), name: m[2] };
  });
}

function splitTopLevel(s: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < s.length; i++) {
    if ('([{'.includes(s[i])) depth++;
    else if (')]}'.includes(s[i])) depth--;
    else if (s[i] === ',' && !depth) {
      out.push(s.slice(start, i));
      start = i + 1;
    }
  }
  out.push(s.slice(start));
  return out;
}

/** True when the expression reads one of the names (not as an attribute or keyword name). */
export function mentions(expr: string, names: Set<string>): boolean {
  const code = maskPython(expr.replace(/\b[fF][rR]?(["'])((?:\\.|(?!\1)[^\\\n])*)\1/g,
    (_, __, body: string) => ` ${(body.match(/\{[^{}]*\}/g) ?? []).join(' ')} `))
    .replace(/\b(?:os\.path\.basename|basename|int|float|bool|len)\([^()]*\)/g, ' ');
  return [...code.matchAll(/(?<![\w.])[A-Za-z_]\w*(?!\w|\s*=(?!=))/g)].some((m) => names.has(m[0]));
}

/** Parameters of a function and the variables assigned from them. */
export function pyTainted(src: string, scope: PyScope): Set<string> {
  const names = new Set(scope.params);
  const body = src.slice(scope.end - scope.body.length, scope.end);
  const assignments = [...body.matchAll(/^[ \t]*(\w+)[ \t]*(?::[^=\n]+)?=(?!=)[ \t]*(.+)$/gm)];
  for (let pass = 0; pass < 3; pass++) {
    for (const [, name, value] of assignments) if (mentions(value, names)) names.add(name);
  }
  return names;
}

/** The function body followed by the bodies of the same-file functions it calls. */
export function pyReachable(scope: PyScope, all: PyScope[]): string {
  const called = all.filter((f) => f !== scope && new RegExp(`\\b${f.name}\\s*\\(`).test(scope.body));
  return [scope, ...called].map((f) => f.body).join('\n');
}

/** For each function, the parameters that carry MCP client input. */
export function pyToolInputs(src: string, masked: string, scopes: PyScope[]): Map<PyScope, Set<string>> {
  const decorator = /@(?:[\w.]+\.)?(?:tool|resource|prompt|call_tool|get_prompt|read_resource)\b(?:\([^@]*?\))?\s*(?:@[^\n]*\s*)*$/;
  const inputs = new Map(scopes.map((s) => [s, new Set(decorator.test(masked.slice(Math.max(0, s.start - 2000), s.start)) ? s.params : [])]));
  // Follow the input into same-file functions until nothing changes.
  for (let changed = true; changed;) {
    changed = false;
    for (const scope of scopes) {
      const tainted = pyTainted(src, { ...scope, params: [...inputs.get(scope)!] });
      if (!tainted.size) continue;
      for (const target of scopes) {
        const calls = pyCalls(src, masked, new RegExp(`(?:(?<![\\w.])|\\bself\\.)${target.name}\\s*\\(`, 'g'));
        for (const call of calls.filter((k) => k.index >= scope.start && k.index < scope.end)) {
          call.args.forEach((arg, i) => {
            const named = /^(\w+)\s*=(?!=)\s*/.exec(arg);
            const param = named ? named[1] : target.params[i];
            const set = inputs.get(target)!;
            if (target.params.includes(param) && !set.has(param) && mentions(arg.slice(named?.[0].length ?? 0), tainted)) {
              set.add(param);
              changed = true;
            }
          });
        }
      }
    }
  }
  return inputs;
}

/** Variables holding client input at `index`, including those of enclosing functions. */
export function pyToolNames(src: string, inputs: Map<PyScope, Set<string>>, index: number): Set<string> {
  const around = [...inputs].filter(([s]) => index >= s.start && index < s.end);
  return new Set(around.flatMap(([s, params]) => [...pyTainted(src, { ...s, params: [...params] })]));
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
function shellDashC(args: ts.NodeArray<ts.Expression>, dirty: JsFile['dirty']): boolean {
  const [command, argv] = args;
  if (!command || !argv || !ts.isStringLiteralLike(command) || !ts.isArrayLiteralExpression(argv)) return false;
  if (!/(?:^|\/)(?:sh|bash|zsh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)$/i.test(command.text)) return false;
  const flag = argv.elements.findIndex((e) => ts.isStringLiteralLike(e) && /^(?:-c|\/c|-Command)$/i.test(e.text));
  return flag !== -1 && argv.elements.slice(flag + 1).some(dirty);
}

function reachesShell(ref: Ref, args: ts.NodeArray<ts.Expression>, dirty: JsFile['dirty']): boolean {
  if (ref.module === 'child_process' && ref.name) {
    if (EXEC.has(ref.name)) return dirty(args[0]);
    return SPAWN.has(ref.name) && ((usesShell(args) && args.some(dirty)) || shellDashC(args, dirty));
  }
  if (ref.module !== 'execa') return false;
  return ref.name?.startsWith('execaCommand') ? dirty(args[0]) : usesShell(args) && args.some(dirty);
}

function shellHits(_: SourceFile, js: JsFile): Hit[] {
  return js.calls.flatMap((call) => {
    const ref = js.resolve(call.expression);
    const args = call.arguments;
    if (!ref || !args?.length || !reachesShell(ref, args, js.dirty)) return [];
    const message = `Input reaches a shell command via ${call.expression.getText()}`;
    return [jsHit(call, message, !reachesShell(ref, args, js.fromTool))];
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
    if (!code.some(js.dirty)) return [];
    return [jsHit(call, `Input is evaluated as code by ${callee.getText()}`, !code.some(js.fromTool))];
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
  const inputs = pyToolInputs(src, masked, pyFunctions(masked));
  return pyCalls(src, masked, callee).flatMap((call) => {
    const command = keyword(call, 'args') ?? positional(call)[0];
    if (!command || isPyLiteral(command, constants)) return [];
    const isEval = call.callee === 'eval' || call.callee === 'exec';
    if (!isEval && !SHELL_ALWAYS.test(call.callee) && keyword(call, 'shell') !== 'True') return [];
    const message = `Non-literal value passed to ${call.callee}${isEval ? '' : ' through a shell'}`;
    return [{ line: call.line, message, unconfirmed: !mentions(command, pyToolNames(src, inputs, call.index)) }];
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
