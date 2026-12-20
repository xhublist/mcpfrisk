import { calleeName, ts, walk } from './ast.js';

/** Calls that turn input into a value that cannot carry a payload. */
const SANITIZERS = new Set(['Number', 'parseInt', 'parseFloat', 'Boolean', 'basename', 'encodeURIComponent', 'quote']);

/**
 * Names that may hold tool input: function parameters (including destructured
 * ones) and variables assigned from them. Deliberately file-wide and
 * over-approximate; it has no data flow between files.
 */
export function taintedNames(sf: ts.SourceFile): Set<string> {
  const names = new Set<string>();
  const declarations: ts.VariableDeclaration[] = [];
  const addBinding = (b: ts.BindingName): void => {
    if (ts.isIdentifier(b)) names.add(b.text);
    else for (const el of b.elements) if (ts.isBindingElement(el)) addBinding(el.name);
  };
  walk(sf, (n) => {
    if (ts.isParameter(n)) addBinding(n.name);
    if (ts.isVariableDeclaration(n) && n.initializer) declarations.push(n);
  });
  // Iterate so that chains (a = input; b = a) are followed.
  for (let pass = 0; pass < 3; pass++) {
    for (const d of declarations) {
      const init = d.initializer!;
      // A function value is not itself input.
      if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) continue;
      if (isTainted(init, names)) addBinding(d.name);
    }
  }
  return names;
}

/** True when the expression reads a tainted identifier outside a sanitizer call. */
export function isTainted(expr: ts.Node, tainted: Set<string> | ((id: ts.Identifier) => boolean)): boolean {
  if (ts.isIdentifier(expr)) return typeof tainted === 'function' ? tainted(expr) : tainted.has(expr.text);
  if ((ts.isCallExpression(expr) || ts.isNewExpression(expr)) && SANITIZERS.has(calleeName(expr))) return false;
  if (ts.isPropertyAccessExpression(expr)) return isTainted(expr.expression, tainted);
  if (ts.isPropertyAssignment(expr)) return isTainted(expr.initializer, tainted);
  if (ts.isArrowFunction(expr) || ts.isFunctionExpression(expr)) return false;
  return ts.forEachChild(expr, (c) => isTainted(c, tainted) || undefined) ?? false;
}

const REGISTRARS = new Set([
  'tool', 'registerTool', 'addTool', 'setRequestHandler', 'registerPrompt', 'prompt', 'resource', 'registerResource',
]);
/** Parameters that carry the server context, not client input. */
const CONTEXT = /^(?:extra|ctx|context)$/;

const isBlockScope = (n: ts.Node): boolean => ts.isSourceFile(n) || ts.isBlock(n) || ts.isModuleBlock(n)
  || ts.isCaseBlock(n) || ts.isForStatement(n) || ts.isForOfStatement(n) || ts.isForInStatement(n) || ts.isCatchClause(n);

function enclosing(node: ts.Node, matches: (n: ts.Node) => boolean): ts.Node {
  let n = node.parent;
  while (n.parent && !matches(n)) n = n.parent;
  return n;
}

/**
 * True for expressions that provably read input sent by the MCP client:
 * parameters of registered handlers, `request.params`, what is assigned from
 * them, and parameters of same-file functions called with them. Identifiers are
 * resolved lexically, so equal names in unrelated scopes stay apart.
 */
export function toolInput(sf: ts.SourceFile): (expr: ts.Node) => boolean {
  const scopes = new Map<ts.Node, Map<string, ts.Identifier>>();
  const functions = new Map<ts.Identifier, ts.SignatureDeclaration>();
  const methods = new Map<string, ts.SignatureDeclaration>();
  const handlers: { node: ts.Node; inputs: number }[] = [];
  const declarations: { name: ts.BindingName; value: ts.Expression }[] = [];
  const calls: ts.CallExpression[] = [];
  const requests: ts.Identifier[] = [];

  const declare = (name: ts.BindingName, scope: ts.Node): void => {
    if (!ts.isIdentifier(name)) {
      for (const el of name.elements) if (ts.isBindingElement(el)) declare(el.name, scope);
      return;
    }
    let table = scopes.get(scope);
    if (!table) scopes.set(scope, table = new Map());
    table.set(name.text, name);
  };

  walk(sf, (n) => {
    if (ts.isParameter(n)) declare(n.name, n.parent);
    if (ts.isFunctionDeclaration(n) && n.name) {
      declare(n.name, enclosing(n, isBlockScope));
      functions.set(n.name, n);
    }
    if (ts.isMethodDeclaration(n) && ts.isIdentifier(n.name)) {
      methods.set(n.name.text, n);
      if (/^(?:handler|execute)$/.test(n.name.text)) handlers.push({ node: n, inputs: 1 });
    }
    if (ts.isVariableDeclaration(n)) {
      const list = n.parent;
      const isVar = ts.isVariableDeclarationList(list) && !(list.flags & ts.NodeFlags.BlockScoped);
      declare(n.name, ts.isCatchClause(list) ? list : enclosing(n, isVar ? (s) => ts.isFunctionLike(s) : isBlockScope));
      const init = n.initializer;
      if (init && (ts.isArrowFunction(init) || ts.isFunctionExpression(init))) {
        if (ts.isIdentifier(n.name)) functions.set(n.name, init);
      } else if (init) declarations.push({ name: n.name, value: init });
    }
    if (ts.isForOfStatement(n) && ts.isVariableDeclarationList(n.initializer)) {
      declarations.push({ name: n.initializer.declarations[0].name, value: n.expression });
    }
    if (ts.isPropertyAssignment(n) && /^(?:handler|execute)$/.test(n.name.getText())) {
      handlers.push({ node: n.initializer, inputs: 1 });
    }
    if (ts.isShorthandPropertyAssignment(n) && /^(?:handler|execute)$/.test(n.name.text)) {
      handlers.push({ node: n.name, inputs: 1 });
    }
    if (ts.isPropertyAccessExpression(n) && ts.isIdentifier(n.expression) && n.getText() === 'request.params') {
      requests.push(n.expression);
    }
    if (ts.isCallExpression(n)) {
      calls.push(n);
      const name = calleeName(n);
      // Resource callbacks receive (uri, variables, extra); the others (args, extra).
      if (REGISTRARS.has(name)) {
        for (const a of n.arguments) handlers.push({ node: a, inputs: /resource/i.test(name) ? 2 : 1 });
      }
    }
  });

  const resolved = new Map<ts.Identifier, ts.Identifier | undefined>();
  const bindingOf = (id: ts.Identifier): ts.Identifier | undefined => {
    if (!resolved.has(id)) {
      let found: ts.Identifier | undefined;
      for (let n: ts.Node | undefined = id; n && !found; n = n.parent) found = scopes.get(n)?.get(id.text);
      resolved.set(id, found);
    }
    return resolved.get(id);
  };

  const inputs = new Set<ts.Identifier>();
  const isInput = (id: ts.Identifier): boolean => {
    const binding = bindingOf(id);
    return !!binding && inputs.has(binding);
  };
  const carries = (expr: ts.Node): boolean => isTainted(expr, isInput);
  const mark = (name: ts.BindingName): void => {
    if (ts.isIdentifier(name)) {
      if (!CONTEXT.test(name.text)) inputs.add(name);
    } else for (const el of name.elements) if (ts.isBindingElement(el)) mark(el.name);
  };
  const functionNamed = (e: ts.Node): ts.SignatureDeclaration | undefined => {
    if (ts.isIdentifier(e)) {
      const binding = bindingOf(e);
      return binding && functions.get(binding);
    }
    return ts.isPropertyAccessExpression(e) && e.expression.kind === ts.SyntaxKind.ThisKeyword
      ? methods.get(e.name.text) : undefined;
  };

  for (const id of requests) {
    const binding = bindingOf(id);
    if (binding) inputs.add(binding);
  }
  for (const { node, inputs: count } of handlers) {
    const fn = ts.isFunctionLike(node) ? node : functionNamed(node);
    for (const p of fn?.parameters.slice(0, count) ?? []) mark(p.name);
  }

  // Iterate so that chains through variables and helper functions are followed.
  for (let size = -1; size !== inputs.size;) {
    size = inputs.size;
    for (const d of declarations) if (carries(d.value)) mark(d.name);
    for (const call of calls) {
      const fn = functionNamed(call.expression);
      call.arguments.forEach((arg, i) => {
        const parameter = fn?.parameters[i];
        if (parameter && carries(arg)) mark(parameter.name);
      });
      // args.paths.map((p) => ...)
      if (ts.isPropertyAccessExpression(call.expression) && carries(call.expression.expression)) {
        for (const a of call.arguments) if (ts.isFunctionLike(a) && a.parameters[0]) mark(a.parameters[0].name);
      }
    }
  }
  return carries;
}
