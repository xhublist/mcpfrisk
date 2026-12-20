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

/** True when the expression reads a tainted name outside a sanitizer call. */
export function isTainted(expr: ts.Node, tainted: Set<string>): boolean {
  if (ts.isIdentifier(expr)) return tainted.has(expr.text);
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

/**
 * Names that provably come from the MCP client: parameters of registered
 * handlers, `request.params`, what is assigned from them, and parameters of
 * same-file functions called with them. A subset of what taintedNames covers.
 */
export function toolInputNames(sf: ts.SourceFile): Set<string> {
  const names = new Set<string>();
  const functions = new Map<string, ts.SignatureDeclaration>();
  const handlers: ts.Node[] = [];
  const declarations: { name: ts.BindingName; value: ts.Expression }[] = [];
  const calls: ts.CallExpression[] = [];
  const addBinding = (b: ts.BindingName): void => {
    if (ts.isIdentifier(b)) {
      if (!CONTEXT.test(b.text)) names.add(b.text);
    } else for (const el of b.elements) if (ts.isBindingElement(el)) addBinding(el.name);
  };

  walk(sf, (n) => {
    if (ts.isFunctionDeclaration(n) && n.name) functions.set(n.name.text, n);
    if (ts.isMethodDeclaration(n) && ts.isIdentifier(n.name)) {
      functions.set(n.name.text, n);
      if (/^(?:handler|execute)$/.test(n.name.text)) handlers.push(n);
    }
    if (ts.isVariableDeclaration(n) && n.initializer) {
      const init = n.initializer;
      if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
        if (ts.isIdentifier(n.name)) functions.set(n.name.text, init);
      } else declarations.push({ name: n.name, value: init });
    }
    if (ts.isForOfStatement(n) && ts.isVariableDeclarationList(n.initializer)) {
      declarations.push({ name: n.initializer.declarations[0].name, value: n.expression });
    }
    if (ts.isPropertyAssignment(n) && /^(?:handler|execute)$/.test(n.name.getText())) handlers.push(n.initializer);
    if (ts.isShorthandPropertyAssignment(n) && /^(?:handler|execute)$/.test(n.name.text)) handlers.push(n.name);
    if (ts.isPropertyAccessExpression(n) && n.getText() === 'request.params') names.add('request');
    if (ts.isCallExpression(n)) {
      calls.push(n);
      if (REGISTRARS.has(calleeName(n))) handlers.push(...n.arguments);
    }
  });

  for (const h of handlers) {
    const fn = ts.isIdentifier(h) ? functions.get(h.text) : ts.isFunctionLike(h) ? h : undefined;
    for (const p of fn?.parameters ?? []) addBinding(p.name);
  }

  // Iterate so that chains through variables and helper functions are followed.
  for (let size = -1; size !== names.size;) {
    size = names.size;
    for (const d of declarations) if (isTainted(d.value, names)) addBinding(d.name);
    for (const call of calls) {
      const fn = functions.get(calleeName(call));
      call.arguments.forEach((arg, i) => {
        const parameter = fn?.parameters[i];
        if (parameter && isTainted(arg, names)) addBinding(parameter.name);
      });
      // args.paths.map((p) => ...)
      if (ts.isPropertyAccessExpression(call.expression) && isTainted(call.expression.expression, names)) {
        for (const a of call.arguments) if (ts.isFunctionLike(a) && a.parameters[0]) addBinding(a.parameters[0].name);
      }
    }
  }
  return names;
}
