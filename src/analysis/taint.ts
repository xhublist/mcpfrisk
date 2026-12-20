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
