import ts from 'typescript';
import type { SourceFile } from '../types.js';

const cache = new WeakMap<SourceFile, ts.SourceFile>();

/** Parses a JS/TS file. The TypeScript parser only reads text; nothing is executed. */
export function parse(file: SourceFile): ts.SourceFile {
  let tree = cache.get(file);
  if (!tree) {
    const kind = /\.[jt]sx$/.test(file.path)
      ? ts.ScriptKind.TSX
      : file.lang === 'ts' ? ts.ScriptKind.TS : ts.ScriptKind.JS;
    tree = ts.createSourceFile(file.path, file.content, ts.ScriptTarget.Latest, true, kind);
    cache.set(file, tree);
  }
  return tree;
}

export function walk(node: ts.Node, visit: (n: ts.Node) => void): void {
  // Explicit stack: minified bundles nest deeply enough to overflow recursion.
  const stack: ts.Node[] = [node];
  while (stack.length) {
    const current = stack.pop()!;
    visit(current);
    const children: ts.Node[] = [];
    ts.forEachChild(current, (c) => void children.push(c));
    for (let i = children.length - 1; i >= 0; i--) stack.push(children[i]);
  }
}

export function lineOf(node: ts.Node): number {
  const sf = node.getSourceFile();
  return sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
}

/** Name of the called function: `exec` for both `exec(x)` and `cp.exec(x)`. */
export function calleeName(call: ts.CallExpression | ts.NewExpression): string {
  const e = call.expression;
  if (ts.isIdentifier(e)) return e.text;
  if (ts.isPropertyAccessExpression(e)) return e.name.text;
  return '';
}

export { ts };
