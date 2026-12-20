import type { SourceFile } from '../types.js';
import { lineAt } from '../rules/util.js';
import { calleeName, lineOf, parse, ts, walk } from './ast.js';

/** Text that an MCP server shows to the model. */
export interface Description {
  file: SourceFile;
  line: number;
  text: string;
}

const KEYS = new Set(['description', 'instructions']);
const REGISTRARS = new Set(['tool', 'prompt', 'resource']);

/** Static value of a string expression, including concatenations and templates. */
function stringValue(e: ts.Expression): string | undefined {
  if (ts.isStringLiteralLike(e)) return e.text;
  if (ts.isTemplateExpression(e)) {
    return e.head.text + e.templateSpans.map((s) => `\${}${s.literal.text}`).join('');
  }
  if (ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const left = stringValue(e.left);
    const right = stringValue(e.right);
    return left === undefined && right === undefined ? undefined : (left ?? '') + (right ?? '');
  }
  // ["line", "line"].join("\n")
  if (ts.isCallExpression(e) && calleeName(e) === 'join' && ts.isPropertyAccessExpression(e.expression)
    && ts.isArrayLiteralExpression(e.expression.expression)) {
    return e.expression.expression.elements.map((x) => stringValue(x) ?? '').join('\n');
  }
  return undefined;
}

function fromCode(file: SourceFile): Description[] {
  const out: Description[] = [];
  const add = (node: ts.Expression): void => {
    const text = stringValue(node);
    if (text) out.push({ file, line: lineOf(node), text });
  };
  walk(parse(file), (n) => {
    if (ts.isPropertyAssignment(n) && (ts.isIdentifier(n.name) || ts.isStringLiteral(n.name)) && KEYS.has(n.name.text)) {
      add(n.initializer);
    } else if (ts.isCallExpression(n)) {
      const name = calleeName(n);
      // server.tool("name", "description", ...)
      if (REGISTRARS.has(name) && n.arguments.length > 2) add(n.arguments[1]);
      // zod: z.string().describe("...")
      if (name === 'describe' && n.arguments.length === 1 && ts.isPropertyAccessExpression(n.expression)
        && /^z\b/.test(n.expression.expression.getText())) add(n.arguments[0]);
    }
  });
  return out;
}

const PY_DOCSTRING = /@[\w.]*\b(?:tool|prompt|resource)\b[^\n]*\n(?:\s*@[^\n]*\n)*\s*(?:async\s+)?def\s[^\n]*?(?:\([\s\S]*?\))[^\n]*:\s*\n\s*[rRuU]?("""|''')([\s\S]*?)\1/g;
const PY_KEYWORD = /\bdescription\s*=\s*[rRuU]?(?:("""|''')([\s\S]*?)\1|"((?:\\.|[^"\\\n])*)"|'((?:\\.|[^'\\\n])*)')/g;

function fromPython(file: SourceFile): Description[] {
  const out: Description[] = [];
  const add = (m: RegExpMatchArray, text: string): void => {
    out.push({ file, line: lineAt(file.content, m.index! + m[0].indexOf(text)), text });
  };
  for (const m of file.content.matchAll(PY_DOCSTRING)) if (m[2]) add(m, m[2]);
  for (const m of file.content.matchAll(PY_KEYWORD)) {
    const text = m[2] ?? m[3] ?? m[4];
    if (text) add(m, text);
  }
  return out;
}

/** JSON manifests that list tools or prompts. package.json descriptions are not shown to a model. */
function fromJson(file: SourceFile): Description[] {
  if (!/"(?:tools|prompts|inputSchema)"\s*:/.test(file.content)) return [];
  const out: Description[] = [];
  for (const m of file.content.matchAll(/"(?:description|instructions)"\s*:\s*("(?:\\.|[^"\\])*")/g)) {
    try {
      out.push({ file, line: lineAt(file.content, m.index!), text: JSON.parse(m[1]) });
    } catch { /* not valid JSON: nothing to read */ }
  }
  return out;
}

export function extractDescriptions(files: SourceFile[]): Description[] {
  return files.flatMap((f) => {
    if (f.lang === 'js' || f.lang === 'ts') return fromCode(f);
    if (f.lang === 'py') return fromPython(f);
    if (f.lang === 'json') return fromJson(f);
    return [];
  });
}
