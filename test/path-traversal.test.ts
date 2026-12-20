import { describe, expect, it } from 'vitest';
import { rules } from '../src/rules/path-traversal.js';
import { file, run } from './helpers.js';

const count = (id: string, path: string, code: string) => run(rules, id, { files: [file(path, code)] }).length;
const imports = 'import fs from "node:fs/promises";\nimport path from "node:path";\nconst ROOT = "/srv/data";\n';

describe('PT001', () => {
  it.each([
    ['direct read', 'async function h({ file }) { return fs.readFile(file, "utf8"); }'],
    ['join without check', 'async function h(a) { const p = path.join(ROOT, a.name); await fs.unlink(p); }'],
    ['resolve without check', 'async function h(name) { return fs.readdir(path.resolve(ROOT, name)); }'],
    ['promises alias', 'import { promises as disk } from "fs";\nconst h = (p) => disk.rm(p);'],
    ['named sync import', 'import { createReadStream } from "fs";\nconst h = (p) => createReadStream(p);'],
    ['unrelated resolve and startsWith', 'async function h(p) { await Promise.resolve(); if (p.startsWith("x")) return; return fs.readFile(p); }'],
  ])('flags %s', (_, code) => {
    expect(count('PT001', 'a.ts', imports + code)).toBe(1);
  });

  it.each([
    ['inline guard', 'async function h(name) { const p = path.resolve(ROOT, name); if (!p.startsWith(ROOT + path.sep)) throw 1; return fs.readFile(p); }'],
    ['relative guard', 'async function h(name) { if (path.relative(ROOT, name).startsWith("..")) throw 1; return fs.readFile(name); }'],
    ['helper guard with nested handler', `async function validatePath(p) { const r = await fs.realpath(path.resolve(p)); if (!r.startsWith(ROOT)) throw 1; return r; }
server.setRequestHandler(S, async (req) => { switch (req.name) { case "read": { const p = await validatePath(req.path); return fs.readFile(p); } } });`],
    ['allowlist', 'const h = (name) => { if (!ALLOWED.has(name)) throw 1; return fs.readFile(name); };'],
    ['basename', 'const h = (name) => fs.readFile(path.join(ROOT, path.basename(name)));'],
    ['constant path next to a param called path', 'const g = ({ path }) => path;\nconst h = () => fs.readFile(path.join(ROOT, "x.json"));'],
    ['non-fs object', 'const h = (k) => { cache.readFile(k); store.open(k); };'],
  ])('accepts %s', (_, code) => {
    expect(count('PT001', 'a.ts', imports + code)).toBe(0);
  });
});

describe('PT002', () => {
  const py = (body: string) => `import os\nfrom pathlib import Path\nROOT = "/srv"\n@mcp.tool()\ndef read(name: str) -> str:\n    ${body}\n`;

  it.each([
    ['open', 'return open(os.path.join(ROOT, name)).read()'],
    ['os.remove', 'os.remove(name)'],
    ['pathlib inline', 'return Path(ROOT, name).read_text()'],
    ['pathlib variable', 'target = Path(ROOT) / name\n    return target.read_text()'],
    ['parenthesised pathlib', 'return (Path(ROOT) / name).read_text()'],
    ['resolve without check', 'return open(os.path.realpath(name)).read()'],
  ])('flags %s', (_, body) => {
    expect(count('PT002', 'a.py', py(body))).toBe(1);
  });

  it.each([
    ['startswith guard', 'p = os.path.realpath(os.path.join(ROOT, name))\n    if not p.startswith(ROOT + os.sep):\n        raise ValueError()\n    return open(p).read()'],
    ['is_relative_to guard', 'p = (Path(ROOT) / name).resolve()\n    if not p.is_relative_to(ROOT):\n        raise ValueError()\n    return p.read_text()'],
    ['basename', 'return open(os.path.join(ROOT, os.path.basename(name))).read()'],
    ['constant path', 'with open("config.json", encoding=name) as fh:\n        return fh.read()'],
  ])('accepts %s', (_, body) => {
    expect(count('PT002', 'a.py', py(body))).toBe(0);
  });

  it('follows a guard helper', () => {
    const code = 'def safe(p):\n    r = os.path.realpath(p)\n    assert r.startswith("/srv/")\n    return r\n\ndef read(name):\n    return open(safe(name)).read()\n';
    expect(count('PT002', 'a.py', code)).toBe(0);
  });
});

describe('confidence tiers', () => {
  const severity = (id: string, path: string, code: string) =>
    run(rules, id, { files: [file(path, code)] }).map((f) => f.severity);

  it('is high for tool input and low for other parameters', () => {
    expect(severity('PT001', 'a.ts', imports + 'server.tool("r", {}, async ({ name }) => fs.readFile(name));')).toEqual(['high']);
    expect(severity('PT001', 'a.ts', imports + 'export const load = (dir) => fs.readFile(dir);')).toEqual(['low']);
    expect(severity('PT002', 'a.py', '@mcp.tool()\ndef r(name):\n    return open(name).read()\n')).toEqual(['high']);
    expect(severity('PT002', 'a.py', 'def load(name):\n    return open(name).read()\n')).toEqual(['low']);
  });
});
