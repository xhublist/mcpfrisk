import { describe, expect, it } from 'vitest';
import { rules } from '../src/rules/command-injection.js';
import { file, run } from './helpers.js';

const count = (id: string, path: string, code: string) => run(rules, id, { files: [file(path, code)] }).length;
const cp = 'import { exec, execFile, spawn } from "child_process";\n';
const fn = (body: string) => `async function h({ input }: { input: string }) {\n${body}\n}`;

describe('CI001', () => {
  it.each([
    ['exec template', cp + fn('exec(`git log ${input}`);')],
    ['namespace', 'import * as cp from "node:child_process";\n' + fn('cp.execSync("ls " + input);')],
    ['require', 'const { exec: run } = require("child_process");\n' + fn('run(input);')],
    ['inline require', fn('require("child_process").exec(input);')],
    ['promisify', cp + 'const sh = promisify(exec);\n' + fn('await sh(`ping ${input}`);')],
    ['spawn shell', cp + fn('spawn("git", ["log", input], { shell: true });')],
    ['execFile shell', cp + fn('execFile(input, { shell: "/bin/sh" });')],
    ['sh -c', cp + fn('spawn("sh", ["-c", `echo ${input}`]);')],
    ['execaCommand', 'import { execaCommand } from "execa";\n' + fn('await execaCommand(input);')],
    ['execa shell', 'import { execa } from "execa";\n' + fn('await execa("ls", [input], { shell: true });')],
  ])('flags %s', (_, code) => {
    expect(count('CI001', 'a.ts', code)).toBe(1);
  });

  it('keeps a name tainted when another scope declares it from a literal', () => {
    const bad = 'function a(b: string) { const cmd = `git ${b}`; exec(cmd); }\n';
    const good = 'function c() { const cmd = "git status"; return cmd; }\n';
    expect(count('CI001', 'a.ts', cp + bad + good)).toBe(1);
    expect(count('CI001', 'a.ts', cp + good + bad)).toBe(1);
  });

  it.each([
    ['constant command', cp + fn('exec("git status");')],
    ['argument array', cp + fn('execFile("git", ["log", input]); spawn("git", [input], { shell: false });')],
    ['sanitized', cp + fn('exec(`head -n ${Number(input)} log`);')],
    ['regex exec', fn('const m = /a+/.exec(input); const re = new RegExp("x"); re.exec(input);')],
    ['db exec', 'import db from "./db.js";\n' + fn('db.exec(input);')],
    ['execa array', 'import { execa } from "execa";\n' + fn('await execa("git", ["log", input]);')],
  ])('accepts %s', (_, code) => {
    expect(count('CI001', 'a.ts', code)).toBe(0);
  });
});

describe('CI002', () => {
  it.each([
    ['eval', fn('return eval(input);')],
    ['new Function', fn('return new Function("x", input)(1);')],
    ['vm', 'import vm from "node:vm";\n' + fn('vm.runInNewContext(input, {});')],
  ])('flags %s', (_, code) => {
    expect(count('CI002', 'a.ts', code)).toBe(1);
  });

  it('accepts literals and unrelated eval methods', () => {
    expect(count('CI002', 'a.ts', fn('eval("1 + 1"); model.eval(input); JSON.parse(input);'))).toBe(0);
  });
});

describe('CI003', () => {
  const py = (body: string) => `import os, subprocess\ndef h(cmd: str):\n    ${body}\n`;

  it.each([
    ['shell=True', 'subprocess.run(f"ls {cmd}", shell=True)'],
    ['os.system', 'os.system("ls " + cmd)'],
    ['os.popen', 'os.popen(cmd).read()'],
    ['eval', 'return eval(cmd)'],
    ['exec', 'exec(cmd)'],
    ['imported name', 'from subprocess import check_output\n    check_output(cmd, shell=True)'],
  ])('flags %s', (_, body) => {
    expect(count('CI003', 'a.py', py(body))).toBe(1);
  });

  it('reports the first line of a multi-line call', () => {
    const found = run(rules, 'CI003', { files: [file('a.py', py('subprocess.run(\n        cmd,  # )\n        shell=True,\n    )'))] });
    expect(found.map((f) => f.line)).toEqual([3]);
  });

  it.each([
    ['literal command', 'subprocess.run("ls -l", shell=True); os.system("clear")'],
    ['argument list', 'subprocess.run(["ls", cmd]); subprocess.run([cmd], shell=False)'],
    ['quoted input', 'subprocess.run(f"ls {shlex.quote(cmd)}", shell=True)'],
    ['comment and docstring', '"""Never call os.system(cmd) here."""\n    # eval(cmd)\n    return "exec(cmd)"'],
    ['method named eval/exec', 'model.eval(); session.exec(cmd); ast.literal_eval(cmd)'],
  ])('accepts %s', (_, body) => {
    expect(count('CI003', 'a.py', py(body))).toBe(0);
  });
});

describe('confidence tiers', () => {
  const severity = (id: string, path: string, code: string) => run(rules, id, { files: [file(path, code)] })
    .map((f) => [f.severity, f.message.endsWith('(not confirmed to be tool input)')]);

  it.each([
    ['inline handler', 'server.tool("x", {}, async ({ host }) => { exec(`ping ${host}`); });'],
    ['named handler', 'async function ping(args) { exec(args.host); }\nserver.registerTool("x", {}, ping);'],
    ['request.params', 'server.setRequestHandler(S, async (request) => { const { host } = request.params.arguments; exec(host); });'],
    ['helper of a handler', 'const go = (target) => exec(target);\nserver.tool("x", {}, async (a) => go(a.host));'],
    ['execute property', 'server.addTool({ name: "x", execute: async (a) => exec(a.host) });'],
  ])('keeps critical for %s', (_, code) => {
    expect(severity('CI001', 'a.ts', cp + code)).toEqual([['critical', false]]);
  });

  it('lowers an internal helper to medium', () => {
    expect(severity('CI001', 'a.ts', cp + 'export function open(target) { exec(`open ${target}`); }')).toEqual([['medium', true]]);
    expect(severity('CI002', 'a.ts', 'export const calc = (s) => eval(s);')).toEqual([['medium', true]]);
  });

  it('applies the same tiers to Python', () => {
    const tool = '@mcp.tool()\ndef a(host: str):\n    run(host)\ndef run(h):\n    os.system("ping " + h)\n';
    expect(severity('CI003', 'a.py', tool)).toEqual([['critical', false]]);
    expect(severity('CI003', 'a.py', 'def run(h):\n    os.system("ping " + h)\n')).toEqual([['medium', true]]);
  });
});
