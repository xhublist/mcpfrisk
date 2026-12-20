import { describe, expect, it } from 'vitest';
import { rules } from '../src/rules/supply-chain.js';
import { file, run } from './helpers.js';

const check = (id: string, path: string, content: string) => run(rules, id, { files: [file(path, content)] });
const pkg = (body: object) => JSON.stringify(body, null, 2);

describe('SC001', () => {
  it('flags install scripts', () => {
    const json = pkg({ scripts: { preinstall: 'a', postinstall: 'node x.js' } });
    expect(check('SC001', 'package.json', json)).toHaveLength(2);
  });
  it('accepts build and prepare scripts', () => {
    expect(check('SC001', 'package.json', pkg({ scripts: { prepare: 'tsc', build: 'tsc' } }))).toEqual([]);
  });
});

describe('SC002', () => {
  it.each([
    ['package.json', pkg({ dependencies: { expresss: '1.0.0' } })],
    ['package.json', pkg({ dependencies: { loadsh: '1.0.0' } })],
    ['package.json', pkg({ dependencies: { 'modelcontextprotocol-sdk': '1.0.0' } })],
    ['package.json', pkg({ devDependencies: { '@modelcontextprotocl/sdk': '1.0.0' } })],
    ['package.json', pkg({ dependencies: { crossenv: '1.0.0' } })],
    ['requirements.txt', 'reqeusts==2.0.0\n'],
    ['pyproject.toml', '[project]\ndependencies = [\n  "httpx[http2]>=1,<2",\n  "fastmpc==1.0",\n]\n'],
  ])('flags a look-alike in %s', (path, content) => {
    expect(check('SC002', path, content)).toHaveLength(1);
  });

  it.each([
    ['package.json', pkg({ dependencies: { express: '1', preact: '1', nuxt: '1', tslint: '1', args: '1', '@types/expres': '1' } })],
    ['package.json', pkg({ dependencies: { '@modelcontextprotocol/sdk': '1', vua: '1', 'lodash-es': '1' } })],
    ['requirements.txt', '# reqeusts\n-r base.txt\nPython_Dotenv==1.0\nbeautifulsoup4==4\nboto==2\n'],
  ])('accepts legitimate names in %s', (path, content) => {
    expect(check('SC002', path, content)).toEqual([]);
  });
});

describe('SC003', () => {
  it('reports one finding listing every loose npm dependency', () => {
    const json = pkg({ dependencies: { a: '*', b: 'latest', c: '>=1.0.0', d: 'github:u/r', e: '^1.0.0' } });
    const found = check('SC003', 'package.json', json);
    expect(found).toHaveLength(1);
    expect(found[0].message).toBe('Unpinned dependencies: a, b, c, d');
  });

  it.each([
    ['requirements.txt', 'requests\nflask>=2\n'],
    ['pyproject.toml', '[project]\ndependencies = ["requests", "flask>=2"]\n'],
    ['pyproject.toml', '[tool.poetry.dependencies]\npython = ">=3.10"\nrequests = "*"\n'],
  ])('flags loose versions in %s', (path, content) => {
    expect(check('SC003', path, content)).toHaveLength(1);
  });

  it.each([
    ['package.json', pkg({
      dependencies: {
        a: '^1.0.0', b: '~2.0.0', c: '1.2.3', d: '>=1 <2', e: 'workspace:*', f: 'file:../f',
        g: 'git+https://h/r.git#0123abc',
      },
      peerDependencies: { react: '>=18' },
    })],
    ['requirements.txt', '--index-url https://pypi.org/simple\n-e .\nrequests==2.31.0  # http\nflask~=3.0\n'],
    ['pyproject.toml', '[project]\nname = "x"\nrequires-python = ">=3.10"\ndependencies = ["a>=1,<2", "b==1", "c[x]~=2.0"]\nkeywords = ["mcp"]\n'],
  ])('accepts bounded versions in %s', (path, content) => {
    expect(check('SC003', path, content)).toEqual([]);
  });
});
