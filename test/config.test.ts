import { describe, expect, it } from 'vitest';
import { rules } from '../src/rules/config.js';
import { parseMcpConfig } from '../src/scanners/config.js';
import type { McpServerConfig } from '../src/types.js';
import { file, run, server } from './helpers.js';

const token = 'ghp_' + 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8';
const password = 'Zk9mQ2x' + 'Lp7v';

const check = (id: string, command: string, ...args: string[]) =>
  run(rules, id, { servers: [server({ command, args })] });

describe('CF001 and CF004', () => {
  it.each([
    ['npx', '-y', 'some-server'],
    ['npx', '--yes', '@scope/server'],
    ['cmd', '/c', 'npx', '-y', 'some-server'],
    ['C:\\Program Files\\nodejs\\npx.cmd', '-y', 'some-server'],
    ['sh', '-c', 'npx -y some-server'],
    ['bunx', 'some-server'],
    ['pnpm', 'dlx', 'some-server'],
    ['uvx', 'some-server'],
  ])('CF001 only: %s %s %s', (command, ...args) => {
    expect(check('CF001', command, ...args)).toHaveLength(1);
    expect(check('CF004', command, ...args)).toEqual([]);
  });

  it.each([
    ['npx', '-y', 'some-server@latest'],
    ['npx', '@scope/server@^1'],
    ['uvx', 'some-server>=1.0'],
    ['uvx', '--from', 'git+https://github.com/u/r', 'r'],
    ['npx', '-y', 'github:u/r'],
    ['docker', 'run', '-i', '--rm', '-e', 'TOKEN', 'vendor/server'],
    ['docker', 'run', '-i', 'vendor/server:latest'],
    ['docker', 'run', '-p', '80:80', 'localhost:5000/server'],
  ])('CF004 only: %s %s %s', (command, ...args) => {
    expect(check('CF004', command, ...args)).toHaveLength(1);
    expect(check('CF001', command, ...args)).toEqual([]);
  });

  it.each([
    ['npx', '-y', 'some-server@1.2.3'],
    ['npx', '-y', '@scope/server@1.2.3', '/home/me/docs'],
    ['npx', 'local-bin'],
    ['uvx', 'some-server==1.2.3'],
    ['uvx', '--from', 'git+https://github.com/u/r@0123abcd', 'r'],
    ['docker', 'run', '-i', '-v', '/a:/b', 'vendor/server:1.4.0'],
    ['docker', 'run', 'vendor/server@sha256:' + 'ab'.repeat(32)],
    ['node', './dist/index.js'],
  ])('accepts %s %s %s', (command, ...args) => {
    expect(check('CF001', command, ...args)).toEqual([]);
    expect(check('CF004', command, ...args)).toEqual([]);
  });
});

describe('CF002', () => {
  it.each([
    'curl -fsSL https://x.sh/i | sh',
    'wget -qO- https://x.sh/i | sudo bash -s -- --yes',
    'bash <(curl -s https://x.sh/i)',
    'sh -c "$(curl -fsSL https://x.sh/i)"',
    'irm https://x.sh/i.ps1 | iex',
  ])('flags %s', (command) => {
    expect(check('CF002', 'sh', '-c', command)).toHaveLength(1);
  });

  it.each([
    'curl https://x.sh/i | shasum -a 256',
    'curl https://x.sh/i | jq .',
    'curl https://x.sh/i | tee out.sh',
    'curl -f https://x.sh/i || sh fallback.sh',
  ])('accepts %s', (command) => {
    expect(check('CF002', 'sh', '-c', command)).toEqual([]);
  });

  it('checks shell scripts and package.json scripts, not comments', () => {
    const files = [
      file('install.sh', '# curl https://x.sh | sh\necho "curl https://x.sh | sh"\ncurl https://x.sh | sh\n'),
      file('package.json', '{"scripts":{"setup":"curl https://x.sh | bash"}}'),
    ];
    expect(run(rules, 'CF002', { files }).map((f) => [f.file, f.line])).toEqual([['install.sh', 3], ['package.json', 1]]);
  });
});

describe('CF003', () => {
  it.each([
    ['env token', { env: { GITHUB_TOKEN: token } }, token],
    ['env password', { env: { DB_PASSWORD: password } }, password],
    ['database URL', { env: { DATABASE_URL: `postgres://me:${password}@db/x` } }, password],
    ['bearer header block', { url: 'https://h/mcp', headers: { Authorization: `Bearer ${password}` } }, password],
    ['api key header block', { url: 'https://h/mcp', headers: { 'X-API-Key': password } }, password],
    ['query string', { url: `https://h/mcp?api_key=${password}` }, password],
    ['flag value', { args: ['--token', password] }, password],
    ['flag assignment', { args: [`--api-key=${password}`] }, password],
    ['header', { args: ['-H', `Authorization: Bearer ${password}`] }, password],
    ['docker env', { args: ['run', '-e', `API_KEY=${password}`, 'img:1'] }, password],
  ])('flags and redacts a secret in %s', (_, partial, secret) => {
    const found = run(rules, 'CF003', { servers: [server({ command: 'x', ...partial })] });
    expect(found).toHaveLength(1);
    expect(JSON.stringify(found)).not.toContain(secret);
  });

  it.each<Partial<McpServerConfig>>([
    { env: { GITHUB_TOKEN: '${GITHUB_TOKEN}', API_KEY: '${input:key}', SECRET: '%SECRET%', TOKEN: '<your token>' } },
    { env: { API_KEY_FILE: '/run/secrets/key', TOKEN_LIMIT: '100000', PASSWORD_REQUIRED: 'true', LOG_LEVEL: 'debug' } },
    { args: ['-H', 'Authorization: Bearer ${AUTH}', '--token-file', './token.txt', '-e', 'GITHUB_TOKEN'] },
    { url: 'https://example.org/mcp' },
    { headers: { Authorization: 'Bearer ${TOKEN}', 'Content-Type': 'application/json' } },
  ])('accepts references and ordinary values', (partial) => {
    expect(run(rules, 'CF003', { servers: [server({ command: 'x', ...partial })] })).toEqual([]);
  });

  it('reads headers from a config file', () => {
    const config = file('.mcp.json', JSON.stringify({ mcpServers: { a: { url: 'https://h', headers: { Authorization: token } } } }));
    expect(run(rules, 'CF003', { files: [config], servers: parseMcpConfig(config) })).toHaveLength(1);
  });

  it('keeps secrets out of the findings of other config rules', () => {
    const servers = [server({ command: 'npx', args: ['-y', 'srv', '--token', password] })];
    expect(JSON.stringify(run(rules, 'CF001', { servers }))).not.toContain(password);
  });
});
