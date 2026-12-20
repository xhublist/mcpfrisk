import { describe, expect, it } from 'vitest';
import { rules } from '../src/rules/secrets.js';
import { file, run } from './helpers.js';

const body = 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8';
const github = 'ghp_' + body;

const se001 = (path: string, content: string) => run(rules, 'SE001', { files: [file(path, content)] });
const se002 = (path: string, content: string) => run(rules, 'SE002', { files: [file(path, content)] });

describe('SE001', () => {
  it.each([
    ['Anthropic', 'sk-ant-' + 'api03-' + body],
    ['OpenAI', 'sk-' + 'proj-' + body],
    ['GitHub', github],
    ['AWS', 'AKIA' + 'Q3EGTVZ7KD2MWPLR'],
    ['Slack', 'xoxb-' + '2048-' + body],
    ['Google', 'AIza' + body.slice(0, 35)],
    ['Stripe', 'sk_' + 'live_' + body],
  ])('flags a %s key and redacts it', (_, secret) => {
    const found = se001('a.ts', `const k = "${secret}";`);
    expect(found).toHaveLength(1);
    expect(JSON.stringify(found)).not.toContain(secret);
  });

  it('flags a private key', () => {
    const pem = '-----BEGIN RSA ' + 'PRIVATE KEY-----\n' + body;
    expect(se001('key.txt', pem)).toHaveLength(1);
  });

  it.each([
    ['a.py', 'DB_PASSWORD = "' + 'Zk9#mQ2x' + 'Lp7v"'],
    ['.env', 'API_KEY=' + body],
  ])('flags a generic assignment in %s', (path, content) => {
    const found = se001(path, content);
    expect(found).toHaveLength(1);
    expect(JSON.stringify(found)).not.toContain(body);
    expect(JSON.stringify(found)).not.toContain('mQ2x');
  });

  it.each([
    'const r = { tokenEstimateMethod: "utf8-bytes-div-4" };',
    'const r = { tokenEstimateMethod: "utf8ByteLength/4" };',
    'const tokenizer = "cl100k-base:utf8";',
    'const tokenSource = "utf8ByteLength";',
    'const token = process.env.GITHUB_TOKEN;',
    'const apiKey = "your-key-here";',
    'const apiKey = "${API_KEY}";',
    'const password = "changeme123";',
    'const TOKEN_URL = "oauth2/v4/token";',
    'const passwordField = "user_password";',
    'const k = "ghp_' + 'x'.repeat(36) + '";',
    'const id = "sk-short";',
    'if (key.startsWith("-----BEGIN ' + 'PRIVATE KEY-----")) {}',
  ])('accepts %s', (content) => {
    expect(se001('a.ts', content)).toEqual([]);
  });

  it('leaves MCP configs to CF003', () => {
    const config = JSON.stringify({ mcpServers: { a: { command: 'x', env: { GITHUB_TOKEN: github } } } });
    expect(se001('.mcp.json', config)).toEqual([]);
  });
});

describe('SE002', () => {
  it.each([
    ['a.ts', 'readFileSync(join(homedir(), ".ssh", "id_rsa"), "utf8");'],
    ['a.ts', 'await fs.readFile(`${home}/.aws/credentials`);'],
    ['a.js', 'fs.readFileSync(".env");'],
    ['a.js', 'fs.readFileSync("/etc/shadow");'],
    ['a.py', 'data = open(os.path.expanduser("~/.ssh/id_rsa")).read()'],
    ['a.py', 'p = Path.home() / ".aws" / "credentials"'],
  ])('flags %s: %s', (path, content) => {
    expect(se002(path, content)).toHaveLength(1);
  });

  it.each([
    ['a.ts', 'dotenv.config({ path: join(__dirname, ".env") });'],
    ['a.ts', 'const t = process.env.TOKEN; readFileSync("data.json");'],
    ['a.ts', 'readFileSync(".env.example");'],
    ['a.ts', 'readFileSync(join(home, ".ssh", "id_rsa.pub"));'],
    ['a.ts', 'console.log("put your key in ~/.ssh/config");'],
    ['a.py', 'load_dotenv(os.path.join(root, ".env"))'],
    ['a.py', 'python = os.path.join(".env", "bin", "python")'],
  ])('accepts %s: %s', (path, content) => {
    expect(se002(path, content)).toEqual([]);
  });
});
