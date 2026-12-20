import type { Finding, Rule, RuleMeta, SourceFile } from '../types.js';
import { finding, lineAt } from './util.js';

type Ecosystem = 'npm' | 'pypi';

interface Dependency {
  name: string;
  spec: string;
  line: number;
  unpinned: boolean;
}

interface Manifest {
  file: SourceFile;
  ecosystem: Ecosystem;
  dependencies: Dependency[];
}

const words = (list: string) => list.trim().split(/\s+/);

const POPULAR: Record<Ecosystem, string[]> = {
  npm: words(`
    @modelcontextprotocol/sdk @anthropic-ai/sdk openai express fastify hono axios node-fetch undici got
    lodash underscore react react-dom preact next nuxt vue svelte angular typescript ts-node tsx esbuild
    webpack rollup vite vitest jest mocha chai eslint prettier zod ajv yup dotenv commander yargs inquirer
    chalk debug winston pino moment dayjs date-fns uuid nanoid glob minimatch rimraf chokidar execa
    cross-env cross-spawn nodemon husky mongoose mongodb mysql2 postgres sqlite3 better-sqlite3 redis ioredis
    prisma sequelize knex cheerio puppeteer playwright jsdom marked sharp multer body-parser cors helmet
    jsonwebtoken bcrypt passport socket.io octokit @octokit/rest simple-git semver request supabase
    @supabase/supabase-js stripe aws-sdk googleapis nodemailer form-data mime-types fs-extra
  `),
  pypi: words(`
    mcp fastmcp anthropic openai requests httpx aiohttp urllib3 flask django fastapi uvicorn gunicorn
    starlette pydantic numpy pandas scipy matplotlib scikit-learn torch tensorflow transformers langchain
    boto3 botocore pyyaml python-dotenv click typer rich pytest setuptools beautifulsoup4 lxml selenium
    playwright sqlalchemy psycopg2 pymongo redis pillow cryptography paramiko jinja2 markdown tqdm colorama
    python-dateutil google-auth google-api-python-client sse-starlette websockets certifi
  `),
};

/** Real packages whose names are close to a popular one. */
const LEGIT: Record<Ecosystem, Set<string>> = {
  npm: new Set(words('args enquirer tslint tsbuild dotenvx exec colors color globs reactn chalks requests')),
  pypi: new Set(words('boto request yarl')),
};

/** PyPI treats -, _ and . as the same character. */
const normalise = (name: string, eco: Ecosystem) =>
  eco === 'pypi' ? name.toLowerCase().replace(/[-_.]+/g, '-') : name.toLowerCase();

/** True when one insertion, deletion, substitution or adjacent swap separates a and b. */
function oneEditApart(a: string, b: string): boolean {
  if (a === b || Math.abs(a.length - b.length) > 1) return false;
  let i = 0;
  while (a[i] === b[i]) i++;
  if (a.length > b.length) return a.slice(i + 1) === b.slice(i);
  if (b.length > a.length) return b.slice(i + 1) === a.slice(i);
  return a.slice(i + 1) === b.slice(i + 1)
    || (a[i] === b[i + 1] && a[i + 1] === b[i] && a.slice(i + 2) === b.slice(i + 2));
}

function lookalikeOf(rawName: string, eco: Ecosystem): string | undefined {
  const name = normalise(rawName, eco);
  if (name.startsWith('@types/') || LEGIT[eco].has(name) || POPULAR[eco].includes(name)) return undefined;
  const bare = (s: string) => s.replace(/[-_.]/g, '');
  return POPULAR[eco].find((popular) =>
    bare(name) === bare(popular)
    || (popular.startsWith('@') && name === popular.slice(1).replace('/', '-'))
    // Very short names are too often one letter away from each other by chance.
    || (popular.length >= 5 && oneEditApart(name, popular)));
}

const COMMIT = /[#@][0-9a-f]{7,40}(?:$|[#&])/i;

function npmUnpinned(spec: string): boolean {
  const s = spec.trim();
  if (/^(?:workspace|file|link|npm|portal|patch|catalog):/.test(s)) return false;
  if (/^(?:git[+:]|https?:|ssh:|github:)/.test(s) || /^[\w.-]+\/[\w.-]+(?:#.*)?$/.test(s)) return !COMMIT.test(s);
  if (['', '*', 'x', 'latest'].includes(s)) return true;
  return s.split('||').some((range) => /^\s*>/.test(range) && !range.includes('<'));
}

function packageJson(file: SourceFile): Record<string, unknown> | undefined {
  try {
    const data: unknown = JSON.parse(file.content.replace(/^\uFEFF/, ''));
    return typeof data === 'object' && data !== null ? (data as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

const lineOfKey = (content: string, key: string) =>
  lineAt(content, Math.max(0, content.indexOf(JSON.stringify(key))));

const section = (data: Record<string, unknown>, key: string): [string, string][] => {
  const value = data[key];
  return typeof value === 'object' && value !== null
    ? Object.entries(value).filter((e): e is [string, string] => typeof e[1] === 'string')
    : [];
};

function npmDependencies(file: SourceFile): Dependency[] {
  const data = packageJson(file);
  if (!data) return [];
  return ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'].flatMap((key) =>
    section(data, key).map(([name, spec]) => ({
      name,
      spec,
      line: lineOfKey(file.content, name),
      // Open ranges are the normal way to declare a peer dependency.
      unpinned: key !== 'peerDependencies' && npmUnpinned(spec),
    })));
}

/** One PEP 508 requirement. `strict` demands ==, as expected of a requirements file. */
function requirement(text: string, line: number, strict: boolean): Dependency | undefined {
  const spec = text.split(';')[0].trim();
  if (/^(?:git\+|https?:)/.test(spec)) return { name: spec, spec, line, unpinned: !COMMIT.test(spec) };
  const match = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$/.exec(spec);
  if (!match) return undefined;
  const [, name, version] = match;
  const pinned = version.startsWith('@') ? COMMIT.test(version)
    : strict ? /==|~=/.test(version)
    : /==|~=|</.test(version) || (version !== '' && !version.includes('>'));
  return { name, spec: version, line, unpinned: !pinned };
}

function requirementsTxt(file: SourceFile): Dependency[] {
  return file.content.split('\n').flatMap((raw, i) => {
    const text = raw.replace(/(?:^|\s)#.*$/, '').replace(/\s--\S.*$/, '').replace(/\\$/, '').trim();
    if (!text || text.startsWith('-')) return [];
    return requirement(text, i + 1, true) ?? [];
  });
}

function pyproject(file: SourceFile): Dependency[] {
  const out: Dependency[] = [];
  let table = '';
  let inArray = false;
  file.content.split('\n').forEach((line, i) => {
    if (/^\s*#/.test(line)) return;
    const header = /^\s*\[\[?([^\]]+)\]\]?\s*(?:#.*)?$/.exec(line);
    if (header && !inArray) {
      table = header[1].trim();
      return;
    }
    if (/^tool\.poetry\.(?:.*\.)?(?:dev-)?dependencies$/.test(table)) {
      const entry = /^\s*["']?([A-Za-z0-9._-]+)["']?\s*=\s*(.+)$/.exec(line);
      if (!entry || entry[1] === 'python' || /\bpath\s*=/.test(entry[2])) return;
      const [, name, value] = entry;
      const unpinned = /\bgit\s*=/.test(value)
        ? !/\brev\s*=/.test(value)
        : /["'](?:\*|latest)["']/.test(value) || (/>/.test(value) && !/</.test(value));
      out.push({ name, spec: value, line: i + 1, unpinned });
      return;
    }
    const opens = (table === 'project' && /^\s*dependencies\s*=\s*\[/.test(line))
      || (/^(?:project\.optional-dependencies|dependency-groups)$/.test(table) && /=\s*\[/.test(line));
    if (!inArray && !opens) return;
    for (const m of line.matchAll(/"([^"]*)"|'([^']*)'/g)) {
      const dep = requirement(m[1] ?? m[2], i + 1, false);
      if (dep) out.push(dep);
    }
    // Brackets inside strings (extras) do not close the array.
    inArray = !line.replace(/"[^"]*"|'[^']*'/g, '').replace(/#.*$/, '').includes(']');
  });
  return out;
}

function manifests(files: SourceFile[]): Manifest[] {
  return files.flatMap((file): Manifest[] => {
    const base = file.path.slice(file.path.lastIndexOf('/') + 1);
    if (base === 'package.json') return [{ file, ecosystem: 'npm', dependencies: npmDependencies(file) }];
    if (/^requirements[\w.-]*\.txt$/i.test(base)) return [{ file, ecosystem: 'pypi', dependencies: requirementsTxt(file) }];
    if (base === 'pyproject.toml') return [{ file, ecosystem: 'pypi', dependencies: pyproject(file) }];
    return [];
  });
}

const SC001: RuleMeta = {
  id: 'SC001',
  name: 'Install script',
  severity: 'high',
  description: 'package.json runs a script at install time, before anyone has reviewed the package.',
  reference: 'CWE-829 Inclusion of Functionality from Untrusted Control Sphere',
  example: '"scripts": { "postinstall": "node setup.js" }',
  fix: 'Remove the install script, or run the setup step explicitly. Install with --ignore-scripts.',
};

const SC002: RuleMeta = {
  id: 'SC002',
  name: 'Possible typosquatted dependency',
  severity: 'high',
  description: 'A dependency name is almost identical to a popular package.',
  reference: 'CWE-1357 Reliance on Insufficiently Trustworthy Component',
  example: '"dependencies": { "expresss": "^4.0.0" }',
  fix: 'Check the package name. Use the official package and audit anything the look-alike installed.',
};

const SC003: RuleMeta = {
  id: 'SC003',
  name: 'Unpinned dependency',
  severity: 'low',
  description: 'A dependency can silently resolve to any future version.',
  reference: 'CWE-1104 Use of Unmaintained Third Party Components',
  example: '"dependencies": { "zod": "*" }',
  fix: 'Use an exact version or a bounded range, and commit a lockfile.',
};

export const rules: Rule[] = [
  {
    ...SC001,
    check: ({ files }) => files.flatMap((file): Finding[] => {
      if (!/(?:^|\/)package\.json$/.test(file.path)) return [];
      const data = packageJson(file);
      if (!data) return [];
      return section(data, 'scripts')
        .filter(([name]) => /^(?:pre|post)?install$/.test(name))
        .map(([name, command]) =>
          finding(SC001, file, lineOfKey(file.content, name), `"${name}" script runs on install: ${command.slice(0, 120)}`));
    }),
  },
  {
    ...SC002,
    check: ({ files }) => manifests(files).flatMap(({ file, ecosystem, dependencies }) =>
      dependencies.flatMap((d) => {
        const popular = lookalikeOf(d.name, ecosystem);
        return popular ? [finding(SC002, file, d.line, `"${d.name}" looks like the popular package "${popular}"`)] : [];
      })),
  },
  {
    ...SC003,
    check: ({ files }) => manifests(files).flatMap(({ file, dependencies }) => {
      const loose = dependencies.filter((d) => d.unpinned);
      if (!loose.length) return [];
      const names = loose.map((d) => d.name).join(', ');
      return [finding(SC003, file, loose[0].line, `Unpinned dependencies: ${names}`)];
    }),
  },
];
