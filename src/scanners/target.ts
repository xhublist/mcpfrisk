import { existsSync, statSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { homedir, tmpdir } from 'node:os';
import path from 'node:path';
import type { McpServerConfig, ScanContext, SourceFile } from '../types.js';
import { parseMcpConfig } from './config.js';
import { collectFiles } from './files.js';
import { fetchGitHubRepo, fetchNpmPackage, parseGitHubUrl, parsePackageSpec } from './remote.js';

export interface Loaded extends ScanContext {
  notes: string[];
}

export interface LoadOptions {
  /** Allow downloading the npm packages that an MCP config launches. */
  fetchServers: boolean;
}

/** Runs `use` with a temporary directory that is always removed. */
async function withTempDir<T>(use: (dir: string) => Promise<T>): Promise<T> {
  const dir = path.resolve(await mkdtemp(path.join(tmpdir(), 'mcpfrisk-')));
  try {
    return await use(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

const serversIn = (files: SourceFile[]): McpServerConfig[] =>
  files.filter((f) => f.lang === 'json').flatMap(parseMcpConfig);

async function loadPath(root: string, published = false): Promise<Loaded> {
  const { files, notes } = await collectFiles(root, { published });
  return { files, notes, servers: serversIn(files) };
}

const fromNpm = (spec: string): Promise<Loaded> => withTempDir(async (dir) => {
  await fetchNpmPackage(spec, dir);
  return loadPath(dir, true);
});

/** The npm package an `npx`-style command downloads and runs, if any. */
export function launchedPackage(server: McpServerConfig): string | undefined {
  const command = path.basename(server.command ?? '').replace(/\.(?:cmd|exe)$/i, '');
  let args = server.args;
  // Windows configs often wrap it: cmd /c npx ...
  if (command === 'cmd' && args[1] === 'npx') args = args.slice(2);
  else if (command === 'pnpm' && args[0] === 'dlx') args = args.slice(1);
  else if (command !== 'npx' && command !== 'bunx') return undefined;
  const flag = args.findIndex((a) => a === '-p' || a === '--package');
  const spec = flag >= 0 ? args[flag + 1] : args.find((a) => !a.startsWith('-'));
  if (!spec) return undefined;
  try {
    parsePackageSpec(spec);
    return spec;
  } catch {
    return undefined;
  }
}

/** For `node /path/server.js`: the enclosing package, or just the script. */
function localSource(server: McpServerConfig, configDir: string): string | undefined {
  const home = homedir();
  for (const arg of server.args) {
    if (!/\.(?:[cm]?[jt]s|py)$/.test(arg)) continue;
    const script = path.resolve(configDir, arg);
    if (!existsSync(script) || !statSync(script).isFile()) continue;
    // A few levels only: a manifest far above belongs to some other project.
    let dir = path.dirname(script);
    for (let up = 0; up < 3 && dir !== home && dir !== path.dirname(dir); up++, dir = path.dirname(dir)) {
      if (existsSync(path.join(dir, 'package.json')) || existsSync(path.join(dir, 'pyproject.toml'))) return dir;
    }
    return script;
  }
  return undefined;
}

async function loadConfig(file: string, config: Loaded, options: LoadOptions): Promise<Loaded> {
  const loaded = new Set<string>();
  for (const server of config.servers) {
    const spec = launchedPackage(server);
    const local = localSource(server, path.dirname(path.resolve(file)));
    // Two servers can launch the same code: report it once.
    const origin = local ?? spec;
    if (origin && loaded.has(origin)) continue;
    let source: Loaded | undefined;
    try {
      if (local) source = await loadPath(local);
      else if (spec && options.fetchServers) source = await fromNpm(spec);
    } catch (error) {
      config.notes.push(`Server "${server.name}": ${(error as Error).message}`);
      continue;
    }
    if (!source) {
      config.notes.push(`Server "${server.name}": source code not analyzed, only its configuration`);
      continue;
    }
    loaded.add(origin!);
    config.files.push(...source.files.map((f) => ({ ...f, path: `${server.name}/${f.path}` })));
    config.notes.push(...source.notes.map((n) => `Server "${server.name}": ${n}`));
  }
  return config;
}

/** Turns a CLI target (directory, file, MCP config, GitHub URL, npm:package) into files. */
export async function loadTarget(target: string, options: LoadOptions): Promise<Loaded> {
  if (target.startsWith('npm:')) return fromNpm(target.slice(4));

  const github = parseGitHubUrl(target);
  if (github && !existsSync(target)) {
    return withTempDir(async (dir) => {
      await fetchGitHubRepo(github, dir);
      const root = path.resolve(dir, github.subdir);
      if (root !== dir && !root.startsWith(dir + path.sep)) throw new Error('Folder is outside the repository');
      if (!existsSync(root)) throw new Error(`Folder not found in repository: ${github.subdir}`);
      return loadPath(root);
    });
  }

  if (!existsSync(target)) throw new Error(`Target not found: ${target}`);
  const loaded = await loadPath(target);
  if (statSync(target).isFile() && loaded.servers.length) return loadConfig(target, loaded, options);
  return loaded;
}
