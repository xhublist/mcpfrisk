import { createHash } from 'node:crypto';
import { extractTarGz } from './tar.js';

const MAX_DOWNLOAD = 60_000_000;
const PACKAGE = /^(?:@[a-z0-9~-][a-z0-9._~-]*\/)?[a-z0-9~-][a-z0-9._~-]*$/i;
const VERSION = /^[a-z0-9._+-]+$/i;
const GITHUB = /^(?:https?:\/\/|git@)?(?:www\.)?github\.com[/:]([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:\/(?:tree|blob)\/([\w.-]+)(\/[^?#]*)?)?\/?(?:[?#].*)?$/i;

async function download(url: string, headers: Record<string, string> = {}): Promise<Buffer> {
  const res = await fetch(url, { headers, signal: AbortSignal.timeout(60_000) });
  if (!res.ok || !res.body) throw new Error(`Download failed (${res.status}) for ${url}`);
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of res.body) {
    size += chunk.length;
    if (size > MAX_DOWNLOAD) throw new Error(`Download larger than ${MAX_DOWNLOAD / 1e6} MB: ${url}`);
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

/** Splits `name`, `name@version`, `@scope/name@version`. */
export function parsePackageSpec(spec: string): { name: string; version?: string } {
  const at = spec.lastIndexOf('@');
  const name = at > 0 ? spec.slice(0, at) : spec;
  const version = at > 0 ? spec.slice(at + 1) : undefined;
  if (!PACKAGE.test(name) || (version !== undefined && !VERSION.test(version))) {
    throw new Error(`Invalid npm package: ${spec}`);
  }
  return { name, version };
}

/** False when the archive does not match, or the registry gave nothing to match against. */
export function matchesChecksum(archive: Buffer, integrity?: string, shasum?: string): boolean {
  const sha512 = integrity?.split(' ').find((i) => i.startsWith('sha512-'));
  if (sha512) return sha512 === `sha512-${createHash('sha512').update(archive).digest('base64')}`;
  return shasum === createHash('sha1').update(archive).digest('hex');
}

/** Downloads and unpacks a published package. No install, no scripts, no execution. */
export async function fetchNpmPackage(spec: string, dest: string): Promise<void> {
  const { name, version = 'latest' } = parsePackageSpec(spec);
  const url = `https://registry.npmjs.org/${name.replace('/', '%2F')}/${version}`;
  const meta = JSON.parse((await download(url)).toString('utf8')) as {
    dist?: { tarball?: string; integrity?: string; shasum?: string };
  };
  const { tarball, integrity, shasum } = meta.dist ?? {};
  if (!tarball?.startsWith('https://registry.npmjs.org/')) throw new Error(`No registry tarball for ${spec}`);
  const archive = await download(tarball);
  if (!matchesChecksum(archive, integrity, shasum)) throw new Error(`Integrity check failed for ${spec}`);
  await extractTarGz(archive, dest);
}

export interface GitHubRepo {
  owner: string;
  repo: string;
  ref: string;
  /** Sub-folder inside the repo, '' for the whole repo. */
  subdir: string;
}

export function parseGitHubUrl(url: string): GitHubRepo | undefined {
  const m = GITHUB.exec(url);
  if (!m) return undefined;
  const subdir = (m[4] ?? '').replace(/^\/|\/$/g, '');
  if (subdir.split(/[\\/]/).includes('..')) return undefined;
  return { owner: m[1], repo: m[2], ref: m[3] ?? 'HEAD', subdir };
}

/** Downloads a repository snapshot. Branch names containing "/" are not supported. */
export async function fetchGitHubRepo({ owner, repo, ref }: GitHubRepo, dest: string): Promise<void> {
  const url = `https://codeload.github.com/${owner}/${repo}/tar.gz/${ref}`;
  await extractTarGz(await download(url), dest);
}
