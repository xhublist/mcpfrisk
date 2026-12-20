import { lstat, readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import type { Lang, SourceFile } from '../types.js';

const MAX_BYTES = 1_000_000;
const MAX_FILES = 5000;
const SKIP_DIRS = new Set(['node_modules', '.git', 'graphify-out', '.claude', 'coverage', '.venv', 'venv', '__pycache__', '.next', 'vendor']);
const TEST_DIRS = new Set(['test', 'tests', '__tests__', '__mocks__']);
const BUILD_DIRS = new Set(['dist', 'build', 'out']);
const TEST_FILE = /\.(?:test|spec)\.[cm]?[jt]sx?$|^test_.*\.py$|_test\.py$/;
const WANTED = /\.(?:[cm]?[jt]sx?|py|json|ya?ml|toml|sh|md|txt|env)$|^\.env/i;
const LOCKFILES = /^(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|uv\.lock)$/;

export function langOf(name: string): Lang {
  if (/\.[cm]?tsx?$/.test(name)) return 'ts';
  if (/\.[cm]?jsx?$/.test(name)) return 'js';
  if (name.endsWith('.py')) return 'py';
  if (name.endsWith('.json')) return 'json';
  return 'other';
}

export interface Collected {
  files: SourceFile[];
  notes: string[];
}

/**
 * Reads the text files of a directory (or a single file). Symlinks are never followed.
 * In a published package the build output is what runs, so it is never skipped.
 */
export async function collectFiles(root: string, { published = false } = {}): Promise<Collected> {
  const files: SourceFile[] = [];
  const notes: string[] = [];
  let large = 0;
  let truncated = false;

  const read = async (abs: string, rel: string): Promise<void> => {
    if ((await lstat(abs)).size > MAX_BYTES) {
      large++;
      return;
    }
    const content = await readFile(abs, 'utf8');
    if (content.includes('\0')) return; // binary
    files.push({ path: rel, content: content.replace(/\r\n/g, '\n'), lang: langOf(rel) });
  };

  if ((await lstat(root)).isFile()) {
    await read(root, path.basename(root));
  } else {
    // In a source tree the build output duplicates src/.
    const skipBuild = !published && (await readdir(root)).includes('src');
    const visit = async (dir: string, rel: string): Promise<void> => {
      const entries = await readdir(dir, { withFileTypes: true });
      for (const e of entries.sort((a, b) => a.name.localeCompare(b.name))) {
        const childRel = rel ? `${rel}/${e.name}` : e.name;
        if (e.isDirectory()) {
          if (SKIP_DIRS.has(e.name) || TEST_DIRS.has(e.name)) continue;
          if (skipBuild && !rel && BUILD_DIRS.has(e.name)) {
            notes.push(`${e.name}/ was skipped as build output of src/`);
            continue;
          }
          await visit(path.join(dir, e.name), childRel);
        } else if (e.isFile() && WANTED.test(e.name) && !LOCKFILES.test(e.name) && !TEST_FILE.test(e.name)) {
          if (files.length >= MAX_FILES) truncated = true;
          else await read(path.join(dir, e.name), childRel);
        }
      }
    };
    await visit(root, '');
  }

  if (large) notes.push(`${large} file(s) larger than 1 MB were skipped`);
  if (truncated) notes.push(`Only the first ${MAX_FILES} files were scanned`);
  return { files, notes };
}
