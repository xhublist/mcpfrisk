import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { gunzipSync } from 'node:zlib';

const MAX_UNPACKED = 200_000_000;

export interface TarEntry {
  name: string;
  data: Buffer;
}

const field = (h: Buffer, start: number, length: number): string =>
  h.subarray(start, start + length).toString('utf8').replace(/\0.*$/s, '');

/** Regular files of a .tar.gz. Links, devices and directories are dropped. */
export function readTarGz(archive: Buffer): TarEntry[] {
  const tar = gunzipSync(archive, { maxOutputLength: MAX_UNPACKED });
  const entries: TarEntry[] = [];
  let longName: string | undefined;
  for (let at = 0; at + 512 <= tar.length;) {
    const header = tar.subarray(at, at + 512);
    if (header[0] === 0) break;
    const size = parseInt(field(header, 124, 12).trim() || '0', 8);
    if (!Number.isFinite(size) || size < 0) throw new Error('Invalid tar archive');
    const data = tar.subarray(at + 512, at + 512 + size);
    const type = field(header, 156, 1);
    at += 512 + Math.ceil(size / 512) * 512;

    if (type === 'L') {
      longName = data.toString('utf8').replace(/\0.*$/s, '');
    } else if (type === 'x') {
      longName = /(?:^|\n)\d+ path=([^\n]*)\n/.exec(data.toString('utf8'))?.[1];
    } else {
      if (type === '0' || type === '') {
        const prefix = field(header, 345, 155);
        entries.push({ name: longName ?? (prefix ? `${prefix}/` : '') + field(header, 0, 100), data });
      }
      longName = undefined;
    }
  }
  return entries;
}

/**
 * Writes the archive under `dest`, dropping the top-level folder that npm and
 * GitHub add. Entries that would land outside `dest` are skipped.
 */
export async function extractTarGz(archive: Buffer, dest: string): Promise<void> {
  const root = path.resolve(dest);
  for (const { name, data } of readTarGz(archive)) {
    const parts = name.split(/[\\/]/).filter((p) => p && p !== '.').slice(1);
    if (!parts.length || parts.some((p) => p === '..' || p.includes(':'))) continue;
    const target = path.resolve(root, ...parts);
    if (!target.startsWith(root + path.sep)) continue;
    try {
      await mkdir(path.dirname(target), { recursive: true });
      await writeFile(target, data);
    } catch {
      // Names the local filesystem rejects (reserved on Windows, too long) are skipped.
    }
  }
}
