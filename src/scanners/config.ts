import { lineAt } from '../rules/util.js';
import type { McpServerConfig, SourceFile } from '../types.js';

/** Removes comments and trailing commas, leaving string contents and line numbers intact. */
function stripJsonc(text: string): string {
  return text
    .replace(/^\uFEFF/, '')
    .replace(/("(?:\\.|[^"\\])*")|\/\/[^\n]*|\/\*[\s\S]*?\*\//g, (m, str) => str ?? m.replace(/[^\n]/g, ' '))
    .replace(/("(?:\\.|[^"\\])*")|,(?=\s*[}\]])/g, (_, str) => str ?? '');
}

const isObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

const stringMap = (v: unknown): Record<string, string> =>
  isObject(v) ? Object.fromEntries(Object.entries(v).map(([k, value]) => [k, String(value)])) : {};

/**
 * Reads the servers of an MCP client config (Claude Desktop, .mcp.json, Cursor,
 * VS Code). Returns [] for files that are not MCP configs.
 */
export function parseMcpConfig(file: SourceFile): McpServerConfig[] {
  let data: unknown;
  try {
    data = JSON.parse(stripJsonc(file.content));
  } catch {
    return [];
  }
  if (!isObject(data)) return [];
  const mcp = isObject(data.mcp) ? data.mcp : undefined;
  const block = data.mcpServers ?? mcp?.servers ?? data.servers;
  if (!isObject(block)) return [];

  return Object.entries(block).flatMap(([name, value]) => {
    if (!isObject(value)) return [];
    const command = typeof value.command === 'string' ? value.command : undefined;
    const url = typeof value.url === 'string' ? value.url : undefined;
    if (!command && !url) return [];
    const at = file.content.indexOf(JSON.stringify(name));
    return [{
      name,
      command,
      url,
      args: Array.isArray(value.args) ? value.args.map(String) : [],
      env: stringMap(value.env),
      headers: stringMap(value.headers),
      file: file.path,
      line: at < 0 ? 1 : lineAt(file.content, at),
    }];
  });
}
