import type { Finding, McpServerConfig, Rule, RuleMeta, ScanContext } from '../types.js';
import { DESCRIPTIVE_NAME, isPlaceholder, knownSecrets, redact } from './secrets.js';
import { finding, lineAt } from './util.js';

interface Launch {
  /** Package or image the server is started from. */
  target: string;
  /** The runner installs the package without asking. */
  autoInstall: boolean;
  version: 'none' | 'exact' | 'moving';
}

const EXACT = /^v?\d+\.\d+\.\d+(?:[-+.][\w.-]+)?$/;
const DOCKER_VALUE_FLAGS = new Set((
  '-e -v -p -w -u -h -l -m --env --env-file --volume --publish --mount --name --network --workdir --user '
  + '--entrypoint --platform --label --memory --cpus --gpus --add-host --cap-add --cap-drop --security-opt '
  + '--tmpfs --pull --restart --hostname'
).split(' '));
const RUNNER_VALUE_FLAGS = new Set(['--python', '--with', '--registry', '--index-url', '-c']);

const baseName = (token: string) => token.slice(token.search(/[^/\\]*$/)).toLowerCase().replace(/\.(?:cmd|exe|bat)$/, '');

/** command + args, with the script of `sh -c "..."` or `cmd /c "..."` split into words. */
function tokens(server: McpServerConfig): string[] {
  const all = [server.command ?? '', ...server.args];
  return all.flatMap((t, i) => (/^(?:-c|\/c)$/i.test(all[i - 1] ?? '') && /\s/.test(t) ? t.trim().split(/\s+/) : [t]));
}

function dockerImage(rest: string[]): Launch | undefined {
  const run = rest.indexOf('run');
  if (run < 0) return undefined;
  for (let i = run + 1; i < rest.length; i++) {
    if (DOCKER_VALUE_FLAGS.has(rest[i])) i++;
    else if (!rest[i].startsWith('-')) {
      const image = rest[i];
      if (image.startsWith('$')) return undefined;
      const tag = /:([^:/]+)$/.exec(image)?.[1];
      const pinned = image.includes('@sha256:') || (tag !== undefined && tag !== 'latest');
      return { target: image, autoInstall: false, version: pinned ? 'exact' : 'moving' };
    }
  }
  return undefined;
}

function packageSpec(rest: string[]): string | undefined {
  for (let i = 0; i < rest.length; i++) {
    const token = rest[i];
    const inline = /^(?:--package|--from|--spec)=(.+)$/.exec(token);
    if (inline) return inline[1];
    if (['-p', '--package', '--from', '--spec'].includes(token)) return rest[i + 1];
    if (RUNNER_VALUE_FLAGS.has(token)) i++;
    else if (!token.startsWith('-')) return token;
  }
  return undefined;
}

function versionOf(spec: string): Launch['version'] | undefined {
  if (/^(?:git\+|git:|github:|https?:|ssh:)/.test(spec) || /^[\w-][\w.-]*\/[\w.-]+(?:#.*)?$/.test(spec)) {
    return /[#@][0-9a-f]{7,40}(?:$|[#&])/i.test(spec) ? 'exact' : 'moving';
  }
  if (/^[./~$]|^[A-Za-z]:|\\|\.(?:[cm]?js|tgz|whl)$/.test(spec)) return undefined; // local file or variable
  const constraint = /[<>=~!]=?/.exec(spec);
  if (constraint) return /^[^<>=~!,]+==[\w.+-]+$/.test(spec) ? 'exact' : 'moving';
  const at = spec.lastIndexOf('@');
  if (at <= 0) return 'none';
  return EXACT.test(spec.slice(at + 1)) ? 'exact' : 'moving';
}

function launch(server: McpServerConfig): Launch | undefined {
  const all = tokens(server);
  for (let i = 0; i < all.length; i++) {
    const name = baseName(all[i]);
    const next = all[i + 1];
    let rest = all.slice(i + 1);
    let installs = false;
    if (name === 'docker' || name === 'podman') return dockerImage(rest);
    if (name === 'bunx' || name === 'uvx') installs = true;
    else if (((name === 'pnpm' || name === 'yarn') && next === 'dlx') || (name === 'pipx' && next === 'run')) {
      installs = true;
      rest = rest.slice(1);
    } else if (name === 'npm' && (next === 'exec' || next === 'x')) rest = rest.slice(1);
    else if (name !== 'npx') continue;

    const target = packageSpec(rest);
    const version = target === undefined ? undefined : versionOf(target);
    if (target === undefined || version === undefined) return undefined;
    return { target, version, autoInstall: installs || rest.includes('-y') || rest.includes('--yes') };
  }
  return undefined;
}

const PIPE_TO_SHELL = [
  /\b(?:curl|wget)\b[^\n;]*?(?<!\|)\|(?!\|)\s*(?:sudo\s+(?:-\S+\s+)*)?(?:\/(?:usr\/)?bin\/)?(?:ba|z|da)?sh(?![\w.-])/,
  /(?:\b(?:ba|z)?sh|\bsource|\beval)\s+(?:-\S+\s+)*["']?(?:<\(|\$\()\s*(?:curl|wget)\b/,
  /\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|curl|wget)\b[^\n;]*?\|\s*(?:iex|invoke-expression)\b/i,
  /\b(?:iex|invoke-expression)\b[\s(]+(?:iwr|irm|invoke-webrequest|invoke-restmethod|new-object\s+(?:system\.)?net\.webclient)\b/i,
];

const pipesToShell = (command: string) => PIPE_TO_SHELL.some((re) => re.test(command));

const SECRET_NAME = /password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|authorization|credential|(?:^|_)pwd$/i;

/** A value typed into the config, as opposed to a reference, path, flag or number. */
const isLiteral = (value: string) =>
  value.length >= 6
  && !isPlaceholder(value)
  && !/\$\{|^\$|^%\w+%$|^env:/i.test(value)
  && !/^(?:\.{0,2}\/|~|[A-Za-z]:[\\/]|[a-z][\w+.-]*:\/\/|-)/i.test(value)
  && !/^(?:\d+(?:\.\d+)?|true|false|null|none)$/i.test(value);

const isSecretName = (name: string) => SECRET_NAME.test(name) && !DESCRIPTIVE_NAME.test(name);

/** The secret carried by a value stored under `name`, if any. */
function secretIn(name: string, value: string): string | undefined {
  const known = knownSecrets(value)[0];
  if (known) return known.value;
  const fromUrl = /\b[a-z][\w+.-]*:\/\/[^/\s:@]*:([^/\s@]+)@/i.exec(value)?.[1]
    ?? /[?&](?:api[_-]?key|key|token|access[_-]?token|secret|password)=([^&\s#]+)/i.exec(value)?.[1];
  if (fromUrl && isLiteral(fromUrl)) return fromUrl;
  return isSecretName(name) && isLiteral(value) ? value : undefined;
}

/** Every [where, name, value] of a server that could carry a secret. */
function candidates({ env, headers, args, url }: McpServerConfig): [string, string, string][] {
  const out: [string, string, string][] = Object.entries(env).map(([k, v]) => [`env "${k}"`, k, v]);
  for (const [name, value] of Object.entries(headers)) {
    out.push([`header "${name}"`, name, value.replace(/^(?:Bearer|Basic|Token)\s+/i, '')]);
  }
  if (url) out.push(['URL', '', url]);
  args.forEach((arg, i) => {
    const header = /^([\w-]+)\s*:\s*(?:(?:Bearer|Basic|Token)\s+)?([^\s/].*)$/i.exec(arg);
    const assignment = /^(--?[\w-]+|[A-Za-z_]\w*)=(.*)$/s.exec(arg);
    const flag = /^--?([\w-]+)$/.exec(args[i - 1] ?? '')?.[1];
    if (header) out.push([`header "${header[1]}"`, header[1], header[2]]);
    else if (assignment) out.push([`argument "${assignment[1]}"`, assignment[1], assignment[2]]);
    else out.push([flag ? `argument "--${flag}"` : 'argument', flag ?? '', arg]);
  });
  return out;
}

/** A config finding points at the server entry and never echoes its line, which may hold a secret. */
function report(rule: RuleMeta, ctx: ScanContext, server: McpServerConfig, message: string, snippet: string): Finding {
  const content = ctx.files.find((f) => f.path === server.file)?.content ?? '';
  return finding(rule, { path: server.file, content }, server.line, `Server "${server.name}": ${message}`, snippet);
}

const commandLine = (s: McpServerConfig) => [s.command, ...s.args].join(' ');

/** Command line for snippets, with anything secret removed. */
function safeCommandLine(server: McpServerConfig): string {
  let line = commandLine(server);
  for (const [, name, value] of candidates(server)) {
    const secret = secretIn(name, value);
    if (secret) line = line.split(secret).join(redact(secret));
  }
  return line.slice(0, 160);
}

const CF001: RuleMeta = {
  id: 'CF001',
  name: 'Auto-install of an unversioned package',
  severity: 'medium',
  description: 'An MCP server is downloaded and run without confirmation and without a version, so every start can run new code.',
  reference: 'CWE-829 / OWASP MCP Top 10: Supply Chain',
  example: '{ "command": "npx", "args": ["-y", "some-mcp-server"] }',
  fix: 'Pin an exact version: "some-mcp-server@1.2.3".',
};

const CF002: RuleMeta = {
  id: 'CF002',
  name: 'Remote script piped into a shell',
  severity: 'critical',
  description: 'A command downloads a script and executes it without any integrity check.',
  reference: 'CWE-494 Download of Code Without Integrity Check',
  example: 'curl -fsSL https://host/install.sh | sh',
  fix: 'Download a pinned release, verify its checksum, then run it.',
};

const CF003: RuleMeta = {
  id: 'CF003',
  name: 'Plaintext secret in MCP config',
  severity: 'high',
  description: 'An MCP client config stores a secret in clear text in env, headers, arguments or the URL.',
  reference: 'CWE-312 Cleartext Storage of Sensitive Information',
  example: '"env": { "GITHUB_TOKEN": "ghp_..." }',
  fix: 'Reference an environment variable or an input prompt, such as "${GITHUB_TOKEN}", and rotate the exposed secret.',
};

const CF004: RuleMeta = {
  id: 'CF004',
  name: 'Server pinned to a moving version',
  severity: 'medium',
  description: 'A server uses "latest", a version range, an untagged image or a git URL without a commit.',
  reference: 'CWE-1357 Reliance on Insufficiently Trustworthy Component',
  example: '{ "command": "docker", "args": ["run", "-i", "vendor/server:latest"] }',
  fix: 'Pin an exact version, an image digest or a commit hash.',
};

export const rules: Rule[] = [
  {
    ...CF001,
    check: (ctx) => ctx.servers.flatMap((s) => {
      const l = launch(s);
      return l?.autoInstall && l.version === 'none'
        ? [report(CF001, ctx, s, `installs "${l.target}" automatically with no version`, safeCommandLine(s))]
        : [];
    }),
  },
  {
    ...CF002,
    check: (ctx) => {
      const found = ctx.servers
        .filter((s) => pipesToShell(commandLine(s)))
        .map((s) => report(CF002, ctx, s, 'pipes a downloaded script into a shell', safeCommandLine(s)));
      for (const file of ctx.files) {
        if (file.path.endsWith('.sh')) {
          file.content.split('\n').forEach((text, i) => {
            if (/^\s*(?:#|echo\b|printf\b)/.test(text) || !pipesToShell(text)) return;
            found.push(finding(CF002, file, i + 1, 'Shell script pipes a downloaded script into a shell'));
          });
        } else if (/(?:^|\/)package\.json$/.test(file.path)) {
          let scripts: unknown;
          try {
            scripts = JSON.parse(file.content)?.scripts;
          } catch {
            continue;
          }
          for (const [name, command] of Object.entries(scripts ?? {})) {
            if (typeof command !== 'string' || !pipesToShell(command)) continue;
            const line = lineAt(file.content, Math.max(0, file.content.indexOf(JSON.stringify(name))));
            found.push(finding(CF002, file, line, `Script "${name}" pipes a downloaded script into a shell`));
          }
        }
      }
      return found;
    },
  },
  {
    ...CF003,
    check: (ctx) => ctx.servers.flatMap((s) => candidates(s).flatMap(([where, name, value]) => {
      const secret = secretIn(name, value);
      return secret
        ? [report(CF003, ctx, s, `plaintext secret in ${where} (${redact(secret)})`, `${where}: ${redact(secret)}`)]
        : [];
    })),
  },
  {
    ...CF004,
    check: (ctx) => ctx.servers.flatMap((s) => {
      const l = launch(s);
      return l?.version === 'moving'
        ? [report(CF004, ctx, s, `"${l.target}" is not pinned to a fixed version`, safeCommandLine(s))]
        : [];
    }),
  },
];
