import { sortFindings } from '../engine.js';
import { SEVERITIES, type RuleMeta, type ScanResult } from '../types.js';
import { printable } from './terminal.js';

const ENTITIES: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
const esc = (s: string): string => printable(s).replace(/[&<>"']/g, (c) => ENTITIES[c]);

const CSS = `
:root{color-scheme:light dark;--bg:#f5f6f8;--card:#fff;--ink:#171a21;--dim:#5d6575;--line:#e2e5eb;--code:#f0f2f5;
--critical:#a1127a;--high:#c62828;--medium:#a35f00;--low:#0b6e99;--info:#6b7280;--good:#1b7f3b}
@media (prefers-color-scheme:dark){:root{--bg:#0e1116;--card:#171b22;--ink:#e8ebf0;--dim:#9aa3b2;--line:#2a303a;--code:#0f1318;
--critical:#f472d0;--high:#ff6b6b;--medium:#f0a93b;--low:#4cc3ee;--info:#9ca3af;--good:#4ade80}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif;overflow-wrap:anywhere}
main{max-width:860px;margin:0 auto;padding:32px 16px}
h1{font-size:22px;margin:0}h2{font-size:14px;text-transform:uppercase;letter-spacing:.08em;margin:32px 0 12px}
.dim{color:var(--dim)}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:18px 20px;margin:12px 0}
ul.card{padding-left:40px}
.summary{display:flex;flex-wrap:wrap;gap:24px;align-items:center}
.counts{display:flex;flex-wrap:wrap;gap:8px;margin-top:12px}
.pill{border:1px solid currentColor;border-radius:99px;padding:1px 10px;font-size:13px;font-weight:600}
.finding{border-left:4px solid var(--sev)}
.finding h3{font-size:16px;margin:0 0 4px}
.tag{font-size:12px;border:1px solid var(--line);border-radius:6px;padding:0 6px;color:var(--dim);font-weight:500}
.tag.ai{color:var(--low);border-color:var(--low)}
code,pre{font:13px/1.5 ui-monospace,SFMono-Regular,Consolas,monospace}
pre{background:var(--code);border-radius:8px;padding:10px 12px;white-space:pre-wrap;margin:10px 0 0}
.fix{margin:10px 0 0}.fix b{color:var(--good)}
.critical{--sev:var(--critical)}.high{--sev:var(--high)}.medium{--sev:var(--medium)}.low{--sev:var(--low)}.info{--sev:var(--info)}
h2[class],.pill{color:var(--sev)}
footer{margin-top:32px;font-size:13px}
`;

function gauge(score: number, grade: string): string {
  const value = Math.min(100, Math.max(0, score));
  const color = grade <= 'B' ? 'good' : grade === 'C' ? 'medium' : 'high';
  return `<svg width="132" height="132" viewBox="0 0 120 120" role="img" aria-label="Risk score ${value} of 100, grade ${grade}">
<circle cx="60" cy="60" r="52" fill="none" stroke="var(--line)" stroke-width="12"/>
<circle cx="60" cy="60" r="52" fill="none" stroke="var(--${color})" stroke-width="12" pathLength="100" stroke-dasharray="${value} 100" transform="rotate(-90 60 60)"/>
<text x="60" y="66" text-anchor="middle" font-size="44" font-weight="700" fill="var(--${color})">${grade}</text>
<text x="60" y="86" text-anchor="middle" font-size="12" fill="var(--dim)">${value}/100</text>
</svg>`;
}

export function renderHtml(result: ScanResult, rules: RuleMeta[]): string {
  const meta = new Map(rules.map((r) => [r.id, r]));
  const findings = sortFindings(result.findings);
  const explained = new Set<string>();
  const pills: string[] = [];
  const sections: string[] = [];

  for (const severity of SEVERITIES) {
    const group = findings.filter((f) => f.severity === severity);
    if (!group.length) continue;
    pills.push(`<span class="pill ${severity}">${group.length} ${severity}</span>`);
    sections.push(`<h2 class="${severity}">${severity} (${group.length})</h2>`);
    for (const f of group) {
      const rule = meta.get(f.ruleId);
      let fix = '';
      if (rule && !explained.has(rule.id)) {
        explained.add(rule.id);
        fix = `<p class="fix"><b>Fix:</b> ${esc(rule.fix)} <span class="dim">(${esc(rule.reference)})</span></p>`;
      }
      const origin = f.source === 'ai' ? '<span class="tag ai">AI finding</span>' : '<span class="tag">rule</span>';
      sections.push(`<article class="card finding ${severity}">
<h3>${esc(rule?.name ?? f.ruleId)} <span class="tag">${esc(f.ruleId)}</span> ${origin}</h3>
<code class="dim">${esc(f.file)}:${f.line}</code>
<div>${esc(f.message)}</div>${f.snippet ? `\n<pre>${esc(f.snippet)}</pre>` : ''}${fix}
</article>`);
    }
  }

  const aiCaveat = findings.some((f) => f.source === 'ai') ? ' AI findings are a model judgement: verify them by hand.' : '';
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>mcpfrisk report: ${esc(result.target)}</title>
<style>${CSS}</style>
</head>
<body>
<main>
<div class="card summary">
${gauge(result.score, result.grade)}
<div>
<h1>mcpfrisk security report</h1>
<div><code>${esc(result.target)}</code></div>
<div class="dim">${findings.length} findings in ${result.filesScanned} files</div>
<div class="counts">${pills.join(' ')}</div>
</div>
</div>
${sections.length ? sections.join('\n') : '<div class="card">No findings.</div>'}
${result.notes.length ? `<h2>Notes</h2>\n<ul class="card">${result.notes.map((n) => `<li>${esc(n)}</li>`).join('')}</ul>` : ''}
<footer class="dim">Static analysis does not find everything: a clean report is not proof that a server is safe.${aiCaveat}</footer>
</main>
</body>
</html>
`;
}
