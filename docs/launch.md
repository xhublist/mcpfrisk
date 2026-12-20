# Launch drafts

Replace `OWNER` with the GitHub account, and every `[N]`, `[X]` with real numbers from
`npm run scan-popular` after manual review. Never publish a number or a finding that
has not been checked by hand.

## Responsible disclosure checklist (before any "I scanned N servers" post)

1. Run `npm run scan-popular`. Results stay in `reports/`, which is git-ignored.
2. Read the source behind every high and critical finding. Expect false positives.
3. Report confirmed issues privately (GitHub security advisory, or the contact in SECURITY.md).
4. Give maintainers up to 90 days, and agree on a date with them.
5. Publish aggregated numbers. Name a project only after a fix, or with the maintainer's consent.
6. Never test a finding against a server or a service you do not own.

## Show HN

**Title:** Show HN: mcpfrisk - static security scanner for MCP servers (never runs them)

MCP servers hand an LLM both tools and the text that describes them. That text is
prompt input, and most people never read it before adding a server to their config.

mcpfrisk reads the source of a server, or every server in your MCP config, and looks
for poisoned descriptions, shell injection, path traversal, SSRF, hardcoded secrets,
risky dependencies and unpinned launch commands.

    npx mcpfrisk ~/.cursor/mcp.json

It is static only: npm packages are downloaded and unpacked, not installed or
executed. No account, no telemetry, works offline on local folders. An optional
--ai flag asks Claude to read tool descriptions, with your own API key.

It will not catch everything. It has no cross-file data flow, and Python support is
pattern-based. I would value reports of false positives and missed cases.

https://github.com/OWNER/mcpfrisk

## Reddit: r/mcp

**Title:** I made a scanner that checks your MCP config before you trust it

`npx mcpfrisk .mcp.json` goes through every server you have configured, downloads the
npm packages without running them, and reports poisoned tool descriptions, shell
injection, secrets and `npx -y` with no pinned version. MIT, no account.
Which checks would you want next? https://github.com/OWNER/mcpfrisk

## Reddit: r/ClaudeAI

**Title:** Before adding an MCP server to Claude Desktop, scan it

A tool description can contain instructions that you never see in the UI but the
model reads. This checks for that, and for the usual code problems, without running
the server:

    npx mcpfrisk path/to/claude_desktop_config.json

Free and open source: https://github.com/OWNER/mcpfrisk

## Reddit: r/netsec

**Title:** Static analysis of MCP servers: tool poisoning, injection and supply chain

mcpfrisk is an MIT-licensed CLI with SARIF output and a GitHub Action. It uses the
TypeScript AST with a simple intra-file taint heuristic for JS/TS, pattern matching
for Python, and never executes the target. Rules, references and known blind spots
are documented in the README. Criticism of the detection logic is welcome.
https://github.com/OWNER/mcpfrisk

## X

MCP tool descriptions are prompt input you probably never read.

mcpfrisk scans MCP servers and configs for tool poisoning, injection, secrets and
supply-chain risk. Static only: it never runs the code.

npx mcpfrisk .mcp.json

https://github.com/OWNER/mcpfrisk

## LinkedIn

Adding an MCP server to an AI assistant means trusting its code and also the text it
sends to the model. I built mcpfrisk, an open source scanner that checks both
without executing anything. It produces a readable report, SARIF for GitHub Code
Scanning and a pull request comment. Static analysis does not find everything, but
it is a cheap first check. https://github.com/OWNER/mcpfrisk

## Follow-up post skeleton: "I scanned [N] MCP servers"

- Method: versions, date, static analysis only, manual review of every high/critical.
- Results: [X] servers with at least one confirmed high finding; most common rule.
- False positive rate observed during review, stated openly.
- What maintainers fixed.
- What users can do: pin versions, read descriptions, restrict filesystem roots.
