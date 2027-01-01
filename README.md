# agent-config-guard

Deterministic static security, shell-hook injection, Trojan-Unicode, and OPSEC scanner for AI coding agent configurations (`.claude/`, `.codex/`, `.cursor/`, `.vscode/mcp.json`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, and `.mcp.json`), emitting **OASIS SARIF 2.1.0** for GitHub Code Scanning, **JUnit XML**, and **GitHub Actions workflow annotations**.

## Ruleset Overview

| Rule ID | Severity | Category | What It Catches |
|---|---|---|---|
| `ACG001` | `error` | Secrets | Hardcoded API keys/secrets in MCP `env`, `headers`, or TOML settings (vs `${ENV_VAR}`) |
| `ACG002` | `error` | Secrets | Basic-Auth credentials or secret query tokens embedded in MCP server URLs |
| `ACG003` | `error` | Secrets | Committed local agent credential or session transcript files (`.claude/.credentials.json`, `.codex/auth.json`) |
| `ACG101` | `warning` | Execution | Unpinned `npx -y` / `bunx` / `uvx` / `pipx` dynamic package execution in MCP servers or hooks |
| `ACG102` | `error` | Execution | Remote script or base64 payload piped directly to a shell (`curl ... \| sh`) |
| `ACG103` | `error` | Execution | Unquoted `$CLAUDE_TOOL_INPUT` / `$ARGUMENTS` variable interpolation inside `eval` or `sh -c` hooks |
| `ACG104` | `warning` | Execution | Wildcard permissions (`Bash(*)`, `Write(/**)`), `bypassPermissions`, or `dangerouslySkipPermissions` |
| `ACG105` | `error` | Execution | Non-loopback MCP endpoints using plaintext `http://` transport |
| `ACG106` | `error` | Execution | Runtime code-injection environment variables (`NODE_OPTIONS --require`, `LD_PRELOAD`, `BASH_ENV`, `PYTHONPATH`) |
| `ACG201` | `error` | Prompt Injection | Invisible bidirectional control characters or Unicode Tag-block (`U+E0000..U+E007F`) smuggling |
| `ACG202` | `error` | Prompt Injection | Hidden HTML comments containing prompt-override or external exfiltration URLs |
| `ACG301` | `warning` | OPSEC | Hardcoded personal OS home directory paths (`/Users/<username>`, `/home/<username>`) |
| `ACG302` | `warning` | OPSEC | Hardcoded private RFC1918 LAN IPs, Tailscale CGNAT IPs, `.ts.net`, or `.local` hosts |
| `ACG303` | `error` | Secrets | Live provider tokens (`sk-ant-`, `sk-proj-`, `ghp_`, `github_pat_`, `AKIA`, `xoxb-`, PEM keys) |

## Installation & CLI Usage

```bash
# Run immediately in any repository or pre-commit hook
npx agent-config-guard scan . --fail-on warning

# Export OASIS SARIF 2.1.0 for GitHub Security Code Scanning
npx agent-config-guard scan . --format sarif -o results.sarif

# Record a fingerprint baseline for legacy findings
npx agent-config-guard baseline . -o .agent-guard-baseline.json
```

## GitHub Action (with GitHub Code Scanning SARIF Upload)

```yaml
- uses: vovanmix-oss/agent-config-guard@v1
  with:
    path: '.'
    fail-on: 'error'
    sarif-output: 'agent-guard.sarif'

- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: agent-guard.sarif
```

## Real-World Multi-Agent Workspace Verification (`npm run verify:real`)

Run the 14-rule scanner, auto-remediator (`fixWorkspaceDirectory`), and OASIS SARIF 2.1.0 validator against a multi-agent workspace (`.mcp.json`, `.claude/settings.json`, `AGENTS.md`) in one command:

```bash
npm run build && npm run verify:real
```

## Ecosystem (`vovanmix-oss`)

- [`ci-report-kit`](https://github.com/vovanmix-oss/ci-report-kit) — Zero-dep OASIS SARIF 2.1.0 & JUnit XML engine
- [`har-kit`](https://github.com/vovanmix-oss/har-kit) — Zero-dep HAR 1.2 validator & deterministic secret/OPSEC redactor
- [`mcp-schema-budget`](https://github.com/vovanmix-oss/mcp-schema-budget) — Cross-client MCP tool-schema validator & token-budget CI gate
- [`agent-config-guard`](https://github.com/vovanmix-oss/agent-config-guard) — Static security & OPSEC scanner for `.claude/`, `.codex/`, `.cursor/`, `AGENTS.md`, and `.mcp.json`
- [`vitest-mcp-conformance`](https://github.com/vovanmix-oss/vitest-mcp-conformance) — Dual-revision (`2025-11-25` & `2026-07-28`) MCP protocol conformance runner

## License

MIT
