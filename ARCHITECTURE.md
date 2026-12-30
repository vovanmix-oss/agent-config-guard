# Architecture — `agent-config-guard`

## Design Invariants

1. **Span-Preserving Zero-Dep JSONC AST (`src/jsonc.ts`):**
   Tokenizes JSON and JSONC (`//`, `/* */`, trailing commas) while recording exact 1-based `startLine`, `startColumn`, `endLine`, and `endColumn` coordinates on every property key and value for GitHub Code Scanning SARIF `PhysicalLocation` highlighting.
2. **Deterministic Shell & Hook Hazard Analyzer (`src/rules.ts`):**
   Statically inspects MCP `command`/`args` and Claude/Cursor/Codex hook commands for unpinned dynamic package runners (`npx -y`, `bunx`, `uvx`, `pipx`), remote pipe-to-shell, unquoted `$CLAUDE_TOOL_INPUT` / `$ARGUMENTS` shell interpolation, and permission bypass flags.
3. **Trojan-Unicode & OPSEC Protection (`src/scanner.ts`):**
   Scans agent markdown instructions (`CLAUDE.md`, `AGENTS.md`, `.mdc`) for bidirectional overrides and Unicode Tag-block (`U+E0000..U+E007F`) prompt smuggling alongside personal home paths and private LAN/Tailscale hosts.
