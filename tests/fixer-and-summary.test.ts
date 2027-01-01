import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { runCli } from '../src/cli.js';
import { fixMcpJsonContent } from '../src/fixer.js';

describe('agent-config-guard fix & markdown PR report', () => {
  it('auto-remediates bare npx args and remote http:// MCP endpoints while preserving localhost', async () => {
    const tmp = mkdtempSync(join(tmpdir(), 'acg-fix-'));
    const mcpPath = join(tmp, '.mcp.json');
    const raw = JSON.stringify({
      mcpServers: {
        remoteProd: { url: 'http://mcp.internal-corp.example.com/mcp' },
        localDev: { url: 'http://127.0.0.1:8787/mcp' },
        npxTool: { command: 'npx', args: ['@modelcontextprotocol/server-memory'] },
      },
    });
    writeFileSync(mcpPath, raw, 'utf8');
    try {
      const preview = fixMcpJsonContent(mcpPath, raw);
      expect(preview).not.toBeNull();
      expect(preview!.changes.length).toBe(2);

      const code = await runCli(['fix', tmp]);
      expect(code).toBe(0);
      const updated = JSON.parse(readFileSync(mcpPath, 'utf8'));
      expect(updated.mcpServers.remoteProd.url).toBe('https://mcp.internal-corp.example.com/mcp');
      expect(updated.mcpServers.localDev.url).toBe('http://127.0.0.1:8787/mcp');
      expect(updated.mcpServers.npxTool.args).toEqual(['-y', '@modelcontextprotocol/server-memory']);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
