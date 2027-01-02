import { isAbsolute, join } from 'node:path';
import { writeFile } from 'node:fs/promises';
import { LOOPBACK_HOSTS } from './scanner.js';
import { discoverAgentFiles } from './workspace.js';

export interface ConfigFixEdit {
  file: string;
  changes: string[];
  updatedContent: string;
}

/**
 * Applies safe, deterministic security remediations to JSON MCP config files:
 * 1. Adds "-y" to bare non-interactive npx server args to prevent terminal hang / prompt hijack.
 * 2. Upgrades remote non-localhost http:// MCP transport URLs to https:// (case-insensitive).
 */
export function fixMcpJsonContent(filePath: string, rawContent: string): ConfigFixEdit | null {
  const lower = filePath.toLowerCase();
  if (!lower.endsWith('.json')) return null;

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawContent);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;

  const root = parsed as Record<string, unknown>;
  const containers = [root['mcpServers'], root['servers'], root['mcp']].filter(
    (c): c is Record<string, unknown> => Boolean(c && typeof c === 'object' && !Array.isArray(c)),
  );
  if (containers.length === 0) return null;

  const changes: string[] = [];
  for (const servers of containers) {
    for (const [name, entry] of Object.entries(servers)) {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
      const srv = entry as Record<string, unknown>;
      if (srv['command'] === 'npx' && Array.isArray(srv['args'])) {
        const args = srv['args'].filter((a): a is string => typeof a === 'string');
        if (args.length > 0 && !args.includes('-y') && !args.includes('--yes')) {
          srv['args'] = ['-y', ...args];
          changes.push(`Added "-y" non-interactive flag to npx server "${name}"`);
        }
      }
      for (const urlKey of ['url', 'httpUrl', 'serverUrl']) {
        const val = srv[urlKey];
        if (typeof val === 'string' && /^http:\/\//i.test(val.trim())) {
          try {
            const u = new URL(val.trim());
            if (u.protocol === 'http:' && !LOOPBACK_HOSTS.has(u.hostname.toLowerCase())) {
              u.protocol = 'https:';
              srv[urlKey] = u.toString();
              changes.push(`Upgraded insecure remote MCP endpoint on "${name}" to HTTPS`);
            }
          } catch {
            // ignore malformed URL
          }
        }
      }
    }
  }

  if (changes.length === 0) return null;
  return {
    file: filePath,
    changes,
    updatedContent: JSON.stringify(parsed, null, 2) + '\n',
  };
}

export async function fixWorkspaceDirectory(
  targetPath: string,
  options: { dryRun?: boolean } = {},
): Promise<ConfigFixEdit[]> {
  const { rootDir, files } = await discoverAgentFiles(targetPath);
  const edits: ConfigFixEdit[] = [];
  for (const f of files) {
    const edit = fixMcpJsonContent(f.path, f.content);
    if (edit) {
      edits.push(edit);
      if (!options.dryRun) {
        await writeFile(isAbsolute(f.path) ? f.path : join(rootDir, f.path), edit.updatedContent, 'utf8');
      }
    }
  }
  return edits;
}

export function formatGuardMarkdownReport(res: {
  passed: boolean;
  scannedFiles: readonly string[];
  findings: ReadonlyArray<{
    file: string;
    severity: string;
    ruleId: string;
    message: string;
    span: { startLine: number };
  }>;
}): string {
  const lines = [
    '<!-- vovanmix-oss:agent-config-guard -->',
    `### Agent Config Guard Security Audit (${res.passed ? 'PASSED' : 'FAILED'})`,
    '',
    `Scanned **${res.scannedFiles.length}** AI/MCP config file(s) — **${res.findings.length}** finding(s).`,
    '',
  ];
  if (res.findings.length > 0) {
    lines.push('| Severity | Rule | Location | Finding |', '| :--- | :--- | :--- | :--- |');
    for (const f of res.findings.slice(0, 25)) {
      lines.push(
        `| **${f.severity.toUpperCase()}** | \`${f.ruleId}\` | \`${f.file}:${f.span.startLine}\` | ${f.message.replace(/\|/g, '\\|')} |`,
      );
    }
    lines.push('', '> Run `npx agent-config-guard fix` locally to auto-remediate safe MCP transport & `npx -y` issues.');
  }
  return lines.join('\n') + '\n';
}
