import { readdir, readFile, stat } from 'node:fs/promises';
import { join, relative } from 'node:path';
import { scanAgentConfigFiles, type VirtualFile } from './scanner.js';
import type { GuardBaseline, GuardScanOptions, GuardScanResult } from './types.js';

export const MAX_SCAN_FILE_BYTES = 2 * 1024 * 1024;

const IGNORED_DIRS = new Set(['.git', 'node_modules', 'dist', 'build', 'coverage', '.next', '.svelte-kit', 'vendor']);

const AGENT_FILE_NAMES = new Set([
  '.mcp.json',
  'mcp.json',
  'claude_desktop_config.json',
  'claude.md',
  'agents.md',
  'gemini.md',
  '.cursorrules',
  '.clinerules',
  '.windsurfrules',
  'skill.md',
]);

const AGENT_CONFIG_DIRS = new Set(['.claude', '.codex', '.cursor']);

export function isTargetAgentFile(relPosixPath: string): boolean {
  const lower = relPosixPath.toLowerCase();
  const base = lower.split('/').pop() ?? '';
  if (AGENT_FILE_NAMES.has(base)) return true;
  if (lower === '.github/copilot-instructions.md') return true;
  if (lower === '.vscode/mcp.json') return true;

  const segments = lower.split('/');
  if (segments.some((seg) => AGENT_CONFIG_DIRS.has(seg))) {
    return (
      lower.endsWith('.json') ||
      lower.endsWith('.jsonc') ||
      lower.endsWith('.jsonl') ||
      lower.endsWith('.toml') ||
      lower.endsWith('.yaml') ||
      lower.endsWith('.yml') ||
      lower.endsWith('.md') ||
      lower.endsWith('.mdc')
    );
  }
  return false;
}

export async function discoverAgentFiles(targetPath: string): Promise<{ rootDir: string; files: VirtualFile[] }> {
  const info = await stat(targetPath);
  if (info.isFile()) {
    if (info.size > MAX_SCAN_FILE_BYTES) {
      throw new RangeError(
        `Target file "${targetPath}" (${info.size} bytes) exceeds maximum scan size (${MAX_SCAN_FILE_BYTES} bytes)`,
      );
    }
    const content = await readFile(targetPath, 'utf8');
    return { rootDir: join(targetPath, '..'), files: [{ path: targetPath, content }] };
  }

  const discovered: VirtualFile[] = [];

  const walk = async (dir: string): Promise<void> => {
    const entries = await readdir(dir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        await walk(join(dir, entry.name));
      } else if (entry.isFile()) {
        const abs = join(dir, entry.name);
        const rel = relative(targetPath, abs).replace(/\\/g, '/');
        if (isTargetAgentFile(rel)) {
          const fileStat = await stat(abs);
          if (fileStat.size <= MAX_SCAN_FILE_BYTES) {
            const content = await readFile(abs, 'utf8');
            discovered.push({ path: rel, content });
          }
        }
      }
    }
  };

  await walk(targetPath);
  return { rootDir: targetPath, files: discovered };
}

export async function scanWorkspaceDirectory(
  targetPath: string,
  options?: GuardScanOptions,
): Promise<GuardScanResult> {
  const { rootDir, files } = await discoverAgentFiles(targetPath);
  return scanAgentConfigFiles(files, options, rootDir);
}

export function createBaselineFromResult(result: GuardScanResult): GuardBaseline {
  const unique = Array.from(new Set(result.findings.map((f) => f.fingerprint))).sort();
  return {
    version: 1,
    ignoredFingerprints: unique,
  };
}
