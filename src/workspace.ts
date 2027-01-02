import { readdir, readFile, stat } from 'node:fs/promises';
import { join, relative } from 'node:path';
import { scanAgentConfigFiles, type VirtualFile } from './scanner.js';
import type { GuardBaseline, GuardScanOptions, GuardScanResult } from './types.js';

export const MAX_SCAN_FILE_BYTES = 2 * 1024 * 1024;

const IGNORED_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  'coverage',
  '.next',
  '.svelte-kit',
  'vendor',
]);

const AGENT_FILE_NAMES = new Set([
  '.mcp.json',
  'mcp.json',
  'claude_desktop_config.json',
  'opencode.json',
  'opencode.jsonc',
  'claude.md',
  'agents.md',
  'gemini.md',
  '.cursorrules',
  '.clinerules',
  '.windsurfrules',
  'skill.md',
]);

const AGENT_CONFIG_DIRS = new Set(['.claude', '.codex', '.cursor', '.windsurf', '.gemini', '.cline']);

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
      lower.endsWith('.mdc') ||
      lower.endsWith('.sh') ||
      lower.endsWith('.bash') ||
      lower.endsWith('.zsh') ||
      lower.endsWith('.ps1') ||
      lower.endsWith('.py') ||
      lower.endsWith('.js') ||
      lower.endsWith('.mjs') ||
      lower.endsWith('.cjs') ||
      lower.endsWith('.ts')
    );
  }
  return false;
}

function compileGitignoreMatcher(gitignoreText: string): (relPosix: string) => boolean {
  const rules: Array<{ regex: RegExp; negated: boolean }> = [];
  for (const rawLine of gitignoreText.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const negated = trimmed.startsWith('!');
    const line = negated ? trimmed.slice(1) : trimmed;
    if (!line) continue;
    const anchored = line.startsWith('/');
    const clean = line.replace(/^\/+/, '').replace(/\/+$/, '');
    if (!clean) continue;
    const escaped = clean
      .replace(/[.+^$${}()|[\]\\]/g, '\\$&')
      .replace(/\*\*/g, '<<GLOBSTAR>>')
      .replace(/\*/g, '[^/]*')
      .replace(/\?/g, '[^/]')
      .replace(/<<GLOBSTAR>>/g, '.*');
    const pattern = anchored || clean.includes('/') ? `^${escaped}(?:/.*)?$` : `(?:^|/)${escaped}(?:/.*)?$`;
    rules.push({ regex: new RegExp(pattern), negated });
  }
  return (relPosix: string) => {
    let ignored = false;
    for (const rule of rules) {
      if (rule.regex.test(relPosix)) {
        ignored = !rule.negated;
      }
    }
    return ignored;
  };
}

export async function discoverAgentFiles(
  targetPath: string,
  options?: Pick<GuardScanOptions, 'respectGitignore'>,
): Promise<{ rootDir: string; files: VirtualFile[] }> {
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

  const respectGitignore = options?.respectGitignore ?? true;
  let isGitignored: (relPosix: string) => boolean = () => false;
  if (respectGitignore) {
    try {
      const gi = await readFile(join(targetPath, '.gitignore'), 'utf8');
      isGitignored = compileGitignoreMatcher(gi);
    } catch {
      // no root .gitignore present
    }
  }

  const discovered: VirtualFile[] = [];

  const walk = async (dir: string): Promise<void> => {
    const entries = await readdir(dir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const abs = join(dir, entry.name);
      const rel = relative(targetPath, abs).replace(/\\/g, '/');
      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        await walk(abs);
      } else if (entry.isFile()) {
        if (isGitignored(rel)) continue;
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
  const { rootDir, files } = await discoverAgentFiles(targetPath, options);
  return scanAgentConfigFiles(files, options, rootDir);
}

export function createBaselineFromResult(result: GuardScanResult): GuardBaseline {
  const unique = Array.from(new Set(result.findings.map((f) => f.fingerprint))).sort();
  return {
    version: 1,
    ignoredFingerprints: unique,
  };
}

export function validateGuardBaseline(input: unknown): GuardBaseline {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('Invalid baseline file: expected a JSON object');
  }
  const obj = input as Record<string, unknown>;
  if (obj['version'] !== 1) {
    throw new Error(`Invalid baseline file: expected version 1, received ${JSON.stringify(obj['version'])}`);
  }
  if (
    !Array.isArray(obj['ignoredFingerprints']) ||
    !obj['ignoredFingerprints'].every((item) => typeof item === 'string')
  ) {
    throw new Error('Invalid baseline file: ignoredFingerprints must be an array of strings');
  }
  return {
    version: 1,
    ignoredFingerprints: obj['ignoredFingerprints'],
  };
}
