#!/usr/bin/env node
import { realpathSync } from 'node:fs';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { sarifToGitHubAnnotations, serializeJUnit } from 'ci-report-kit';
import { fixWorkspaceDirectory, formatGuardMarkdownReport } from './fixer.js';
import { GUARD_VERSION, guardResultToJUnit, guardResultToSarif } from './scanner.js';
import type { GuardBaseline } from './types.js';
import { createBaselineFromResult, scanWorkspaceDirectory, validateGuardBaseline } from './workspace.js';

const HELP = `agent-config-guard v${GUARD_VERSION} — Static security, hook-injection & OPSEC scanner for AI coding configs

Usage:
  agent-config-guard scan [dir-or-file] [--format text|json|sarif|junit|github|markdown] [--json] [--fail-on error|warning|note] [--baseline .agent-guard-baseline.json] [--sarif-out <report.sarif>] [--no-opsec] [-o <out>]
  agent-config-guard baseline [dir-or-file] [--no-opsec] [--json] [-o .agent-guard-baseline.json]
  agent-config-guard fix [dir-or-file] [--dry-run] [--json]
`;

const VALUE_FLAGS = new Set(['--format', '--fail-on', '--baseline', '--sarif-out', '-o', '--output']);
const BOOL_FLAGS = new Set(['--no-opsec', '--dry-run', '--github-summary', '--json', '-h', '--help', '--version', '-v']);
const VALID_FORMATS = new Set(['text', 'json', 'sarif', 'junit', 'github', 'markdown']);
const VALID_FAIL_ON = new Set(['error', 'warning', 'note']);

function normalizeArgv(argv: readonly string[]): string[] {
  const out: string[] = [];
  for (const tok of argv) {
    if (tok.startsWith('-') && tok !== '--' && tok.includes('=')) {
      const eq = tok.indexOf('=');
      out.push(tok.slice(0, eq), tok.slice(eq + 1));
    } else {
      out.push(tok);
    }
  }
  return out;
}

export async function runCli(rawArgv: string[]): Promise<number> {
  const argv = normalizeArgv(rawArgv);
  if (argv.includes('--help') || argv.includes('-h')) {
    process.stdout.write(HELP);
    return 0;
  }
  if (argv.includes('--version') || argv.includes('-v')) {
    process.stdout.write(`${GUARD_VERSION}\n`);
    return 0;
  }

  const wantsJsonError =
    argv.includes('--json') ||
    argv.some((tok, idx) => tok === '--format' && argv[idx + 1] === 'json');

  try {
    const cmd = argv[0] && !argv[0].startsWith('-') ? argv[0] : 'scan';
    if (cmd !== 'scan' && cmd !== 'baseline' && cmd !== 'fix') {
      throw new Error(`Unknown command "${cmd}". Run with --help for usage.`);
    }
    const args = argv[0] === cmd ? argv.slice(1) : argv;

    const flags = new Map<string, string>();
    let checkOpsec = true;
    let dryRun = false;
    let jsonFlag = false;
    let writeGhSummary = Boolean(process.env['GITHUB_STEP_SUMMARY']);
    const positional: string[] = [];

    for (let i = 0; i < args.length; i++) {
      const tok = args[i]!;
      if (VALUE_FLAGS.has(tok)) {
        if (i + 1 >= args.length) {
          throw new Error(`Flag ${tok} requires a value`);
        }
        const val = args[++i]!;
        if (val.length === 0 || val.startsWith('-')) {
          throw new Error(`Flag ${tok} requires a non-empty value (received "${val}")`);
        }
        flags.set(tok, val);
      } else if (BOOL_FLAGS.has(tok)) {
        if (tok === '--no-opsec') checkOpsec = false;
        if (tok === '--dry-run') dryRun = true;
        if (tok === '--json') jsonFlag = true;
        if (tok === '--github-summary') writeGhSummary = true;
      } else if (tok.startsWith('-')) {
        throw new Error(`Unknown flag "${tok}"`);
      } else {
        positional.push(tok);
      }
    }

    if (positional.length > 1) {
      throw new Error(`Expected at most 1 target path, received ${positional.length}`);
    }

    const target = positional[0] ?? '.';
    const outPath = flags.get('-o') ?? flags.get('--output');

    if (cmd === 'fix') {
      const edits = await fixWorkspaceDirectory(target, { dryRun });
      if (jsonFlag) {
        process.stdout.write(JSON.stringify({ dryRun, edits }, null, 2) + '\n');
      } else if (edits.length === 0) {
        process.stdout.write('agent-config-guard fix: no auto-fixable MCP JSON issues found.\n');
      } else {
        for (const e of edits) {
          process.stdout.write(`${dryRun ? '[DRY-RUN] ' : '[FIXED] '}${e.file}: ${e.changes.join('; ')}\n`);
        }
      }
      return 0;
    }

    if (cmd === 'baseline') {
      const res = await scanWorkspaceDirectory(target, { checkOpsec });
      const base = createBaselineFromResult(res);
      const dest = outPath ?? '.agent-guard-baseline.json';
      await mkdir(dirname(dest), { recursive: true });
      await writeFile(dest, JSON.stringify(base, null, 2) + '\n', 'utf8');
      if (jsonFlag) {
        process.stdout.write(
          JSON.stringify({ output: dest, count: base.ignoredFingerprints.length, baseline: base }, null, 2) + '\n',
        );
      } else {
        process.stdout.write(`Wrote baseline with ${base.ignoredFingerprints.length} fingerprint(s) -> ${dest}\n`);
      }
      return 0;
    }

    const rawFailOn = flags.get('--fail-on') ?? 'error';
    if (!VALID_FAIL_ON.has(rawFailOn)) {
      throw new Error(`Invalid --fail-on "${rawFailOn}"; expected error, warning, or note`);
    }
    const failOn = rawFailOn as 'error' | 'warning' | 'note';

    const format = jsonFlag ? 'json' : (flags.get('--format') ?? 'text');
    if (!VALID_FORMATS.has(format)) {
      throw new Error(`Invalid --format "${format}"; expected text, json, sarif, junit, github, or markdown`);
    }

    const sarifOutPath = flags.get('--sarif-out');
    let baseline: GuardBaseline | undefined;
    const basePath = flags.get('--baseline');
    if (basePath) {
      const rawBaseline: unknown = JSON.parse(await readFile(basePath, 'utf8'));
      baseline = validateGuardBaseline(rawBaseline);
    }

    const res = await scanWorkspaceDirectory(target, { checkOpsec, failOn, baseline });
    if (sarifOutPath) {
      const sarifJson = JSON.stringify(guardResultToSarif(res), null, 2) + '\n';
      await mkdir(dirname(sarifOutPath), { recursive: true });
      await writeFile(sarifOutPath, sarifJson, 'utf8');
    }

    let rendered = '';
    if (format === 'json') {
      rendered = JSON.stringify(res, null, 2) + '\n';
    } else if (format === 'sarif') {
      rendered = JSON.stringify(guardResultToSarif(res), null, 2) + '\n';
    } else if (format === 'junit') {
      rendered = serializeJUnit(guardResultToJUnit(res, failOn));
    } else if (format === 'markdown') {
      rendered = formatGuardMarkdownReport(res);
    } else if (format === 'github') {
      const lines = sarifToGitHubAnnotations(guardResultToSarif(res));
      rendered = lines.length > 0 ? lines.join('\n') + '\n' : '';
    } else {
      if (res.findings.length === 0) {
        rendered = `agent-config-guard: 0 findings across ${res.scannedFiles.length} agent config file(s)\n`;
      } else {
        const rows = res.findings.map(
          (f) => `${f.file}:${f.span.startLine}:${f.span.startColumn} [${f.severity.toUpperCase()} ${f.ruleId}] ${f.message}`,
        );
        rendered = rows.join('\n') + `\n\n${res.findings.length} finding(s) across ${res.scannedFiles.length} file(s)\n`;
      }
    }

    if (writeGhSummary && process.env['GITHUB_STEP_SUMMARY']) {
      await writeFile(process.env['GITHUB_STEP_SUMMARY'], formatGuardMarkdownReport(res), {
        encoding: 'utf8',
        flag: 'a',
      });
    }
    if (outPath) {
      await mkdir(dirname(outPath), { recursive: true });
      await writeFile(outPath, rendered, 'utf8');
    } else if (rendered) {
      process.stdout.write(rendered);
    }
    return res.passed ? 0 : 1;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (wantsJsonError) {
      process.stdout.write(
        JSON.stringify({ passed: false, error: msg, scannedFiles: [], findings: [], suppressedCount: 0 }, null, 2) +
          '\n',
      );
    } else {
      process.stderr.write(`agent-config-guard error: ${msg}\n`);
    }
    return 2;
  }
}

/* v8 ignore next 14 */
function isDirectCliExecution(metaUrl: string, argv1: string | undefined): boolean {
  if (!argv1) return false;
  try {
    return realpathSync(fileURLToPath(metaUrl)) === realpathSync(resolve(argv1));
  } catch {
    return metaUrl === pathToFileURL(resolve(argv1)).href;
  }
}

if (isDirectCliExecution(import.meta.url, process.argv[1])) {
  runCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
