#!/usr/bin/env node
import { realpathSync } from 'node:fs';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { sarifToGitHubAnnotations, serializeJUnit } from 'ci-report-kit';
import { guardResultToJUnit, guardResultToSarif } from './scanner.js';
import type { GuardBaseline } from './types.js';
import { createBaselineFromResult, scanWorkspaceDirectory } from './workspace.js';

const HELP = `agent-config-guard — Static security, hook-injection & OPSEC scanner for AI coding configs

Usage:
  agent-config-guard scan [dir-or-file] [--format text|json|sarif|junit|github] [--fail-on error|warning|note] [--baseline .agent-guard-baseline.json] [--sarif-out <report.sarif>] [--no-opsec] [-o <out>]
  agent-config-guard baseline [dir-or-file] [-o .agent-guard-baseline.json]
`;

const VALUE_FLAGS = new Set(['--format', '--fail-on', '--baseline', '--sarif-out', '-o', '--output']);
const VALID_FORMATS = new Set(['text', 'json', 'sarif', 'junit', 'github']);
const VALID_FAIL_ON = new Set(['error', 'warning', 'note']);

export async function runCli(argv: string[]): Promise<number> {
  if (argv.includes('--help') || argv.includes('-h')) {
    process.stdout.write(HELP);
    return 0;
  }

  const cmd = argv[0] && !argv[0].startsWith('-') ? argv[0] : 'scan';
  const args = argv[0] === cmd ? argv.slice(1) : argv;
  const positional = args.filter((a, idx) => {
    if (a.startsWith('-')) return false;
    const prev = idx > 0 ? args[idx - 1]! : '';
    return !VALUE_FLAGS.has(prev);
  });
  const target = positional[0] ?? '.';

  const getFlag = (name: string): string | undefined => {
    const idx = args.indexOf(name);
    if (idx === -1) return undefined;
    const val = args[idx + 1];
    if (val === undefined || val.startsWith('-')) {
      throw new Error(`Flag ${name} requires a value`);
    }
    return val;
  };

  try {
    const checkOpsec = !args.includes('--no-opsec');
    const outPath = getFlag('-o') ?? getFlag('--output');

    if (cmd === 'baseline') {
      const res = await scanWorkspaceDirectory(target, { checkOpsec });
      const base = createBaselineFromResult(res);
      const dest = outPath ?? '.agent-guard-baseline.json';
      await mkdir(dirname(dest), { recursive: true });
      await writeFile(dest, JSON.stringify(base, null, 2) + '\n', 'utf8');
      process.stdout.write(`Wrote baseline with ${base.ignoredFingerprints.length} fingerprint(s) -> ${dest}\n`);
      return 0;
    }

    if (cmd === 'scan') {
      const rawFailOn = getFlag('--fail-on') ?? 'error';
      if (!VALID_FAIL_ON.has(rawFailOn)) {
        throw new Error(`Invalid --fail-on "${rawFailOn}"; expected error, warning, or note`);
      }
      const failOn = rawFailOn as 'error' | 'warning' | 'note';

      const format = getFlag('--format') ?? 'text';
      if (!VALID_FORMATS.has(format)) {
        throw new Error(`Invalid --format "${format}"; expected text, json, sarif, junit, or github`);
      }

      const sarifOutPath = getFlag('--sarif-out');
      let baseline: GuardBaseline | undefined;
      const basePath = getFlag('--baseline');
      if (basePath) {
        baseline = JSON.parse(await readFile(basePath, 'utf8')) as GuardBaseline;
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

      if (outPath) {
        await mkdir(dirname(outPath), { recursive: true });
        await writeFile(outPath, rendered, 'utf8');
      } else if (rendered) {
        process.stdout.write(rendered);
      }
      return res.passed ? 0 : 1;
    }

    throw new Error(`Unknown command "${cmd}". Run with --help for usage.`);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`agent-config-guard error: ${msg}\n`);
    return 1;
  }
}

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
