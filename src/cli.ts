#!/usr/bin/env node
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { sarifToGitHubAnnotations, serializeJUnit } from 'ci-report-kit';
import { guardResultToJUnit, guardResultToSarif } from './scanner.js';
import type { GuardBaseline } from './types.js';
import { createBaselineFromResult, scanWorkspaceDirectory } from './workspace.js';

const HELP = `agent-config-guard — Static security, hook-injection & OPSEC scanner for AI coding configs

Usage:
  agent-config-guard scan [dir-or-file] [--format text|json|sarif|junit|github] [--fail-on error|warning|note] [--baseline .agent-guard-baseline.json] [--no-opsec] [-o <out>]
  agent-config-guard baseline [dir-or-file] [-o .agent-guard-baseline.json]
`;

export async function runCli(argv: string[]): Promise<number> {
  if (argv.includes('--help') || argv.includes('-h')) {
    process.stdout.write(HELP);
    return 0;
  }

  const cmd = argv[0] && !argv[0].startsWith('-') ? argv[0] : 'scan';
  const args = argv[0] === cmd ? argv.slice(1) : argv;
  const positional = args.filter((a, idx) => {
    if (a.startsWith('-')) return false;
    const prev = idx > 0 ? args[idx - 1] : '';
    return prev !== '--format' && prev !== '--fail-on' && prev !== '--baseline' && prev !== '-o' && prev !== '--output';
  });
  const target = positional[0] ?? '.';

  const getFlag = (name: string): string | undefined => {
    const idx = args.indexOf(name);
    return idx !== -1 ? args[idx + 1] : undefined;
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
      const failOn = (getFlag('--fail-on') as 'error' | 'warning' | 'note' | undefined) ?? 'error';
      const format = getFlag('--format') ?? 'text';
      let baseline: GuardBaseline | undefined;
      const basePath = getFlag('--baseline');
      if (basePath) {
        baseline = JSON.parse(await readFile(basePath, 'utf8')) as GuardBaseline;
      }

      const res = await scanWorkspaceDirectory(target, { checkOpsec, failOn, baseline });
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

if (import.meta.url === `file://${process.argv[1]}`) {
  runCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
