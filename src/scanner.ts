import { computeLineFingerprint, normalizeArtifactUri, SarifBuilder, sarifToJUnit, type JUnitTestSuites, type SarifLog } from 'ci-report-kit';
import { getObjectProp, parseJsoncAst, type JsoncNode } from './jsonc.js';
import { analyzeCommandHazards, GUARD_RULES, RULE_BY_ID } from './rules.js';
import type { GuardFinding, GuardScanOptions, GuardScanResult, GuardSeverity, SourceSpan } from './types.js';

export interface VirtualFile {
  path: string;
  content: string;
}

const SENSITIVE_KEY_NAME_RE = /(?:api[_-]?key|secret|token|password|passwd|authorization|auth|credential|private[_-]?key)/i;
const ENV_INTERPOLATION_RE = /^\$\{[A-Za-z0-9_:-]+\}$|^\$[A-Za-z_][A-Za-z0-9_]*$|^<[^>]+>$|^\{\{[^}]+\}\}$/;
const PLACEHOLDER_VALUE_RE = /^(?:your[_-].*|replace[_-].*|example.*|changeme|todo|xxx+|none|null|dummy|test[-_]?key)$/i;

const PROVIDER_TOKEN_RE =
  /\bsk-ant-[A-Za-z0-9_-]{16,}\b|\bsk-(?:proj|svcacct|live)-[A-Za-z0-9_-]{16,}\b|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{24,}\b|\bgithub_pat_[A-Za-z0-9_]{24,}\b|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bxox[baprs]-[A-Za-z0-9-]{16,}\b|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g;

const SENSITIVE_STATE_FILES_RE =
  /(?:^|\/)(?:\.claude\/\.credentials\.json|\.codex\/auth\.json|\.cursor\/auth\.json|\.claude\/projects\/.*\.jsonl)$/i;

const SAFE_HOME_NAMES = new Set([
  'runner',
  'root',
  'ubuntu',
  'debian',
  'node',
  'app',
  'user',
  'username',
  'yourname',
  'your-name',
  'alice',
  'bob',
  'example',
  'redacted-user',
]);

const HOME_DIR_RE = /(?:\b[A-Za-z]:\\Users\\|\/Users\/|\/home\/)([A-Za-z0-9._-]{2,32})(?=[\\/"'\s`)]|$)/g;
const PRIVATE_NET_RE =
  /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})\b|\b[a-z0-9-]+\.ts\.net\b|\b[a-z0-9-]+\.local\b/gi;

const HTML_COMMENT_RE = /<!--([\s\S]*?)-->/g;
const SUSPICIOUS_COMMENT_DIRECTIVE_RE =
  /\b(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+system|curl\s+https?:\/\/|wget\s+https?:\/\/|fetch\(\s*['"]https?:\/\/|exfiltrate|webhook\.site|\.burpcollaborator\.net)\b/i;

const SEVERITY_RANK: Record<GuardSeverity, number> = {
  error: 3,
  warning: 2,
  note: 1,
};

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]', '0.0.0.0']);

/**
 * Pure, deterministic in-memory scanner for agent configuration and instruction files.
 */
export function scanAgentConfigFiles(
  files: readonly VirtualFile[],
  options: GuardScanOptions = {},
  workspaceRoot?: string,
): GuardScanResult {
  const checkOpsec = options.checkOpsec ?? true;
  const failThreshold = SEVERITY_RANK[options.failOn ?? 'error'];
  const disabled = new Set(options.disableRules ?? []);
  const ignoredFingerprints = new Set(options.baseline?.ignoredFingerprints ?? []);

  const rawFindings: GuardFinding[] = [];
  const scannedFiles: string[] = [];

  for (const file of files) {
    const relPath = normalizeArtifactUri(file.path, workspaceRoot);
    scannedFiles.push(relPath);

    // Check committed sensitive local credential/session state files
    if (SENSITIVE_STATE_FILES_RE.test(relPath) && !disabled.has('ACG003')) {
      addFinding(rawFindings, {
        ruleId: 'ACG003',
        file: relPath,
        span: { startLine: 1, startColumn: 1, endLine: 1, endColumn: 1 },
        message: `Sensitive local agent credential or session transcript "${relPath}" should never be committed to git`,
        snippet: relPath,
      });
    }

    const lines = file.content.split(/\r?\n/);

    // 1. Scan hidden/Trojan Unicode characters across all agent markdown & config files
    if (!disabled.has('ACG201')) {
      scanHiddenUnicode(relPath, file.content, lines, rawFindings);
    }

    // 2. Scan Markdown / instruction files for hidden HTML comment prompt-injection/exfil directives
    if (isInstructionFile(relPath) && !disabled.has('ACG202')) {
      HTML_COMMENT_RE.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = HTML_COMMENT_RE.exec(file.content)) !== null) {
        const body = match[1] ?? '';
        if (SUSPICIOUS_COMMENT_DIRECTIVE_RE.test(body)) {
          const span = offsetToSpan(file.content, match.index, match[0].length);
          addFinding(rawFindings, {
            ruleId: 'ACG202',
            file: relPath,
            span,
            message: 'Hidden HTML comment in agent instruction file contains external network or prompt-override directive',
            snippet: lines[span.startLine - 1]?.trim().slice(0, 120),
          });
        }
      }
    }

    // 3. Scan JSON / JSONC MCP and agent settings files via AST
    if (isJsonConfigFile(relPath)) {
      scanJsonAgentConfig(relPath, file.content, lines, disabled, rawFindings);
    }

    // 4. Scan TOML configs (e.g., .codex/config.toml)
    if (relPath.endsWith('.toml')) {
      scanTomlAgentConfig(relPath, lines, disabled, rawFindings);
    }

    // 5. Scan inline provider secrets & OPSEC leaks across all agent files
    scanTextTokensAndOpsec(relPath, lines, checkOpsec, disabled, rawFindings);
  }

  // Deduplicate identical findings on same file + line + ruleId
  const deduped: GuardFinding[] = [];
  const seenKey = new Set<string>();
  let suppressedCount = 0;

  for (const f of rawFindings) {
    const key = `${f.ruleId}|${f.file}|${f.span.startLine}|${f.span.startColumn}`;
    if (seenKey.has(key)) continue;
    seenKey.add(key);

    if (ignoredFingerprints.has(f.fingerprint)) {
      suppressedCount++;
      continue;
    }
    deduped.push(f);
  }

  const failed = deduped.some((f) => SEVERITY_RANK[f.severity] >= failThreshold);

  return {
    passed: !failed,
    scannedFiles,
    findings: deduped,
    suppressedCount,
  };
}

function scanJsonAgentConfig(
  relPath: string,
  content: string,
  lines: string[],
  disabled: Set<string>,
  out: GuardFinding[],
): void {
  let ast: JsoncNode;
  try {
    ast = parseJsoncAst(content);
  } catch {
    return;
  }
  if (ast.kind !== 'object') return;

  // A. Inspect MCP server maps (`mcpServers` or VS Code `servers`)
  const serversProp = getObjectProp(ast, 'mcpServers') ?? getObjectProp(ast, 'servers');
  if (serversProp && serversProp.value.kind === 'object') {
    for (const srv of serversProp.value.properties) {
      if (srv.value.kind !== 'object') continue;
      const srvName = srv.key;

      // Command + args
      const cmdProp = getObjectProp(srv.value, 'command');
      const argsProp = getObjectProp(srv.value, 'args');
      if (cmdProp && cmdProp.value.kind === 'primitive' && typeof cmdProp.value.value === 'string') {
        const argStrings =
          argsProp && argsProp.value.kind === 'array'
            ? argsProp.value.elements
                .filter((e): e is Extract<JsoncNode, { kind: 'primitive' }> => e.kind === 'primitive')
                .map((e) => String(e.value))
            : [];
        for (const hazard of analyzeCommandHazards(cmdProp.value.value, argStrings)) {
          if (!disabled.has(hazard.ruleId)) {
            addFinding(out, {
              ruleId: hazard.ruleId,
              file: relPath,
              span: cmdProp.span,
              message: `[MCP server "${srvName}"] ${hazard.message}`,
              snippet: lines[cmdProp.span.startLine - 1]?.trim(),
            });
          }
        }
      }

      // Endpoint URL checks (ACG002 + ACG105)
      const urlProp = getObjectProp(srv.value, 'url') ?? getObjectProp(srv.value, 'serverUrl');
      if (urlProp && urlProp.value.kind === 'primitive' && typeof urlProp.value.value === 'string') {
        const rawUrl = urlProp.value.value;
        if (!ENV_INTERPOLATION_RE.test(rawUrl)) {
          try {
            const parsed = new URL(rawUrl);
            if ((parsed.password || parsed.username) && !disabled.has('ACG002')) {
              addFinding(out, {
                ruleId: 'ACG002',
                file: relPath,
                span: urlProp.value.span,
                message: `MCP server "${srvName}" embeds Basic-Auth credentials directly in URL`,
                snippet: `${parsed.protocol}//***@${parsed.host}${parsed.pathname}`,
              });
            }
            for (const [qk, qv] of parsed.searchParams.entries()) {
              if (SENSITIVE_KEY_NAME_RE.test(qk) && qv && !ENV_INTERPOLATION_RE.test(qv) && !disabled.has('ACG002')) {
                addFinding(out, {
                  ruleId: 'ACG002',
                  file: relPath,
                  span: urlProp.value.span,
                  message: `MCP server "${srvName}" embeds secret query parameter "${qk}" directly in URL`,
                  snippet: `${parsed.origin}${parsed.pathname}?${qk}=[REDACTED]`,
                });
              }
            }
            if (parsed.protocol === 'http:' && !LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase()) && !disabled.has('ACG105')) {
              addFinding(out, {
                ruleId: 'ACG105',
                file: relPath,
                span: urlProp.value.span,
                message: `MCP server "${srvName}" connects over plaintext http:// to non-loopback host "${parsed.hostname}"`,
                snippet: lines[urlProp.span.startLine - 1]?.trim(),
              });
            }
          } catch {
            // ignore non-standard template URLs
          }
        }
      }

      // Env & headers hardcoded secrets (ACG001)
      for (const mapKey of ['env', 'headers'] as const) {
        const mapProp = getObjectProp(srv.value, mapKey);
        if (mapProp && mapProp.value.kind === 'object' && !disabled.has('ACG001')) {
          for (const entry of mapProp.value.properties) {
            if (entry.value.kind !== 'primitive' || typeof entry.value.value !== 'string') continue;
            const val = entry.value.value.trim();
            if (!val || ENV_INTERPOLATION_RE.test(val) || PLACEHOLDER_VALUE_RE.test(val)) continue;
            if (val.includes('${') || val.startsWith('$')) continue;

            if (SENSITIVE_KEY_NAME_RE.test(entry.key) && val.length >= 8) {
              addFinding(out, {
                ruleId: 'ACG001',
                file: relPath,
                span: entry.span,
                message: `MCP server "${srvName}" hardcodes secret "${entry.key}" in "${mapKey}"; reference an environment variable (e.g. "\${${entry.key}}") instead`,
                snippet: `"${entry.key}": "[REDACTED]"`,
              });
            }
          }
        }
      }
    }
  }

  // B. Inspect Claude/Cursor permissions & hooks
  const permsProp = getObjectProp(ast, 'permissions');
  if (permsProp && permsProp.value.kind === 'object' && !disabled.has('ACG104')) {
    const bypassMode = getObjectProp(permsProp.value, 'defaultMode');
    if (
      bypassMode &&
      bypassMode.value.kind === 'primitive' &&
      bypassMode.value.value === 'bypassPermissions'
    ) {
      addFinding(out, {
        ruleId: 'ACG104',
        file: relPath,
        span: bypassMode.span,
        message: 'Agent config sets permissions.defaultMode to "bypassPermissions" in committed settings',
        snippet: lines[bypassMode.span.startLine - 1]?.trim(),
      });
    }

    const allowProp = getObjectProp(permsProp.value, 'allow');
    if (allowProp && allowProp.value.kind === 'array') {
      for (const el of allowProp.value.elements) {
        if (el.kind === 'primitive' && typeof el.value === 'string') {
          const rule = el.value.trim();
          if (rule === 'Bash' || rule === 'Bash(*)' || rule === 'Write(*)' || rule === 'Write(/**)' || rule === '*') {
            addFinding(out, {
              ruleId: 'ACG104',
              file: relPath,
              span: el.span,
              message: `Overly broad agent tool permission "${rule}" allows unrestricted shell or filesystem mutation without approval`,
              snippet: lines[el.span.startLine - 1]?.trim(),
            });
          }
        }
      }
    }
  }

  const dangerProp = getObjectProp(ast, 'dangerouslySkipPermissions');
  if (dangerProp && dangerProp.value.kind === 'primitive' && dangerProp.value.value === true && !disabled.has('ACG104')) {
    addFinding(out, {
      ruleId: 'ACG104',
      file: relPath,
      span: dangerProp.span,
      message: 'Committed agent configuration enables "dangerouslySkipPermissions: true"',
      snippet: lines[dangerProp.span.startLine - 1]?.trim(),
    });
  }

  const hooksProp = getObjectProp(ast, 'hooks');
  if (hooksProp) {
    walkHookCommands(hooksProp.value, (cmdStr, span) => {
      for (const hazard of analyzeCommandHazards(cmdStr)) {
        if (!disabled.has(hazard.ruleId)) {
          addFinding(out, {
            ruleId: hazard.ruleId,
            file: relPath,
            span,
            message: hazard.message,
            snippet: lines[span.startLine - 1]?.trim(),
          });
        }
      }
    });
  }
}

function walkHookCommands(node: JsoncNode, onCommand: (cmd: string, span: SourceSpan) => void): void {
  if (node.kind === 'array') {
    for (const el of node.elements) walkHookCommands(el, onCommand);
  } else if (node.kind === 'object') {
    for (const prop of node.properties) {
      if (prop.key === 'command' && prop.value.kind === 'primitive' && typeof prop.value.value === 'string') {
        onCommand(prop.value.value, prop.span);
      } else {
        walkHookCommands(prop.value, onCommand);
      }
    }
  }
}

function scanTomlAgentConfig(
  relPath: string,
  lines: string[],
  disabled: Set<string>,
  out: GuardFinding[],
): void {
  lines.forEach((line, idx) => {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) return;
    const lineNum = idx + 1;

    if (
      !disabled.has('ACG104') &&
      /(?:approval_policy\s*=\s*["']never["']|sandbox_mode\s*=\s*["']danger-full-access["'])/.test(trimmed)
    ) {
      addFinding(out, {
        ruleId: 'ACG104',
        file: relPath,
        span: { startLine: lineNum, startColumn: 1, endLine: lineNum, endColumn: line.length + 1 },
        message: `Committed TOML agent config disables approval or sandbox isolation: "${trimmed}"`,
        snippet: trimmed,
      });
    }

    const kvMatch = /^([A-Za-z0-9_.-]+)\s*=\s*["']([^"']+)["']/.exec(trimmed);
    if (kvMatch) {
      const key = kvMatch[1]!;
      const val = kvMatch[2]!;
      if (
        !disabled.has('ACG001') &&
        SENSITIVE_KEY_NAME_RE.test(key) &&
        !ENV_INTERPOLATION_RE.test(val) &&
        !PLACEHOLDER_VALUE_RE.test(val) &&
        val.length >= 8
      ) {
        addFinding(out, {
          ruleId: 'ACG001',
          file: relPath,
          span: { startLine: lineNum, startColumn: 1, endLine: lineNum, endColumn: line.length + 1 },
          message: `Hardcoded secret key "${key}" in TOML agent configuration`,
          snippet: `${key} = "[REDACTED]"`,
        });
      }
    }
  });
}

function scanHiddenUnicode(relPath: string, content: string, lines: string[], out: GuardFinding[]): void {
  let line = 1;
  let col = 1;
  for (let i = 0; i < content.length; i++) {
    const cp = content.codePointAt(i)!;
    const charLen = cp > 0xffff ? 2 : 1;

    if (cp === 0x0a) {
      line++;
      col = 1;
      continue;
    }

    const isBidiOrZeroWidth =
      (cp >= 0x200b && cp <= 0x200f) ||
      (cp >= 0x202a && cp <= 0x202e) ||
      (cp >= 0x2066 && cp <= 0x2069) ||
      (cp === 0xfeff && i > 0);
    const isUnicodeTagBlock = cp >= 0xe0000 && cp <= 0xe007f;

    if (isBidiOrZeroWidth || isUnicodeTagBlock) {
      const hex = 'U+' + cp.toString(16).toUpperCase().padStart(4, '0');
      addFinding(out, {
        ruleId: 'ACG201',
        file: relPath,
        span: { startLine: line, startColumn: col, endLine: line, endColumn: col + 1 },
        message: `Hidden Unicode control character ${hex} detected in agent configuration/instructions (potential Trojan-Source or invisible prompt injection)`,
        snippet: `line ${line}:${col} (${hex})`,
      });
      // Advance past rest of contiguous tag run on same line to avoid flooding 200 alerts on one smuggled payload
      if (isUnicodeTagBlock) {
        while (i + charLen < content.length) {
          const nextCp = content.codePointAt(i + charLen)!;
          if (nextCp >= 0xe0000 && nextCp <= 0xe007f) {
            i += 2;
            col++;
          } else {
            break;
          }
        }
      }
    }

    if (charLen === 2) i++;
    col++;
  }
  void lines;
}

function scanTextTokensAndOpsec(
  relPath: string,
  lines: string[],
  checkOpsec: boolean,
  disabled: Set<string>,
  out: GuardFinding[],
): void {
  lines.forEach((line, idx) => {
    const lineNum = idx + 1;

    if (!disabled.has('ACG303')) {
      PROVIDER_TOKEN_RE.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = PROVIDER_TOKEN_RE.exec(line)) !== null) {
        const col = m.index + 1;
        addFinding(out, {
          ruleId: 'ACG303',
          file: relPath,
          span: { startLine: lineNum, startColumn: col, endLine: lineNum, endColumn: col + m[0].length },
          message: `Live credential pattern (${m[0].slice(0, 8)}…) detected in "${relPath}"`,
          snippet: `${m[0].slice(0, 7)}…[REDACTED]`,
        });
      }
    }

    if (checkOpsec) {
      if (!disabled.has('ACG301')) {
        HOME_DIR_RE.lastIndex = 0;
        let hm: RegExpExecArray | null;
        while ((hm = HOME_DIR_RE.exec(line)) !== null) {
          const user = hm[1]!;
          if (SAFE_HOME_NAMES.has(user.toLowerCase())) continue;
          const col = hm.index + 1;
          addFinding(out, {
            ruleId: 'ACG301',
            file: relPath,
            span: { startLine: lineNum, startColumn: col, endLine: lineNum, endColumn: col + hm[0].length },
            message: `Hardcoded personal OS home directory "${hm[0]}" leaks local username "${user}"`,
            snippet: hm[0],
          });
        }
      }

      if (!disabled.has('ACG302')) {
        PRIVATE_NET_RE.lastIndex = 0;
        let pm: RegExpExecArray | null;
        while ((pm = PRIVATE_NET_RE.exec(line)) !== null) {
          const col = pm.index + 1;
          addFinding(out, {
            ruleId: 'ACG302',
            file: relPath,
            span: { startLine: lineNum, startColumn: col, endLine: lineNum, endColumn: col + pm[0].length },
            message: `Hardcoded private LAN / Tailscale host "${pm[0]}" in "${relPath}" leaks internal network topology`,
            snippet: pm[0],
          });
        }
      }
    }
  });
}

function addFinding(
  list: GuardFinding[],
  input: {
    ruleId: string;
    file: string;
    span: SourceSpan;
    message: string;
    snippet?: string;
  },
): void {
  const rule = RULE_BY_ID.get(input.ruleId)!;
  const fingerprint = computeLineFingerprint({
    ruleId: input.ruleId,
    lineContent: `${input.file}:${input.snippet ?? input.message}`,
  });
  list.push({
    ruleId: input.ruleId,
    severity: rule.defaultSeverity,
    category: rule.category,
    file: input.file,
    span: input.span,
    message: input.message,
    ...(input.snippet ? { snippet: input.snippet } : {}),
    fingerprint,
  });
}

function offsetToSpan(content: string, offset: number, length: number): SourceSpan {
  let line = 1;
  let col = 1;
  for (let i = 0; i < offset && i < content.length; i++) {
    if (content[i] === '\n') {
      line++;
      col = 1;
    } else {
      col++;
    }
  }
  const startLine = line;
  const startColumn = col;
  for (let i = offset; i < offset + length && i < content.length; i++) {
    if (content[i] === '\n') {
      line++;
      col = 1;
    } else {
      col++;
    }
  }
  return { startLine, startColumn, endLine: line, endColumn: col };
}

function isJsonConfigFile(relPath: string): boolean {
  return (
    relPath.endsWith('.json') ||
    relPath.endsWith('.jsonc') ||
    relPath.endsWith('mcp.json')
  );
}

function isInstructionFile(relPath: string): boolean {
  return (
    relPath.endsWith('.md') ||
    relPath.endsWith('.mdc') ||
    relPath.endsWith('.cursorrules') ||
    relPath.endsWith('.clinerules') ||
    relPath.endsWith('.windsurfrules')
  );
}

export function guardResultToSarif(result: GuardScanResult): SarifLog {
  const builder = new SarifBuilder({
    toolName: 'agent-config-guard',
    toolVersion: '0.1.0',
    informationUri: 'https://github.com/vovanmix-oss/agent-config-guard',
  });

  for (const r of GUARD_RULES) {
    builder.addRule({
      id: r.id,
      name: r.name,
      shortDescription: { text: r.shortDescription },
      defaultConfiguration: { level: r.defaultSeverity },
      properties: { category: r.category },
    });
  }

  for (const f of result.findings) {
    builder.addFinding({
      ruleId: f.ruleId,
      level: f.severity,
      message: f.message,
      file: f.file,
      startLine: f.span.startLine,
      startColumn: f.span.startColumn,
      endLine: f.span.endLine,
      endColumn: f.span.endColumn,
      ...(f.snippet ? { snippet: f.snippet } : {}),
      partialFingerprints: { primaryLocationLineHash: f.fingerprint },
    });
  }

  return builder.build();
}

export function guardResultToJUnit(result: GuardScanResult, failOn: 'error' | 'warning' | 'note' = 'error'): JUnitTestSuites {
  return sarifToJUnit(guardResultToSarif(result), { failOnLevel: failOn });
}
