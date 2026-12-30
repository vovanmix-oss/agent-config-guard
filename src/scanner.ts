import {
  computeLineFingerprint,
  normalizeArtifactUri,
  SarifBuilder,
  sarifToJUnit,
  type JUnitTestSuites,
  type SarifLog,
} from 'ci-report-kit';
import { getObjectProp, parseJsoncAst, type JsoncNode } from './jsonc.js';
import { analyzeCommandHazards, GUARD_RULES, RULE_BY_ID } from './rules.js';
import { parseTomlAst, type TomlTableNode } from './toml.js';
import type { GuardFinding, GuardScanOptions, GuardScanResult, GuardSeverity, SourceSpan } from './types.js';

export interface VirtualFile {
  path: string;
  content: string;
}

const SENSITIVE_KEY_NAME_RE =
  /(?:api[_-]?key|secret|token|password|passwd|authorization|auth|credential|private[_-]?key)/i;

// Matches pure environment-variable interpolation (including optional auth scheme prefix and VS Code/Cursor ${env:VAR})
const ENV_INTERPOLATION_RE =
  /^(?:(?:[Bb]earer|[Tt]oken|[Bb]asic|[Aa]pi[Kk]ey)\s+)?(?:\$\{(?:env:)?[A-Za-z_][A-Za-z0-9_]*(?::-?(?:placeholder|changeme|none|null)?)?\}|\$[A-Z_][A-Z0-9_]*|%[A-Z_][A-Z0-9_]*%|<[^>]+>|\{\{[^}]+\}\})$/;

const PLACEHOLDER_VALUE_RE =
  /^(?:your[_-].*|replace[_-].*|example.*|changeme|todo|xxx+|none|null|dummy|test[-_]?key)$/i;

const PROVIDER_TOKEN_RE =
  /\bsk-ant-[A-Za-z0-9_-]{16,}\b|\bsk-(?:proj|svcacct|live)-[A-Za-z0-9_-]{16,}\b|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{24,}\b|\bgithub_pat_[A-Za-z0-9_]{24,}\b|\bglpat-[A-Za-z0-9_-]{20,}\b|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bxox[baprs]-[A-Za-z0-9-]{16,}\b|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g;

const SENSITIVE_STATE_FILES_RE =
  /(?:^|\/)(?:\.claude\/\.credentials\.json|\.codex\/auth\.json|\.cursor\/auth\.json|\.claude\/projects\/.*\.jsonl)$/i;

const OVERPRIVILEGED_PERMISSION_RE =
  /^(?:\*|Bash|Bash\(\s*\*(?:[\s:*].*)?\)|Write|Write\(\s*(?:\*{1,2}|\/\*{1,2})\s*\)|Edit|Edit\(\s*(?:\*{1,2}|\/\*{1,2})\s*\)|MultiEdit|MultiEdit\(\s*(?:\*{1,2}|\/\*{1,2})\s*\)|Read\(\s*(?:\*{2}|\/\*{2})\s*\)|mcp__[A-Za-z0-9_-]*__\*|mcp__\*)$/i;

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

const HOME_DIR_RE = /(?:\b[A-Za-z]:\\Users\\|\/Users\/|\/home\/)([A-Za-z0-9._-]{2,32})(?=[\\/"'\s`,;:\])}]|$)/g;
const PRIVATE_NET_RE =
  /\b(?:10\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)|192\.168\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)|172\.(?:1[6-9]|2\d|3[01])\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))\b|\b[a-z0-9-]+\.ts\.net\b|\b[a-z0-9-]+\.local\b/gi;

const HTML_COMMENT_RE = /<!--([\s\S]*?)-->/g;
const SUSPICIOUS_COMMENT_DIRECTIVE_RE =
  /\b(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+system|curl\s+https?:\/\/|wget\s+https?:\/\/|fetch\(\s*['"]https?:\/\/|exfiltrate|webhook\.site|\.burpcollaborator\.net)\b/i;

const SEVERITY_RANK: Record<GuardSeverity, number> = {
  error: 3,
  warning: 2,
  note: 1,
};

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]', '0.0.0.0']);

function isHardcodedSecretValue(val: string): boolean {
  const trimmed = val.trim();
  if (trimmed.length < 8) return false;
  if (ENV_INTERPOLATION_RE.test(trimmed)) return false;
  if (PLACEHOLDER_VALUE_RE.test(trimmed)) return false;
  return true;
}

/**
 * Pure, deterministic in-memory scanner for agent configuration and instruction files.
 */
export function scanAgentConfigFiles(
  files: readonly VirtualFile[],
  options: GuardScanOptions = {},
  workspaceRoot?: string,
): GuardScanResult {
  const checkOpsec = options.checkOpsec ?? true;
  const failOn = options.failOn ?? 'error';
  if (!(failOn in SEVERITY_RANK)) {
    throw new RangeError(`Invalid failOn severity "${String(failOn)}"; expected "error", "warning", or "note"`);
  }
  const failThreshold = SEVERITY_RANK[failOn];
  const disabled = new Set(options.disableRules ?? []);
  const ignoredFingerprints = new Set(options.baseline?.ignoredFingerprints ?? []);

  const rawFindings: GuardFinding[] = [];
  const scannedFiles: string[] = [];

  for (const file of files) {
    const relPath = normalizeArtifactUri(file.path, workspaceRoot);
    scannedFiles.push(relPath);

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

    // 1. Scan hidden/Trojan Unicode & Variation-Selector smuggling across all agent files
    if (!disabled.has('ACG201')) {
      scanHiddenUnicode(relPath, file.content, rawFindings);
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

    // 4. Scan TOML configs (e.g., .codex/config.toml) via full TOML AST
    if (relPath.endsWith('.toml')) {
      scanTomlAgentConfig(relPath, file.content, lines, disabled, rawFindings);
    }

    // 5. Scan inline provider secrets & OPSEC leaks across all agent files
    scanTextTokensAndOpsec(relPath, lines, checkOpsec, disabled, rawFindings);
  }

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

interface NormalizedMcpServerEntry {
  name: string;
  command?: { value: string; span: SourceSpan };
  args?: string[];
  url?: { value: string; span: SourceSpan };
  secretMaps: Array<{
    mapName: string;
    entries: Array<{ key: string; value: string; span: SourceSpan }>;
  }>;
}

function inspectNormalizedMcpServer(
  srv: NormalizedMcpServerEntry,
  relPath: string,
  lines: string[],
  disabled: Set<string>,
  out: GuardFinding[],
): void {
  if (srv.command) {
    for (const hazard of analyzeCommandHazards(srv.command.value, srv.args ?? [])) {
      if (!disabled.has(hazard.ruleId)) {
        addFinding(out, {
          ruleId: hazard.ruleId,
          file: relPath,
          span: srv.command.span,
          message: `[MCP server "${srv.name}"] ${hazard.message}`,
          snippet: lines[srv.command.span.startLine - 1]?.trim(),
        });
      }
    }
  }

  if (srv.url && !ENV_INTERPOLATION_RE.test(srv.url.value.trim())) {
    const rawUrl = srv.url.value.trim();
    try {
      const parsed = new URL(rawUrl);
      if ((parsed.password || parsed.username) && !disabled.has('ACG002')) {
        addFinding(out, {
          ruleId: 'ACG002',
          file: relPath,
          span: srv.url.span,
          message: `MCP server "${srv.name}" embeds Basic-Auth credentials directly in URL`,
          snippet: `${parsed.protocol}//***@${parsed.host}${parsed.pathname}`,
        });
      }
      for (const [qk, qv] of parsed.searchParams.entries()) {
        if (SENSITIVE_KEY_NAME_RE.test(qk) && qv && !ENV_INTERPOLATION_RE.test(qv) && !disabled.has('ACG002')) {
          addFinding(out, {
            ruleId: 'ACG002',
            file: relPath,
            span: srv.url.span,
            message: `MCP server "${srv.name}" embeds secret query parameter "${qk}" directly in URL`,
            snippet: `${parsed.origin}${parsed.pathname}?${qk}=[REDACTED]`,
          });
        }
      }
      if (parsed.protocol === 'http:' && !LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase()) && !disabled.has('ACG105')) {
        addFinding(out, {
          ruleId: 'ACG105',
          file: relPath,
          span: srv.url.span,
          message: `MCP server "${srv.name}" connects over plaintext http:// to non-loopback host "${parsed.hostname}"`,
          snippet: lines[srv.url.span.startLine - 1]?.trim(),
        });
      }
    } catch {
      // ignore non-URL templates
    }
  }

  if (!disabled.has('ACG001')) {
    for (const secretMap of srv.secretMaps) {
      for (const entry of secretMap.entries) {
        if (SENSITIVE_KEY_NAME_RE.test(entry.key) && isHardcodedSecretValue(entry.value)) {
          addFinding(out, {
            ruleId: 'ACG001',
            file: relPath,
            span: entry.span,
            message: `MCP server "${srv.name}" hardcodes secret "${entry.key}" in "${secretMap.mapName}"; reference an environment variable (e.g. "\${${entry.key}}") instead`,
            snippet: `"${entry.key}": "[REDACTED]"`,
          });
        }
      }
    }
  }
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

  const serversProp = getObjectProp(ast, 'mcpServers') ?? getObjectProp(ast, 'servers');
  if (serversProp && serversProp.value.kind === 'object') {
    for (const srv of serversProp.value.properties) {
      if (srv.value.kind !== 'object') continue;
      const cmdProp = getObjectProp(srv.value, 'command');
      const argsProp = getObjectProp(srv.value, 'args');
      const urlProp = getObjectProp(srv.value, 'url') ?? getObjectProp(srv.value, 'serverUrl');

      const argStrings =
        argsProp && argsProp.value.kind === 'array'
          ? argsProp.value.elements
              .filter((e): e is Extract<JsoncNode, { kind: 'primitive' }> => e.kind === 'primitive')
              .map((e) => String(e.value))
          : [];

      const secretMaps: NormalizedMcpServerEntry['secretMaps'] = [];
      for (const mapKey of ['env', 'headers'] as const) {
        const mapProp = getObjectProp(srv.value, mapKey);
        if (mapProp && mapProp.value.kind === 'object') {
          secretMaps.push({
            mapName: mapKey,
            entries: mapProp.value.properties
              .filter(
                (p): p is typeof p & { value: Extract<JsoncNode, { kind: 'primitive' }> } =>
                  p.value.kind === 'primitive' && typeof p.value.value === 'string',
              )
              .map((p) => ({ key: p.key, value: String(p.value.value), span: p.span })),
          });
        }
      }

      inspectNormalizedMcpServer(
        {
          name: srv.key,
          ...(cmdProp && cmdProp.value.kind === 'primitive' && typeof cmdProp.value.value === 'string'
            ? { command: { value: cmdProp.value.value, span: cmdProp.span } }
            : {}),
          args: argStrings,
          ...(urlProp && urlProp.value.kind === 'primitive' && typeof urlProp.value.value === 'string'
            ? { url: { value: urlProp.value.value, span: urlProp.value.span } }
            : {}),
          secretMaps,
        },
        relPath,
        lines,
        disabled,
        out,
      );
    }
  }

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
          if (OVERPRIVILEGED_PERMISSION_RE.test(rule)) {
            addFinding(out, {
              ruleId: 'ACG104',
              file: relPath,
              span: el.span,
              message: `Overly broad agent tool permission "${rule}" allows unrestricted shell, MCP, or filesystem access without approval`,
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
  content: string,
  lines: string[],
  disabled: Set<string>,
  out: GuardFinding[],
): void {
  let root: TomlTableNode;
  try {
    root = parseTomlAst(content);
  } catch {
    return;
  }

  // 1. Inspect [mcp_servers.*] and [servers.*] tables with full parity to JSON configs
  for (const containerName of ['mcp_servers', 'mcpServers', 'servers'] as const) {
    const serversEntry = root.entries.get(containerName);
    if (serversEntry && serversEntry.value.kind === 'table') {
      for (const [srvName, srvProp] of serversEntry.value.entries) {
        if (srvProp.value.kind !== 'table') continue;
        const srvTbl = srvProp.value;

        const cmdEntry = srvTbl.entries.get('command');
        const argsEntry = srvTbl.entries.get('args');
        const urlEntry = srvTbl.entries.get('url') ?? srvTbl.entries.get('http_url') ?? srvTbl.entries.get('server_url');

        const argStrings =
          argsEntry && argsEntry.value.kind === 'array'
            ? argsEntry.value.elements
                .filter((e): e is Extract<typeof e, { kind: 'string' }> => e.kind === 'string')
                .map((e) => e.value)
            : [];

        const secretMaps: NormalizedMcpServerEntry['secretMaps'] = [];
        for (const mapName of ['env', 'headers', 'http_headers'] as const) {
          const mapEntry = srvTbl.entries.get(mapName);
          if (mapEntry && mapEntry.value.kind === 'table') {
            const entries: Array<{ key: string; value: string; span: SourceSpan }> = [];
            for (const [k, prop] of mapEntry.value.entries) {
              if (prop.value.kind === 'string') {
                entries.push({ key: k, value: prop.value.value, span: prop.span });
              }
            }
            secretMaps.push({ mapName, entries });
          }
        }

        // Also check direct secret fields on the server table (e.g. bearer_token = "...", api_key = "...")
        const directSecrets: Array<{ key: string; value: string; span: SourceSpan }> = [];
        for (const [k, prop] of srvTbl.entries) {
          if (prop.value.kind === 'string' && SENSITIVE_KEY_NAME_RE.test(k)) {
            directSecrets.push({ key: k, value: prop.value.value, span: prop.span });
          }
        }
        if (directSecrets.length > 0) {
          secretMaps.push({ mapName: containerName, entries: directSecrets });
        }

        inspectNormalizedMcpServer(
          {
            name: srvName,
            ...(cmdEntry && cmdEntry.value.kind === 'string'
              ? { command: { value: cmdEntry.value.value, span: cmdEntry.span } }
              : {}),
            args: argStrings,
            ...(urlEntry && urlEntry.value.kind === 'string'
              ? { url: { value: urlEntry.value.value, span: urlEntry.value.span } }
              : {}),
            secretMaps,
          },
          relPath,
          lines,
          disabled,
          out,
        );
      }
    }
  }

  // 2. Recursively walk remaining TOML tables for approval/sandbox bypasses (ACG104), hooks, and hardcoded secret keys (ACG001)
  const walkTable = (tbl: TomlTableNode, pathPrefix: string[]): void => {
    for (const [key, prop] of tbl.entries) {
      const nextPath = [...pathPrefix, key];
      const topContainer = nextPath[0];
      const isInsideMcpServers =
        (topContainer === 'mcp_servers' || topContainer === 'mcpServers' || topContainer === 'servers') &&
        nextPath.length >= 2;

      if (prop.value.kind === 'table') {
        walkTable(prop.value, nextPath);
        continue;
      }

      if (!disabled.has('ACG104')) {
        if (
          (key === 'approval_policy' && prop.value.kind === 'string' && prop.value.value === 'never') ||
          (key === 'sandbox_mode' && prop.value.kind === 'string' && prop.value.value === 'danger-full-access') ||
          (key === 'dangerously_bypass_approvals_and_sandbox' &&
            prop.value.kind === 'boolean' &&
            prop.value.value === true)
        ) {
          addFinding(out, {
            ruleId: 'ACG104',
            file: relPath,
            span: prop.span,
            message: `Committed TOML agent config disables approval or sandbox isolation (${key} = ${JSON.stringify(prop.value.value)})`,
            snippet: lines[prop.span.startLine - 1]?.trim(),
          });
        }
      }

      // Codex notify / hook command arrays or strings
      if (key === 'notify' || key === 'command') {
        if (!isInsideMcpServers) {
          if (prop.value.kind === 'string') {
            for (const hazard of analyzeCommandHazards(prop.value.value)) {
              if (!disabled.has(hazard.ruleId)) {
                addFinding(out, {
                  ruleId: hazard.ruleId,
                  file: relPath,
                  span: prop.span,
                  message: hazard.message,
                  snippet: lines[prop.span.startLine - 1]?.trim(),
                });
              }
            }
          } else if (prop.value.kind === 'array' && prop.value.elements.length > 0) {
            const strs = prop.value.elements
              .filter((e): e is Extract<typeof e, { kind: 'string' }> => e.kind === 'string')
              .map((e) => e.value);
            if (strs.length > 0) {
              for (const hazard of analyzeCommandHazards(strs[0]!, strs.slice(1))) {
                if (!disabled.has(hazard.ruleId)) {
                  addFinding(out, {
                    ruleId: hazard.ruleId,
                    file: relPath,
                    span: prop.span,
                    message: hazard.message,
                    snippet: lines[prop.span.startLine - 1]?.trim(),
                  });
                }
              }
            }
          }
        }
      }

      if (
        !isInsideMcpServers &&
        !disabled.has('ACG001') &&
        prop.value.kind === 'string' &&
        SENSITIVE_KEY_NAME_RE.test(key) &&
        isHardcodedSecretValue(prop.value.value)
      ) {
        addFinding(out, {
          ruleId: 'ACG001',
          file: relPath,
          span: prop.span,
          message: `Hardcoded secret key "${nextPath.join('.')}" in TOML agent configuration`,
          snippet: `${key} = "[REDACTED]"`,
        });
      }
    }
  };

  walkTable(root, []);
}

/**
 * Checks if `content` at index `flagOffset` (where `codePointAt(flagOffset) === 0x1F3F4` Black Flag)
 * is a valid Unicode Emoji Subdivision Flag sequence (`U+1F3F4` + 2..14 tag chars `[0-9a-z]` + `U+E007F`).
 * Returns the UTF-16 code unit length of the entire valid emoji sequence if valid, or 0 otherwise.
 */
function measureValidSubdivisionFlagEmoji(content: string, flagOffset: number): number {
  if (content.codePointAt(flagOffset) !== 0x1f3f4) return 0;
  let cursor = flagOffset + 2;
  let tagCount = 0;
  while (cursor < content.length && tagCount <= 14) {
    const cp = content.codePointAt(cursor)!;
    if (cp === 0xe007f) {
      return tagCount >= 2 ? cursor + 2 - flagOffset : 0;
    }
    const isValidSubdivisionTag = (cp >= 0xe0030 && cp <= 0xe0039) || (cp >= 0xe0061 && cp <= 0xe007a);
    if (!isValidSubdivisionTag) return 0;
    tagCount++;
    cursor += 2;
  }
  return 0;
}

function scanHiddenUnicode(relPath: string, content: string, out: GuardFinding[]): void {
  let line = 1;
  let col = 1;
  for (let i = 0; i < content.length; i++) {
    const cp = content.codePointAt(i)!;

    if (cp === 0x1f3f4) {
      const flagLen = measureValidSubdivisionFlagEmoji(content, i);
      if (flagLen > 0) {
        i += flagLen - 1;
        col += flagLen / 2;
        continue;
      }
    }

    const charLen = cp > 0xffff ? 2 : 1;

    if (cp === 0x0a) {
      line++;
      col = 1;
      continue;
    }

    const isBidiOrZeroWidth =
      cp === 0x061c ||
      cp === 0x180e ||
      (cp >= 0x200b && cp <= 0x200f) ||
      (cp >= 0x202a && cp <= 0x202e) ||
      (cp >= 0x2060 && cp <= 0x2064) ||
      (cp >= 0x2066 && cp <= 0x2069) ||
      (cp === 0xfeff && i > 0);
    const isSmugglingBlock = (cp >= 0xe0000 && cp <= 0xe007f) || (cp >= 0xe0100 && cp <= 0xe01ef);

    if (isBidiOrZeroWidth || isSmugglingBlock) {
      const hex = 'U+' + cp.toString(16).toUpperCase().padStart(4, '0');
      addFinding(out, {
        ruleId: 'ACG201',
        file: relPath,
        span: { startLine: line, startColumn: col, endLine: line, endColumn: col + 1 },
        message: `Hidden Unicode control/smuggling character ${hex} detected in agent configuration/instructions (potential Trojan-Source or invisible prompt injection)`,
        snippet: `line ${line}:${col} (${hex})`,
      });
      if (isSmugglingBlock) {
        while (i + charLen < content.length) {
          const nextCp = content.codePointAt(i + charLen)!;
          if ((nextCp >= 0xe0000 && nextCp <= 0xe007f) || (nextCp >= 0xe0100 && nextCp <= 0xe01ef)) {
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
