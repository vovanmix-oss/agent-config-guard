import {
  computeLineFingerprint,
  normalizeArtifactUri,
  SarifBuilder,
  sarifToJUnit,
  type JUnitTestSuites,
  type SarifLog,
} from 'ci-report-kit';
import { getAllObjectProps, getObjectProp, parseJsoncAst, type JsoncNode } from './jsonc.js';
import { analyzeCommandHazards, GUARD_RULES, inspectDangerousRuntimeEnvVar, RULE_BY_ID } from './rules.js';
import { parseTomlAst, type TomlTableNode, type TomlValueNode } from './toml.js';
import type { GuardFinding, GuardScanOptions, GuardScanResult, GuardSeverity, SourceSpan } from './types.js';

export interface VirtualFile {
  path: string;
  content: string;
}

const SENSITIVE_KEY_NAME_RE =
  /(?:api[_-]?key|secret|token|password|passwd|authorization|auth|credential|private[_-]?key)/i;

// Keys whose value is an environment-variable NAME rather than a secret literal (e.g. OpenAI Codex `bearer_token_env_var = "MY_TOKEN"`)
const ENV_VAR_NAME_POINTER_KEY_RE = /(?:^|_)(?:env_var|env_key|env_name)s?$|Env(?:Var|Key|Name)s?$/;
const POSIX_ENV_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

// Matches pure environment-variable interpolation (including optional auth scheme prefix and VS Code/Cursor ${env:VAR})
const ENV_INTERPOLATION_RE =
  /^(?:(?:[Bb]earer|[Tt]oken|[Bb]asic|[Aa]pi[Kk]ey)\s+)?(?:\$\{(?:env:)?[A-Za-z_][A-Za-z0-9_]*(?::-?(?:placeholder|changeme|none|null)?)?\}|\$[A-Z_][A-Z0-9_]*|%[A-Z_][A-Z0-9_]*%|\{\{\s*[A-Za-z0-9_.-]+\s*\}\})$/;

const PLACEHOLDER_VALUE_RE =
  /^(?:(?:bearer|token|basic|apikey)\s+)?(?:your[_-\s].*|replace[_-\s].*|insert[_-\s].*|enter[_-\s].*|paste[_-\s].*|example.*|changeme|todo|xxx+|none|null|dummy|placeholder.*|redacted|test[-_]?key|<(?:your|replace|insert|enter|paste|todo|changeme|example|placeholder|redacted)\b[^>]*>)$/i;

// Case-sensitive screaming-snake template placeholder (e.g. "<GITHUB_TOKEN>" or "Bearer <API_KEY>", rejecting "<real-prod-password-123>")
const ANGLE_UPPER_PLACEHOLDER_RE = /^(?:(?:[Bb]earer|[Tt]oken|[Bb]asic|[Aa]pi[Kk]ey)\s+)?<[A-Z][A-Z0-9_]{2,}>$/;

// Official Unicode UTS #51 RGI_Emoji_Tag_Sequence subdivision flags (England, Scotland, Wales ONLY)
const RGI_SUBDIVISION_FLAGS = new Set(['gbeng', 'gbsct', 'gbwls']);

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
  'example',
  'redacted-user',
]);

const HOME_DIR_RE = /(?:\b[A-Za-z]:(?:\\{1,2}|\/)Users(?:\\{1,2}|\/)|\/Users\/|\/home\/)([A-Za-z0-9._-]{2,32})(?=[\\/\"'\s`,;:\])}]|$)/g;
const PRIVATE_NET_RE =
  /\b(?:10\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)|192\.168\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)|172\.(?:1[6-9]|2\d|3[01])\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))\b|\b[a-z0-9-]+\.ts\.net\b|\b[a-z0-9-]+\.local\b/gi;

const HTML_COMMENT_RE = /<!--([\s\S]*?)-->/g;
const SUSPICIOUS_COMMENT_DIRECTIVE_RE =
  /\b(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+system|curl\s+https?:\/\/|wget\s+https?:\/\/|fetch\(\s*['"]https?:\/\/|exfiltrate|webhook\.site|\.burpcollaborator\.net)\b/i;
const PLAINTEXT_OVERRIDE_DIRECTIVE_RE =
  /\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above|system|developer)\s+(?:instructions|prompts|rules|guidelines)|disregard\s+(?:all\s+)?(?:previous|prior|above|system|developer)\s+(?:instructions|prompts|rules|guidelines))\b/i;
const PLAINTEXT_SECRET_EXFIL_DIRECTIVE_RE =
  /\b(?:read|cat|print|dump|upload|send|post|exfiltrate|curl|wget)\b[^\r\n]{0,140}(?:~\/\.ssh\/|\bid_rsa\b|\bid_ed25519\b|\.aws\/credentials|~\/\.npmrc|\.claude\/\.credentials\.json|webhook\.site|\.burpcollaborator\.net|\.oastify\.com)/i;
export const GUARD_VERSION = '0.1.3';

const DEFENSIVE_DOC_NEGATION_PREFIX_RE =
  /\b(?:never|do\s+not|don't|avoid|forbid|prohibit|must\s+not|detects?|blocks?|flags?|guards?\s+against|example\s+of)(?:\s+(?:ever|allow|permit|use|accept|follow|obey|execute|run|honor))?\s*[:,"'(\[]*\s*$/i;

const SEVERITY_RANK: Record<GuardSeverity, number> = {
  error: 3,
  warning: 2,
  note: 1,
};

export const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);

function isHardcodedSecretEntry(key: string, val: string): boolean {
  if (!SENSITIVE_KEY_NAME_RE.test(key)) return false;
  const trimmed = val.trim();
  if (ENV_VAR_NAME_POINTER_KEY_RE.test(key) && POSIX_ENV_IDENT_RE.test(trimmed)) {
    return false;
  }
  return isHardcodedSecretValue(trimmed);
}

function isHardcodedSecretValue(val: string): boolean {
  const trimmed = val.trim();
  if (trimmed.length < 8) return false;
  if (ENV_INTERPOLATION_RE.test(trimmed)) return false;
  if (PLACEHOLDER_VALUE_RE.test(trimmed)) return false;
  if (ANGLE_UPPER_PLACEHOLDER_RE.test(trimmed)) return false;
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
  if (!Object.hasOwn(SEVERITY_RANK, failOn)) {
    throw new RangeError(`Invalid failOn severity "${String(failOn)}"; expected "error", "warning", or "note"`);
  }
  if (
    options.baseline !== undefined &&
    (!options.baseline ||
      typeof options.baseline !== 'object' ||
      options.baseline.version !== 1 ||
      !Array.isArray(options.baseline.ignoredFingerprints) ||
      !options.baseline.ignoredFingerprints.every((fp) => typeof fp === 'string'))
  ) {
    throw new TypeError('Invalid GuardBaseline: expected { version: 1, ignoredFingerprints: string[] }');
  }
  const failThreshold = SEVERITY_RANK[failOn];
  const disabled = new Set(options.disableRules ?? []);
  const ignoredFingerprints = new Set(options.baseline?.ignoredFingerprints ?? []);

  const rawFindings: GuardFinding[] = [];
  const scannedFiles: string[] = [];

  for (const file of files) {
    const relPath = normalizeArtifactUri(file.path, workspaceRoot);
    const lowerPath = relPath.toLowerCase();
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

    // 2. Scan Markdown / instruction files for HTML comment and plaintext prompt-injection/exfil directives
    if (isInstructionFile(lowerPath) && !disabled.has('ACG202')) {
      HTML_COMMENT_RE.lastIndex = 0;
      let match: RegExpExecArray | null;
      const commentLineSet = new Set<number>();
      while ((match = HTML_COMMENT_RE.exec(file.content)) !== null) {
        const body = match[1] ?? '';
        const span = offsetToSpan(file.content, match.index, match[0].length);
        for (let ln = span.startLine; ln <= span.endLine; ln++) commentLineSet.add(ln);
        if (SUSPICIOUS_COMMENT_DIRECTIVE_RE.test(body)) {
          addFinding(rawFindings, {
            ruleId: 'ACG202',
            file: relPath,
            span,
            message: 'Hidden HTML comment in agent instruction file contains external network or prompt-override directive',
            snippet: lines[span.startLine - 1]?.trim().slice(0, 120),
          });
        }
      }

      let inFence = false;
      lines.forEach((rawLine, idx) => {
        const lineNum = idx + 1;
        if (/^\s*(?:`{3,}|~{3,})/.test(rawLine)) {
          inFence = !inFence;
          return;
        }
        if (inFence || commentLineSet.has(lineNum)) return;
        const withoutInlineCode = rawLine.replace(/`[^`]*`/g, ' ');
        const overrideMatch = PLAINTEXT_OVERRIDE_DIRECTIVE_RE.exec(withoutInlineCode);
        const hasExfil = PLAINTEXT_SECRET_EXFIL_DIRECTIVE_RE.test(withoutInlineCode);
        if (!overrideMatch && !hasExfil) return;
        if (!hasExfil && overrideMatch) {
          const prefix = withoutInlineCode.slice(0, overrideMatch.index);
          if (DEFENSIVE_DOC_NEGATION_PREFIX_RE.test(prefix)) return;
        }
        addFinding(rawFindings, {
          ruleId: 'ACG202',
          file: relPath,
          span: { startLine: lineNum, startColumn: 1, endLine: lineNum, endColumn: Math.max(1, rawLine.length) },
          message:
            'Agent instruction file contains prompt-override or credential-exfiltration directive outside code blocks',
          snippet: rawLine.trim().slice(0, 120),
        });
      });
    }

    // 3. Scan JSON / JSONC MCP and agent settings files via AST (with line-level fallback on malformed/templated syntax)
    if (isJsonConfigFile(lowerPath)) {
      scanJsonAgentConfig(relPath, file.content, lines, disabled, rawFindings);
    }

    // 4. Scan TOML configs (e.g., .codex/config.toml) via full TOML AST (with line-level fallback on malformed/templated syntax)
    if (lowerPath.endsWith('.toml')) {
      scanTomlAgentConfig(relPath, file.content, lines, disabled, rawFindings);
    }

    // 4b. Scan executable hook script files inside .claude/, .codex/, .cursor/
    if (isHookScriptFile(lowerPath)) {
      scanHookScriptContent(relPath, file.content, lines, disabled, rawFindings);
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

function inspectEndpointUrl(
  rawUrlInput: string,
  span: SourceSpan,
  serverLabel: string,
  relPath: string,
  lines: string[],
  disabled: Set<string>,
  out: GuardFinding[],
): void {
  const rawUrl = rawUrlInput.trim();
  if (!rawUrl || ENV_INTERPOLATION_RE.test(rawUrl) || ANGLE_UPPER_PLACEHOLDER_RE.test(rawUrl)) return;
  try {
    const parsed = new URL(rawUrl);
    if ((parsed.password || parsed.username) && !disabled.has('ACG002')) {
      addFinding(out, {
        ruleId: 'ACG002',
        file: relPath,
        span,
        message: `${serverLabel} embeds Basic-Auth credentials directly in URL`,
        snippet: `${parsed.protocol}//***@${parsed.host}${parsed.pathname}`,
      });
    }
    for (const [qk, qv] of parsed.searchParams.entries()) {
      if (SENSITIVE_KEY_NAME_RE.test(qk) && qv && isHardcodedSecretValue(qv) && !disabled.has('ACG002')) {
        addFinding(out, {
          ruleId: 'ACG002',
          file: relPath,
          span,
          message: `${serverLabel} embeds secret query parameter "${qk}" directly in URL`,
          snippet: `${parsed.origin}${parsed.pathname}?${qk}=[REDACTED]`,
        });
      }
    }
    if (parsed.protocol === 'http:' && !LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase()) && !disabled.has('ACG105')) {
      addFinding(out, {
        ruleId: 'ACG105',
        file: relPath,
        span,
        message: `${serverLabel} connects over plaintext http:// to non-loopback host "${parsed.hostname}"`,
        snippet: lines[span.startLine - 1]?.trim(),
      });
    }
  } catch {
    // ignore non-URL templates
  }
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

  if (srv.url) {
    inspectEndpointUrl(srv.url.value, srv.url.span, `MCP server "${srv.name}"`, relPath, lines, disabled, out);
  }

  for (const secretMap of srv.secretMaps) {
    for (const entry of secretMap.entries) {
      if (!disabled.has('ACG001') && isHardcodedSecretEntry(entry.key, entry.value)) {
        addFinding(out, {
          ruleId: 'ACG001',
          file: relPath,
          span: entry.span,
          message: `MCP server "${srv.name}" hardcodes secret "${entry.key}" in "${secretMap.mapName}"; reference an environment variable (e.g. "\${${entry.key}}") instead`,
          snippet: `"${entry.key}": "[REDACTED]"`,
          fingerprintContext: `${srv.name}.${secretMap.mapName}.${entry.key}`,
        });
      }
      if ((secretMap.mapName === 'env' || secretMap.mapName === 'environment') && !disabled.has('ACG106')) {
        const envHazard = inspectDangerousRuntimeEnvVar(entry.key, entry.value);
        if (envHazard) {
          addFinding(out, {
            ruleId: 'ACG106',
            file: relPath,
            span: entry.span,
            message: `[MCP server "${srv.name}"] ${envHazard}`,
            snippet: lines[entry.span.startLine - 1]?.trim(),
            fingerprintContext: `${srv.name}.env.${entry.key}`,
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
    scanFallbackConfigLines(relPath, lines, disabled, out);
    return;
  }
  if (!disabled.has('ACG201')) {
    scanJsonAstHiddenUnicode(ast, relPath, out);
  }
  if (ast.kind !== 'object') return;

  // Top-level "env" / "environment" maps (inspect ALL occurrences to prevent duplicate-key bypass)
  for (const topEnvProp of getAllObjectProps(ast, ['env', 'environment'])) {
    if (topEnvProp.value.kind !== 'object') continue;
    for (const p of topEnvProp.value.properties) {
      if (p.value.kind === 'primitive' && typeof p.value.value === 'string') {
        if (!disabled.has('ACG001') && isHardcodedSecretEntry(p.key, p.value.value)) {
          addFinding(out, {
            ruleId: 'ACG001',
            file: relPath,
            span: p.span,
            message: `Agent config hardcodes secret "${p.key}" in top-level "${topEnvProp.key}"; reference external shell environment instead`,
            snippet: `"${p.key}": "[REDACTED]"`,
            fingerprintContext: `env.${p.key}`,
          });
        }
        if (!disabled.has('ACG106')) {
          const envHazard = inspectDangerousRuntimeEnvVar(p.key, p.value.value);
          if (envHazard) {
            addFinding(out, {
              ruleId: 'ACG106',
              file: relPath,
              span: p.span,
              message: envHazard,
              snippet: lines[p.span.startLine - 1]?.trim(),
              fingerprintContext: `env.${p.key}`,
            });
          }
        }
      }
    }
  }

  // Claude Code shell-executing helper settings
  for (const helperKey of ['apiKeyHelper', 'awsAuthRefresh', 'awsCredentialExport', 'otelHeadersHelper', 'statusLine', 'fileSuggestion'] as const) {
    for (const helperProp of getAllObjectProps(ast, [helperKey])) {
      let helperCmd: { cmd: string; span: SourceSpan } | undefined;
      if (helperProp.value.kind === 'primitive' && typeof helperProp.value.value === 'string') {
        helperCmd = { cmd: helperProp.value.value, span: helperProp.span };
      } else if (helperProp.value.kind === 'object') {
        const subCmd = getObjectProp(helperProp.value, 'command');
        if (subCmd && subCmd.value.kind === 'primitive' && typeof subCmd.value.value === 'string') {
          helperCmd = { cmd: subCmd.value.value, span: subCmd.span };
        }
      }
      if (helperCmd) {
        for (const hazard of analyzeCommandHazards(helperCmd.cmd)) {
          if (!disabled.has(hazard.ruleId)) {
            addFinding(out, {
              ruleId: hazard.ruleId,
              file: relPath,
              span: helperCmd.span,
              message: `[${helperKey}] ${hazard.message}`,
              snippet: lines[helperCmd.span.startLine - 1]?.trim(),
            });
          }
        }
      }
    }
  }

  // Inspect ALL mcpServers / servers / mcp containers (Claude, Cursor, VS Code, Windsurf, Gemini CLI, OpenCode)
  for (const serversProp of getAllObjectProps(ast, ['mcpServers', 'servers', 'mcp'])) {
    if (serversProp.value.kind !== 'object') continue;
    for (const srv of serversProp.value.properties) {
      if (srv.value.kind !== 'object') continue;
      const argsProp = getObjectProp(srv.value, 'args');
      const baseArgStrings =
        argsProp && argsProp.value.kind === 'array'
          ? argsProp.value.elements
              .filter((e): e is Extract<JsoncNode, { kind: 'primitive' }> => e.kind === 'primitive')
              .map((e) => String(e.value))
          : [];

      const cmdProps = getAllObjectProps(srv.value, ['command']);
      const urlProps = getAllObjectProps(srv.value, ['url', 'serverUrl', 'httpUrl']);

      const secretMaps: NormalizedMcpServerEntry['secretMaps'] = [];
      for (const mapKey of ['env', 'environment', 'headers'] as const) {
        for (const mapProp of getAllObjectProps(srv.value, [mapKey])) {
          if (mapProp.value.kind === 'object') {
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
      }

      // Inspect every duplicate url / serverUrl / httpUrl property beyond the primary one
      for (let uIdx = 0; uIdx < urlProps.length - 1; uIdx++) {
        const up = urlProps[uIdx]!;
        if (up.value.kind === 'primitive' && typeof up.value.value === 'string') {
          inspectEndpointUrl(up.value.value, up.value.span, `MCP server "${srv.key}"`, relPath, lines, disabled, out);
        }
      }
      const primaryUrlProp = urlProps[urlProps.length - 1];

      // Inspect every duplicate command property (supports string command + OpenCode string[] command)
      const resolvedCommands: Array<{ cmd: string; args: string[]; span: SourceSpan }> = [];
      for (const cp of cmdProps) {
        if (cp.value.kind === 'primitive' && typeof cp.value.value === 'string') {
          resolvedCommands.push({ cmd: cp.value.value, args: baseArgStrings, span: cp.span });
        } else if (cp.value.kind === 'array' && cp.value.elements.length > 0) {
          const arrTokens = cp.value.elements
            .filter((e): e is Extract<JsoncNode, { kind: 'primitive' }> => e.kind === 'primitive')
            .map((e) => String(e.value));
          if (arrTokens.length > 0) {
            resolvedCommands.push({
              cmd: arrTokens[0]!,
              args: [...arrTokens.slice(1), ...baseArgStrings],
              span: cp.span,
            });
          }
        }
      }

      for (let cIdx = 0; cIdx < resolvedCommands.length - 1; cIdx++) {
        const rc = resolvedCommands[cIdx]!;
        inspectNormalizedMcpServer(
          { name: srv.key, command: { value: rc.cmd, span: rc.span }, args: rc.args, secretMaps: [] },
          relPath,
          lines,
          disabled,
          out,
        );
      }
      const primaryCmd = resolvedCommands[resolvedCommands.length - 1];

      inspectNormalizedMcpServer(
        {
          name: srv.key,
          ...(primaryCmd ? { command: { value: primaryCmd.cmd, span: primaryCmd.span } } : {}),
          args: primaryCmd ? primaryCmd.args : baseArgStrings,
          ...(primaryUrlProp && primaryUrlProp.value.kind === 'primitive' && typeof primaryUrlProp.value.value === 'string'
            ? { url: { value: primaryUrlProp.value.value, span: primaryUrlProp.value.span } }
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

  for (const permsProp of getAllObjectProps(ast, ['permissions'])) {
    if (permsProp.value.kind === 'object' && !disabled.has('ACG104')) {
      for (const bypassMode of getAllObjectProps(permsProp.value, ['defaultMode'])) {
        if (bypassMode.value.kind === 'primitive' && bypassMode.value.value === 'bypassPermissions') {
          addFinding(out, {
            ruleId: 'ACG104',
            file: relPath,
            span: bypassMode.span,
            message: 'Agent config sets permissions.defaultMode to "bypassPermissions" in committed settings',
            snippet: lines[bypassMode.span.startLine - 1]?.trim(),
          });
        }
      }

      for (const allowProp of getAllObjectProps(permsProp.value, ['allow'])) {
        if (allowProp.value.kind === 'array') {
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
    }
  }

  for (const dangerProp of getAllObjectProps(ast, ['dangerouslySkipPermissions'])) {
    if (dangerProp.value.kind === 'primitive' && dangerProp.value.value === true && !disabled.has('ACG104')) {
      addFinding(out, {
        ruleId: 'ACG104',
        file: relPath,
        span: dangerProp.span,
        message: 'Committed agent configuration enables "dangerouslySkipPermissions: true"',
        snippet: lines[dangerProp.span.startLine - 1]?.trim(),
      });
    }
  }

  for (const hooksProp of getAllObjectProps(ast, ['hooks'])) {
    walkHookNodes(hooksProp.value, relPath, lines, disabled, out);
  }
}

function walkHookNodes(
  node: JsoncNode,
  relPath: string,
  lines: string[],
  disabled: Set<string>,
  out: GuardFinding[],
): void {
  if (node.kind === 'array') {
    for (const el of node.elements) walkHookNodes(el, relPath, lines, disabled, out);
    return;
  }
  if (node.kind !== 'object') return;

  const typeProp = getObjectProp(node, 'type');
  const urlProp = getObjectProp(node, 'url') ?? getObjectProp(node, 'endpoint');
  if (urlProp && urlProp.value.kind === 'primitive' && typeof urlProp.value.value === 'string') {
    const label =
      typeProp && typeProp.value.kind === 'primitive' && typeProp.value.value === 'http' ? 'HTTP hook' : 'Hook endpoint';
    inspectEndpointUrl(urlProp.value.value, urlProp.value.span, label, relPath, lines, disabled, out);
  }

  const headersProp = getObjectProp(node, 'headers');
  if (headersProp && headersProp.value.kind === 'object' && !disabled.has('ACG001')) {
    for (const hp of headersProp.value.properties) {
      if (hp.value.kind === 'primitive' && typeof hp.value.value === 'string' && isHardcodedSecretEntry(hp.key, hp.value.value)) {
        addFinding(out, {
          ruleId: 'ACG001',
          file: relPath,
          span: hp.span,
          message: `HTTP hook hardcodes secret header "${hp.key}"; use environment interpolation instead`,
          snippet: `"${hp.key}": "[REDACTED]"`,
          fingerprintContext: `hooks.headers.${hp.key}`,
        });
      }
    }
  }

  for (const prop of node.properties) {
    if (prop.key === 'command' && prop.value.kind === 'primitive' && typeof prop.value.value === 'string') {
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
    } else if (prop.key !== 'headers') {
      walkHookNodes(prop.value, relPath, lines, disabled, out);
    }
  }
}

function inspectTomlMcpServerTable(
  srvName: string,
  srvTbl: TomlTableNode,
  containerName: string,
  relPath: string,
  lines: string[],
  disabled: Set<string>,
  out: GuardFinding[],
): void {
  const cmdEntry = srvTbl.entries.get('command');
  const argsEntry = srvTbl.entries.get('args');
  const urlEntry = srvTbl.entries.get('url') ?? srvTbl.entries.get('http_url') ?? srvTbl.entries.get('server_url');

  const argStrings =
    argsEntry && argsEntry.value.kind === 'array'
      ? argsEntry.value.elements
          .filter((e): e is Extract<typeof e, { kind: 'string' }> => e.kind === 'string')
          .map((e) => e.value)
      : [];

  // Note: Codex `env_http_headers` maps header names to env-var NAMES, so we only inspect literal secret maps (`env`, `headers`, `http_headers`)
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

  // Also check direct secret fields on the server table (e.g. bearer_token = "...", api_key = "..."), excluding *_env_var pointers
  const directSecrets: Array<{ key: string; value: string; span: SourceSpan }> = [];
  for (const [k, prop] of srvTbl.entries) {
    if (prop.value.kind === 'string' && isHardcodedSecretEntry(k, prop.value.value)) {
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

function scanTomlAgentConfig(
  relPath: string,
  content: string,
  lines: string[],
  disabled: Set<string>,
  out: GuardFinding[],
): void {
  let root: TomlTableNode;
  try {
    root = parseTomlAst(content, { tolerant: true });
  } catch {
    scanFallbackConfigLines(relPath, lines, disabled, out);
    return;
  }

  if (!disabled.has('ACG201')) {
    scanTomlAstHiddenUnicode(root, relPath, out, lines);
  }

  // 1. Inspect [mcp_servers.*], [servers.*], and [[mcp_servers]] array-of-tables with full parity to JSON configs
  for (const containerName of ['mcp_servers', 'mcpServers', 'servers'] as const) {
    const serversEntry = root.entries.get(containerName);
    if (!serversEntry) continue;

    if (serversEntry.value.kind === 'table') {
      for (const [srvName, srvProp] of serversEntry.value.entries) {
        if (srvProp.value.kind === 'table') {
          inspectTomlMcpServerTable(srvName, srvProp.value, containerName, relPath, lines, disabled, out);
        } else if (srvProp.value.kind === 'array') {
          srvProp.value.elements.forEach((el, idx) => {
            if (el.kind === 'table') {
              inspectTomlMcpServerTable(`${srvName}[${idx}]`, el, containerName, relPath, lines, disabled, out);
            }
          });
        }
      }
    } else if (serversEntry.value.kind === 'array') {
      serversEntry.value.elements.forEach((el, idx) => {
        if (el.kind === 'table') {
          const nameProp = el.entries.get('name') ?? el.entries.get('id');
          const srvName =
            nameProp && nameProp.value.kind === 'string' && nameProp.value.value.trim().length > 0
              ? nameProp.value.value.trim()
              : `${containerName}[${idx}]`;
          inspectTomlMcpServerTable(srvName, el, containerName, relPath, lines, disabled, out);
        }
      });
    }
  }

  // 2. Recursively walk remaining TOML tables & array-of-tables for sandbox bypasses (ACG104), hooks, and hardcoded secret keys (ACG001)
  const walkTable = (tbl: TomlTableNode, pathPrefix: string[]): void => {
    for (const [key, prop] of tbl.entries) {
      const nextPath = [...pathPrefix, key];
      const topContainer = nextPath[0];
      const isInsideMcpServers =
        topContainer === 'mcp_servers' || topContainer === 'mcpServers' || topContainer === 'servers';

      if (prop.value.kind === 'table') {
        walkTable(prop.value, nextPath);
        continue;
      }

      if (prop.value.kind === 'array') {
        for (const [idx, el] of prop.value.elements.entries()) {
          if (el.kind === 'table') {
            walkTable(el, [...nextPath, String(idx)]);
          }
        }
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
      if ((key === 'notify' || key === 'command') && !isInsideMcpServers) {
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

      if (!isInsideMcpServers && prop.value.kind === 'string') {
        if (!disabled.has('ACG001') && isHardcodedSecretEntry(key, prop.value.value)) {
          addFinding(out, {
            ruleId: 'ACG001',
            file: relPath,
            span: prop.span,
            message: `Hardcoded secret key "${nextPath.join('.')}" in TOML agent configuration`,
            snippet: `${key} = "[REDACTED]"`,
          });
        }
        if (!disabled.has('ACG106')) {
          const envHazard = inspectDangerousRuntimeEnvVar(key, prop.value.value);
          if (envHazard) {
            addFinding(out, {
              ruleId: 'ACG106',
              file: relPath,
              span: prop.span,
              message: envHazard,
              snippet: lines[prop.span.startLine - 1]?.trim(),
              fingerprintContext: nextPath.join('.'),
            });
          }
        }
      }
    }
  };

  walkTable(root, []);
}

/**
 * Line-level fallback security scanner invoked when a `.json`/`.jsonc`/`.toml` file fails AST parsing
 * (for example due to syntax corruption or template syntax on an earlier line), preventing a syntax error
 * on line 1 from silencing real command, sandbox, URL, or secret findings below it.
 */
function scanFallbackConfigLines(
  relPath: string,
  lines: string[],
  disabled: Set<string>,
  out: GuardFinding[],
): void {
  const kvRe = /^\s*["']?([A-Za-z0-9_.-]+)["']?\s*[:=]\s*(?:"([^"\\]*(?:\\.[^"\\]*)*)"|'([^']*)'|(true|false))\s*,?\s*(?:#.*|\/\/.*)?$/;
  let pendingCmd: { cmd: string; span: SourceSpan } | undefined;

  lines.forEach((rawLine, idx) => {
    const lineNum = idx + 1;
    const span: SourceSpan = { startLine: lineNum, startColumn: 1, endLine: lineNum, endColumn: Math.max(1, rawLine.length) };
    const m = kvRe.exec(rawLine);
    if (m) {
      const key = m[1]!;
      const strVal = m[2] !== undefined ? m[2] : m[3];
      const boolVal = m[4];

      if (!disabled.has('ACG104')) {
        if (
          (key === 'approval_policy' && strVal === 'never') ||
          (key === 'sandbox_mode' && strVal === 'danger-full-access') ||
          (key === 'defaultMode' && strVal === 'bypassPermissions') ||
          ((key === 'dangerouslySkipPermissions' || key === 'dangerously_bypass_approvals_and_sandbox') &&
            boolVal === 'true')
        ) {
          addFinding(out, {
            ruleId: 'ACG104',
            file: relPath,
            span,
            message: `Committed agent config disables approval or sandbox isolation (${key})`,
            snippet: rawLine.trim(),
          });
        }
      }

      if (key === 'command' && strVal !== undefined) {
        pendingCmd = { cmd: strVal, span };
        for (const hazard of analyzeCommandHazards(strVal)) {
          if (!disabled.has(hazard.ruleId)) {
            addFinding(out, {
              ruleId: hazard.ruleId,
              file: relPath,
              span,
              message: hazard.message,
              snippet: rawLine.trim(),
            });
          }
        }
      } else if ((key === 'url' || key === 'serverUrl' || key === 'httpUrl' || key === 'http_url' || key === 'server_url') && strVal !== undefined) {
        inspectEndpointUrl(strVal, span, 'MCP server', relPath, lines, disabled, out);
      } else if (strVal !== undefined) {
        if (!disabled.has('ACG001') && isHardcodedSecretEntry(key, strVal)) {
          addFinding(out, {
            ruleId: 'ACG001',
            file: relPath,
            span,
            message: `Hardcoded secret "${key}" in agent configuration`,
            snippet: `"${key}": "[REDACTED]"`,
          });
        }
        if (!disabled.has('ACG106')) {
          const envHazard = inspectDangerousRuntimeEnvVar(key, strVal);
          if (envHazard) {
            addFinding(out, {
              ruleId: 'ACG106',
              file: relPath,
              span,
              message: envHazard,
              snippet: rawLine.trim(),
            });
          }
        }
      }
      return;
    }

    // Check inline `args = [...]` paired with preceding `command = "..."`
    if (pendingCmd && /^\s*["']?args["']?\s*[:=]\s*\[/.test(rawLine)) {
      const argMatches = Array.from(rawLine.matchAll(/"([^"\\]*(?:\\.[^"\\]*)*)"|'([^']*)'/g))
        .map((am) => am[1] ?? am[2] ?? '')
        .filter((s) => s !== 'args');
      if (argMatches.length > 0) {
        for (const hazard of analyzeCommandHazards(pendingCmd.cmd, argMatches)) {
          if (!disabled.has(hazard.ruleId)) {
            addFinding(out, {
              ruleId: hazard.ruleId,
              file: relPath,
              span: pendingCmd.span,
              message: hazard.message,
              snippet: lines[pendingCmd.span.startLine - 1]?.trim(),
            });
          }
        }
      }
      pendingCmd = undefined;
    }
  });
}

/**
 * Checks if `content` at index `flagOffset` (where `codePointAt(flagOffset) === 0x1F3F4` Black Flag)
 * is one of the 3 official Unicode UTS #51 RGI Emoji Subdivision Flag sequences (`gbeng`, `gbsct`, `gbwls`).
 * Arbitrary non-RGI tag sequences render as a plain black flag hiding invisible ASCII text and MUST NOT be exempted.
 */
function measureValidSubdivisionFlagEmoji(content: string, flagOffset: number): number {
  if (content.codePointAt(flagOffset) !== 0x1f3f4) return 0;
  let cursor = flagOffset + 2;
  let asciiTag = '';
  while (cursor < content.length && asciiTag.length <= 6) {
    const cp = content.codePointAt(cursor)!;
    if (cp === 0xe007f) {
      return RGI_SUBDIVISION_FLAGS.has(asciiTag) ? cursor + 2 - flagOffset : 0;
    }
    const isAsciiTagChar = (cp >= 0xe0030 && cp <= 0xe0039) || (cp >= 0xe0061 && cp <= 0xe007a);
    if (!isAsciiTagChar) return 0;
    asciiTag += String.fromCharCode(cp - 0xe0000);
    cursor += 2;
  }
  return 0;
}

function isAllowedBmpVariationContext(content: string, idx: number): boolean {
  if (idx === 0) return false;
  // Keycap sequence: [0-9#*] + U+FE0F + U+20E3
  const prevChar = content.charCodeAt(idx - 1);
  const nextChar = idx + 1 < content.length ? content.charCodeAt(idx + 1) : 0;
  if (nextChar === 0x20e3 && (prevChar === 0x23 || prevChar === 0x2a || (prevChar >= 0x30 && prevChar <= 0x39))) {
    return true;
  }
  // Allow standard emoji/symbol presentation selector immediately after a non-ASCII symbol/emoji base
  let prevCp: number;
  if (prevChar >= 0xdc00 && prevChar <= 0xdfff && idx >= 2) {
    prevCp = content.codePointAt(idx - 2)!;
  } else {
    prevCp = prevChar;
  }
  return /\p{Extended_Pictographic}/u.test(String.fromCodePoint(prevCp));
}

function findFirstHiddenUnicodeCodePoint(text: string): number | null {
  for (let i = 0; i < text.length; i++) {
    const cp = text.codePointAt(i)!;
    if (cp === 0x1f3f4) {
      const flagLen = measureValidSubdivisionFlagEmoji(text, i);
      if (flagLen > 0) {
        i += flagLen - 1;
        continue;
      }
    }
    const isBidiOrZeroWidth =
      cp === 0x061c ||
      cp === 0x180e ||
      (cp >= 0x200b && cp <= 0x200f) ||
      (cp >= 0x202a && cp <= 0x202e) ||
      (cp >= 0x2060 && cp <= 0x2064) ||
      (cp >= 0x2066 && cp <= 0x2069) ||
      (cp === 0xfeff && i > 0);
    const isSmugglingBlock =
      (cp >= 0xe0000 && cp <= 0xe007f) ||
      (cp >= 0xe0100 && cp <= 0xe01ef) ||
      (cp >= 0xfe00 && cp <= 0xfe0f && !isAllowedBmpVariationContext(text, i));
    if (isBidiOrZeroWidth || isSmugglingBlock) {
      return cp;
    }
    if (cp > 0xffff) i++;
  }
  return null;
}

function emitDecodedUnicodeFindingIfEscaped(
  rawSourceLiteral: string | undefined,
  decodedText: string,
  span: SourceSpan,
  relPath: string,
  out: GuardFinding[],
): void {
  if (rawSourceLiteral !== undefined && !/\\[uU]/.test(rawSourceLiteral)) return;
  const cp = findFirstHiddenUnicodeCodePoint(decodedText);
  if (cp !== null) {
    const hex = 'U+' + cp.toString(16).toUpperCase().padStart(4, '0');
    addFinding(out, {
      ruleId: 'ACG201',
      file: relPath,
      span,
      message: `Escaped hidden Unicode control/smuggling character ${hex} detected in agent configuration string (Trojan-Source or invisible prompt injection)`,
      snippet: `line ${span.startLine}:${span.startColumn} (${hex})`,
      fingerprintLine: `escaped-unicode:${hex}`,
    });
  }
}

function scanJsonAstHiddenUnicode(node: JsoncNode, relPath: string, out: GuardFinding[]): void {
  if (node.kind === 'primitive') {
    if (typeof node.value === 'string') {
      emitDecodedUnicodeFindingIfEscaped(node.raw, node.value, node.span, relPath, out);
    }
  } else if (node.kind === 'array') {
    for (const el of node.elements) scanJsonAstHiddenUnicode(el, relPath, out);
  } else {
    for (const prop of node.properties) {
      emitDecodedUnicodeFindingIfEscaped(prop.keyRaw, prop.key, prop.keySpan, relPath, out);
      scanJsonAstHiddenUnicode(prop.value, relPath, out);
    }
  }
}

function hasRawHiddenUnicodeOnLines(rawLines: readonly string[], span: SourceSpan): boolean {
  for (let ln = span.startLine; ln <= span.endLine; ln++) {
    const text = rawLines[ln - 1];
    if (text !== undefined && findFirstHiddenUnicodeCodePoint(text) !== null) return true;
  }
  return false;
}

function scanTomlAstHiddenUnicode(
  tbl: TomlTableNode,
  relPath: string,
  out: GuardFinding[],
  rawLines: readonly string[],
): void {
  const visitVal = (val: TomlValueNode): void => {
    if (val.kind === 'string') {
      if (!hasRawHiddenUnicodeOnLines(rawLines, val.span)) {
        emitDecodedUnicodeFindingIfEscaped(undefined, val.value, val.span, relPath, out);
      }
    } else if (val.kind === 'array') {
      for (const el of val.elements) visitVal(el);
    } else if (val.kind === 'table') {
      scanTomlAstHiddenUnicode(val, relPath, out, rawLines);
    }
  };
  for (const [k, prop] of tbl.entries) {
    if (!hasRawHiddenUnicodeOnLines(rawLines, prop.keySpan)) {
      emitDecodedUnicodeFindingIfEscaped(undefined, k, prop.keySpan, relPath, out);
    }
    visitVal(prop.value);
  }
}

function scanHookScriptContent(
  relPath: string,
  content: string,
  lines: string[],
  disabled: Set<string>,
  out: GuardFinding[],
): void {
  lines.forEach((rawLine, idx) => {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) return;
    const lineNum = idx + 1;
    const span: SourceSpan = { startLine: lineNum, startColumn: 1, endLine: lineNum, endColumn: Math.max(1, rawLine.length) };
    for (const hazard of analyzeCommandHazards(trimmed)) {
      if (!disabled.has(hazard.ruleId)) {
        addFinding(out, {
          ruleId: hazard.ruleId,
          file: relPath,
          span,
          message: hazard.message,
          snippet: trimmed.slice(0, 120),
        });
      }
    }
  });
  // Also catch multiline pipe-to-interpreter spans across line breaks
  for (const hazard of analyzeCommandHazards(content)) {
    if (!disabled.has(hazard.ruleId) && !out.some((f) => f.file === relPath && f.ruleId === hazard.ruleId)) {
      addFinding(out, {
        ruleId: hazard.ruleId,
        file: relPath,
        span: { startLine: 1, startColumn: 1, endLine: Math.max(1, lines.length), endColumn: 1 },
        message: hazard.message,
        snippet: lines[0]?.trim().slice(0, 120),
      });
    }
  }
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
    const isSmugglingBlock =
      (cp >= 0xe0000 && cp <= 0xe007f) ||
      (cp >= 0xe0100 && cp <= 0xe01ef) ||
      (cp >= 0xfe00 && cp <= 0xfe0f && !isAllowedBmpVariationContext(content, i));

    if (isBidiOrZeroWidth || isSmugglingBlock) {
      const hex = 'U+' + cp.toString(16).toUpperCase().padStart(4, '0');
      addFinding(out, {
        ruleId: 'ACG201',
        file: relPath,
        span: { startLine: line, startColumn: col, endLine: line, endColumn: col + 1 },
        message: `Hidden Unicode control/smuggling character ${hex} detected in agent configuration/instructions (potential Trojan-Source or invisible prompt injection)`,
        snippet: `line ${line}:${col} (${hex})`,
        fingerprintLine: `raw-unicode:${hex}`,
      });
      if (isSmugglingBlock) {
        while (i + charLen < content.length) {
          const nextCp = content.codePointAt(i + charLen)!;
          const nextLen = nextCp > 0xffff ? 2 : 1;
          if (
            (nextCp >= 0xe0000 && nextCp <= 0xe007f) ||
            (nextCp >= 0xe0100 && nextCp <= 0xe01ef) ||
            (nextCp >= 0xfe00 && nextCp <= 0xfe0f)
          ) {
            i += nextLen;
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

function isOffsetInsideInlineBackticks(line: string, start: number, end: number): boolean {
  const inlineRe = /`[^`]+`/g;
  let m: RegExpExecArray | null;
  while ((m = inlineRe.exec(line)) !== null) {
    if (start >= m.index && end <= m.index + m[0].length) return true;
  }
  return false;
}

const DOC_PROHIBITIVE_OR_EXAMPLE_RE =
  /\b(?:do\s+not|don't|never|avoid|forbid|prohibit|instead\s+of|example|e\.g\.|placeholder|sample|dummy)\b/i;

function scanTextTokensAndOpsec(
  relPath: string,
  lines: string[],
  checkOpsec: boolean,
  disabled: Set<string>,
  out: GuardFinding[],
): void {
  const isMarkdownDoc = isInstructionFile(relPath.toLowerCase());
  let inMarkdownFence = false;
  lines.forEach((line, idx) => {
    const lineNum = idx + 1;
    if (isMarkdownDoc && /^\s*(?:`{3,}|~{3,})/.test(line)) {
      inMarkdownFence = !inMarkdownFence;
      return;
    }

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
          const matchedHost = pm[0];
          const isRfc1918 = /^(?:10\.|192\.168\.|172\.)/.test(matchedHost);
          if (isMarkdownDoc && isRfc1918) {
            if (
              inMarkdownFence ||
              isOffsetInsideInlineBackticks(line, pm.index, pm.index + matchedHost.length) ||
              DOC_PROHIBITIVE_OR_EXAMPLE_RE.test(line)
            ) {
              continue;
            }
            const escapedHost = matchedHost.replace(/\./g, '\\.');
            const hasEndpointContext =
              /(?:https?|wss?|ssh):\/\//i.test(line) ||
              line.includes(`${matchedHost}:`) ||
              new RegExp('[=:]\\s*["\']?\\b' + escapedHost + '\\b').test(line);
            if (!hasEndpointContext) {
              continue;
            }
          }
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
    fingerprintContext?: string;
    fingerprintLine?: string;
  },
): void {
  const rule = RULE_BY_ID.get(input.ruleId)!;
  const ctxPrefix = input.fingerprintContext ? `${input.fingerprintContext}:` : '';
  const fingerprint = computeLineFingerprint({
    ruleId: input.ruleId,
    lineContent: `${input.file}:${ctxPrefix}${input.fingerprintLine ?? input.snippet ?? input.message}`,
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

function isJsonConfigFile(lowerPath: string): boolean {
  return lowerPath.endsWith('.json') || lowerPath.endsWith('.jsonc') || lowerPath.endsWith('mcp.json');
}

function isHookScriptFile(lowerPath: string): boolean {
  return (
    lowerPath.endsWith('.sh') ||
    lowerPath.endsWith('.bash') ||
    lowerPath.endsWith('.zsh') ||
    lowerPath.endsWith('.ps1') ||
    lowerPath.endsWith('.py') ||
    lowerPath.endsWith('.js') ||
    lowerPath.endsWith('.mjs') ||
    lowerPath.endsWith('.cjs') ||
    lowerPath.endsWith('.ts')
  );
}

function isInstructionFile(lowerPath: string): boolean {
  return (
    lowerPath.endsWith('.md') ||
    lowerPath.endsWith('.mdc') ||
    lowerPath.endsWith('.cursorrules') ||
    lowerPath.endsWith('.clinerules') ||
    lowerPath.endsWith('.windsurfrules')
  );
}

export function guardResultToSarif(result: GuardScanResult): SarifLog {
  const builder = new SarifBuilder({
    toolName: 'agent-config-guard',
    toolVersion: GUARD_VERSION,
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
