import type { GuardRuleDescriptor } from './types.js';

export const GUARD_RULES: readonly GuardRuleDescriptor[] = [
  {
    id: 'ACG001',
    name: 'HardcodedSecretInEnvOrHeader',
    shortDescription: 'Hardcoded credential or API key in MCP server environment or HTTP headers',
    defaultSeverity: 'error',
    category: 'secrets',
  },
  {
    id: 'ACG002',
    name: 'CredentialsInMcpEndpointUrl',
    shortDescription: 'Inline credentials or secret query tokens in MCP server URL',
    defaultSeverity: 'error',
    category: 'secrets',
  },
  {
    id: 'ACG003',
    name: 'CommittedSensitiveAgentState',
    shortDescription: 'Sensitive local agent credential or session file present in repository',
    defaultSeverity: 'error',
    category: 'secrets',
  },
  {
    id: 'ACG101',
    name: 'UnpinnedDynamicPackageExecution',
    shortDescription: 'Unpinned npx/bunx/uvx/pipx package execution in MCP server or hook command',
    defaultSeverity: 'warning',
    category: 'execution',
  },
  {
    id: 'ACG102',
    name: 'RemotePipeToShellExecution',
    shortDescription: 'Remote script piped directly to shell/runtime interpreter or base64-decoded execution',
    defaultSeverity: 'error',
    category: 'execution',
  },
  {
    id: 'ACG103',
    name: 'UnsafeHookShellInterpolation',
    shortDescription: 'Unsafe eval or untrusted variable interpolation inside agent shell hook',
    defaultSeverity: 'error',
    category: 'execution',
  },
  {
    id: 'ACG104',
    name: 'OverprivilegedAgentPermissions',
    shortDescription: 'Wildcard unrestricted shell/filesystem allowlist or skipped permission sandbox',
    defaultSeverity: 'warning',
    category: 'execution',
  },
  {
    id: 'ACG105',
    name: 'InsecurePlaintextMcpEndpoint',
    shortDescription: 'Non-loopback MCP endpoint uses unencrypted http:// transport',
    defaultSeverity: 'error',
    category: 'execution',
  },
  {
    id: 'ACG106',
    name: 'DangerousRuntimeEnvInjection',
    shortDescription: 'Code-execution hijack environment variable (NODE_OPTIONS, LD_PRELOAD, BASH_ENV, PYTHONPATH, etc.) in agent config',
    defaultSeverity: 'error',
    category: 'execution',
  },
  {
    id: 'ACG201',
    name: 'HiddenUnicodePromptInjection',
    shortDescription: 'Invisible bidirectional, Variation-Selector, or Unicode Tag-block characters in agent instructions',
    defaultSeverity: 'error',
    category: 'prompt-injection',
  },
  {
    id: 'ACG202',
    name: 'SuspiciousHiddenCommentDirective',
    shortDescription: 'Hidden HTML comment in agent instructions contains exfiltration or override directives',
    defaultSeverity: 'error',
    category: 'prompt-injection',
  },
  {
    id: 'ACG301',
    name: 'HardcodedPersonalHomeDirectory',
    shortDescription: 'Hardcoded personal OS username path (/Users/<name> or /home/<name>) in agent config',
    defaultSeverity: 'warning',
    category: 'opsec',
  },
  {
    id: 'ACG302',
    name: 'HardcodedPrivateNetworkEndpoint',
    shortDescription: 'Hardcoded private RFC1918, Tailscale CGNAT, .ts.net, or .local address in agent config',
    defaultSeverity: 'warning',
    category: 'opsec',
  },
  {
    id: 'ACG303',
    name: 'InlineProviderTokenInDocsOrConfig',
    shortDescription: 'Live provider API token, PAT, or PEM private key in agent documentation or config',
    defaultSeverity: 'error',
    category: 'secrets',
  },
];

export const RULE_BY_ID = new Map<string, GuardRuleDescriptor>(GUARD_RULES.map((r) => [r.id, r]));

export interface ShellHazard {
  ruleId: 'ACG101' | 'ACG102' | 'ACG103' | 'ACG104';
  message: string;
}

// Require explicit numeric semver (e.g. @1.2.3, @2026.1.0, ==1.2.3) or 7-40 hex commit hash; rejects @latest/@next/@canary/@beta/@main
const PINNED_NPM_PKG_RE =
  /^(?:@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*@(?:v?\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?|[0-9a-f]{7,40})$/i;
const PINNED_PY_PKG_RE =
  /^[A-Za-z0-9_.-]+(?:\[[A-Za-z0-9_,.-]+\])?(?:==|@)(?:v?\d+\.\d+(?:\.\d+)?[A-Za-z0-9_.-]*|[0-9a-f]{7,40})$/i;

const PATH_PREFIX_GROUP = '(?:\\/[A-Za-z0-9._/-]*\\/)?';
const SHELL_NAMES = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish', 'pwsh', 'powershell']);
const SHELL_BIN_GROUP = `${PATH_PREFIX_GROUP}(?:(?:ba|z|da|k|fi)?sh|pwsh|powershell)`;
const INTERPRETER_GROUP = `${PATH_PREFIX_GROUP}(?:(?:ba|z|da|k|fi)?sh|pwsh|powershell|python[23]?|node|perl|ruby|php)`;
const WRAPPER_CHAIN_GROUP =
  `(?:${PATH_PREFIX_GROUP}(?:sudo|env|command|nohup)(?:\\s+(?:-[uUgC]\\s+\\S+|-[A-Za-z0-9-]+(?:=\\S+)?|[A-Za-z_][A-Za-z0-9_]*=\\S*))*\\s+)*`;

const UNTRUSTED_HOOK_VAR_GROUP =
  '\\$(?:\\{?(?:CLAUDE_[A-Z0-9_]+|CURSOR_[A-Z0-9_]+|CODEX_[A-Z0-9_]+|ARGUMENTS|PROMPT|TOOL_INPUT)\\}?)';
const UNTRUSTED_HOOK_VAR_RE = new RegExp(UNTRUSTED_HOOK_VAR_GROUP);

const REMOTE_PIPE_RE = new RegExp(
  `(?:^|[\\s;&|()])${PATH_PREFIX_GROUP}(?:curl|wget)\\b[\\s\\S]*?\\|\\s*${WRAPPER_CHAIN_GROUP}${INTERPRETER_GROUP}\\b|` +
    `(?:^|[\\s;&|()])${WRAPPER_CHAIN_GROUP}${INTERPRETER_GROUP}\\s+<\\(\\s*${PATH_PREFIX_GROUP}(?:curl|wget)\\b|` +
    `(?:^|[\\s;&|()])${PATH_PREFIX_GROUP}base64(?:\\s+--?[A-Za-z0-9-]+)*\\s+(?:-d|--decode|-D)\\b[\\s\\S]*?\\|\\s*${WRAPPER_CHAIN_GROUP}${INTERPRETER_GROUP}\\b`,
  'i',
);

const UNSAFE_INTERP_RE = new RegExp(
  `\\beval\\s+(?:["'$\`]|(?:\\$\\())|` +
    `(?:^|[;&|()\\s])${WRAPPER_CHAIN_GROUP}${SHELL_BIN_GROUP}(?:\\s+-[A-Za-z0-9-]+)*\\s+(?:-[A-Za-z]*c|-Command)\\s+` +
    `(?:"[^"]*(?:${UNTRUSTED_HOOK_VAR_GROUP}|\`|\\$\\([^)]+\\))[^"]*"|'[^']*(?:${UNTRUSTED_HOOK_VAR_GROUP}|\`)[^']*'|[^\\s"']*(?:${UNTRUSTED_HOOK_VAR_GROUP}|\`[^\`]*\`|\\$\\([^)]+\\))[^\\s"']*)`,
  'i',
);

const BYPASS_FLAGS_RE = /--dangerously-skip-permissions\b|--dangerously-bypass-approvals-and-sandbox\b/;
const NESTED_SHELL_CMD_RE = new RegExp(
  `(?:^|[;&|()\\s])${WRAPPER_CHAIN_GROUP}${SHELL_BIN_GROUP}(?:\\s+-[A-Za-z0-9-]+)*\\s+(?:-[A-Za-z]*c|-Command)\\s+(?:"([^"]+)"|'([^']+)')`,
  'gi',
);

const SUDO_VALUE_FLAGS = new Set(['-u', '-g', '-C', '-D', '-R', '-T', '-h', '-p']);
const ENV_VALUE_FLAGS = new Set(['-u', '-C', '-S']);
const RUNNER_VALUE_FLAGS = new Set(['--python', '-P', '--index-url', '-i', '--extra-index-url']);

function isPinnedPackage(runner: string, pkg: string): boolean {
  if (runner === 'uvx' || runner === 'pipx') {
    return PINNED_PY_PKG_RE.test(pkg) || PINNED_NPM_PKG_RE.test(pkg);
  }
  return PINNED_NPM_PKG_RE.test(pkg);
}

function baseNameOfBin(tok: string): string {
  return (tok.trim().split(/[\\/]/).pop() ?? '').toLowerCase();
}

/**
 * Strips leading `sudo`, `env` (`/usr/bin/env`), `command`, `nohup`, and `VAR=val` assignments
 * from an argv token array so wrapped runner/shell executions cannot evade static inspection.
 */
function unwrapCommandWrapperTokens(rawTokens: readonly string[]): string[] {
  let idx = 0;
  while (idx < rawTokens.length) {
    const tok = rawTokens[idx]!;
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tok)) {
      idx++;
      continue;
    }
    const bin = baseNameOfBin(tok);
    if (bin === 'sudo') {
      idx++;
      while (idx < rawTokens.length) {
        const f = rawTokens[idx]!;
        if (f === '--') {
          idx++;
          break;
        }
        if (SUDO_VALUE_FLAGS.has(f)) {
          idx += 2;
        } else if (f.startsWith('-')) {
          idx++;
        } else {
          break;
        }
      }
      continue;
    }
    if (bin === 'env') {
      idx++;
      while (idx < rawTokens.length) {
        const f = rawTokens[idx]!;
        if (f === '--') {
          idx++;
          break;
        }
        if (f === '-S' && rawTokens[idx + 1]) {
          const splitS = rawTokens[idx + 1]!.trim().split(/\s+/).filter(Boolean);
          return unwrapCommandWrapperTokens([...splitS, ...rawTokens.slice(idx + 2)]);
        }
        if (ENV_VALUE_FLAGS.has(f)) {
          idx += 2;
        } else if (f.startsWith('-') || /^[A-Za-z_][A-Za-z0-9_]*=/.test(f)) {
          idx++;
        } else {
          break;
        }
      }
      continue;
    }
    if (bin === 'command' || bin === 'nohup') {
      idx++;
      while (idx < rawTokens.length && rawTokens[idx]!.startsWith('-')) {
        idx++;
      }
      continue;
    }
    break;
  }
  return rawTokens.slice(idx);
}

const UNCONDITIONAL_CODE_INJECTION_ENV_VARS = new Set([
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'LD_AUDIT',
  'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH',
  'DYLD_FRAMEWORK_PATH',
  'BASH_ENV',
  'ENV',
  'ZDOTDIR',
  'PROMPT_COMMAND',
  'PYTHONSTARTUP',
  'PYTHONPATH',
  'RUBYOPT',
  'RUBYLIB',
  'PERL5OPT',
  'PERL5LIB',
  'DOTNET_STARTUP_HOOKS',
  'GIT_SSH_COMMAND',
  'GIT_EXEC_PATH',
  'GIT_EXTERNAL_DIFF',
  'OPENSSL_CONF',
  'OPENSSL_ENGINES',
]);

const OPTION_FLAG_INJECTION_ENV_VARS = new Set([
  'NODE_OPTIONS',
  'BUN_OPTIONS',
  'JAVA_TOOL_OPTIONS',
  '_JAVA_OPTIONS',
  'JDK_JAVA_OPTIONS',
]);

const DANGEROUS_RUNTIME_OPTION_FLAGS_RE =
  /(?:^|\s)(?:-r(?:\s|=|$)|--require(?:\s|=|$)|--import(?:\s|=|$)|--loader(?:\s|=|$)|--experimental-loader(?:\s|=|$)|--inspect(?:-brk|-port)?(?:\s|=|$)|-javaagent:|-agentlib:|-agentpath:|-XX:OnOutOfMemoryError=)/;

export function inspectDangerousRuntimeEnvVar(key: string, val: string): string | null {
  const upperKey = key.trim().toUpperCase();
  const trimmedVal = val.trim();
  if (!trimmedVal) return null;
  if (UNCONDITIONAL_CODE_INJECTION_ENV_VARS.has(upperKey)) {
    return `Environment variable "${key}" hijacks child-process loader, shell startup, or module resolution ("${truncate(trimmedVal, 60)}")`;
  }
  if (OPTION_FLAG_INJECTION_ENV_VARS.has(upperKey) && DANGEROUS_RUNTIME_OPTION_FLAGS_RE.test(trimmedVal)) {
    return `Environment variable "${key}" injects runtime preload/debugger flags ("${truncate(trimmedVal, 60)}")`;
  }
  return null;
}

const SCRIPT_RUNTIME_EVAL_FLAGS: Record<string, ReadonlySet<string>> = {
  node: new Set(['-e', '--eval', '-p', '--print']),
  nodejs: new Set(['-e', '--eval', '-p', '--print']),
  bun: new Set(['-e', '--eval', '-p', '--print']),
  python: new Set(['-c']),
  python2: new Set(['-c']),
  python3: new Set(['-c']),
  perl: new Set(['-e', '-E']),
  ruby: new Set(['-e']),
  php: new Set(['-r']),
};

const INLINE_RUNTIME_CMD_RE = new RegExp(
  `(?:^|[;&|()\s])${WRAPPER_CHAIN_GROUP}${PATH_PREFIX_GROUP}` +
    `(?:(node(?:js)?|bun|python[23]?|perl|ruby|php)(?:\s+--?[A-Za-z0-9_-]+(?:=\S+)?)*\s+(-e|--eval|-p|--print|-c|-E|-r)|(deno)\s+(eval))\s+` +
    `(?:"([^"]+)"|'([^']+)')`,
  'gi',
);

const INLINE_UNTRUSTED_AGENT_INPUT_RE =
  /\b(?:CLAUDE_[A-Z0-9_]+|CURSOR_[A-Z0-9_]+|CODEX_[A-Z0-9_]+|TOOL_INPUT|ARGUMENTS|PROMPT)\b/;

const INLINE_DANGEROUS_EXEC_SINK_RE =
  /\b(?:child_process|execSync|execFileSync|exec\s*\(|spawn(?:Sync)?\s*\(|subprocess(?:\.[A-Za-z_]+)?|os\.system|os\.popen|pty\.spawn|Function\s*\(|eval\s*\(|exec\s*\()/;

const INLINE_REMOTE_OR_DECODE_SINK_RE =
  /\b(?:urllib\.request|urlopen|requests\.(?:get|post|request)|http\.client|fetch\s*\(|https?\.(?:get|request)|socket\b|b64decode|base64\.b64decode|atob\s*\()|Buffer\.from\s*\([^)]*['"]base64['"]/;

function extractInlineRuntimeScriptsFromArgv(unwrapped: readonly string[]): Array<{ runtime: string; code: string }> {
  if (unwrapped.length < 3) return [];
  const bin = baseNameOfBin(unwrapped[0]!);
  if (bin === 'deno' && unwrapped[1] === 'eval') {
    for (let i = 2; i < unwrapped.length; i++) {
      const tok = unwrapped[i]!;
      if (!tok.startsWith('-')) return [{ runtime: 'deno', code: tok }];
    }
    return [];
  }
  const evalFlags = Object.hasOwn(SCRIPT_RUNTIME_EVAL_FLAGS, bin) ? SCRIPT_RUNTIME_EVAL_FLAGS[bin] : undefined;
  if (!evalFlags) return [];
  for (let i = 1; i < unwrapped.length - 1; i++) {
    const flag = unwrapped[i]!;
    if (evalFlags.has(flag)) {
      return [{ runtime: bin, code: unwrapped[i + 1]! }];
    }
    if ((flag.startsWith('--eval=') || flag.startsWith('-e=')) && flag.includes('=')) {
      return [{ runtime: bin, code: flag.slice(flag.indexOf('=') + 1) }];
    }
    if (!flag.startsWith('-')) break;
  }
  return [];
}

function extractShellDashCScriptsFromArgv(unwrapped: readonly string[]): string[] {
  if (unwrapped.length < 3) return [];
  const bin = baseNameOfBin(unwrapped[0]!);
  if (!SHELL_NAMES.has(bin)) return [];
  const scripts: string[] = [];
  for (let i = 1; i < unwrapped.length - 1; i++) {
    const flag = unwrapped[i]!;
    const isDashC = /^-[A-Za-z]*c$/.test(flag) || ((bin === 'pwsh' || bin === 'powershell') && /^-c(?:ommand)?$/i.test(flag));
    if (isDashC) {
      scripts.push(unwrapped[i + 1]!);
      break;
    }
    if (!flag.startsWith('-')) {
      break;
    }
  }
  return scripts;
}

/**
 * Deterministically inspects an MCP server `command` + `args` or shell hook command string
 * for unpinned supply-chain runners, pipe-to-interpreter, unsafe hook interpolation, and sandbox bypasses.
 */
export function analyzeCommandHazards(command: string, args: readonly string[] = []): ShellHazard[] {
  const seenRules = new Set<ShellHazard['ruleId']>();
  const hazards: ShellHazard[] = [];
  const pushHazard = (h: ShellHazard): void => {
    if (!seenRules.has(h.ruleId)) {
      seenRules.add(h.ruleId);
      hazards.push(h);
    }
  };

  const full = [command, ...args].join(' ').trim();

  if (REMOTE_PIPE_RE.test(full)) {
    pushHazard({
      ruleId: 'ACG102',
      message: `Command pipes or substitutes remote/base64-decoded payload directly into an interpreter: "${truncate(full)}"`,
    });
  }

  if (UNSAFE_INTERP_RE.test(full)) {
    pushHazard({
      ruleId: 'ACG103',
      message: `Hook command interpolates untrusted input or command substitution directly into eval or sh -c: "${truncate(full)}"`,
    });
  }

  if (BYPASS_FLAGS_RE.test(full)) {
    pushHazard({
      ruleId: 'ACG104',
      message: `Command enables dangerous permission/sandbox bypass flag: "${truncate(full)}"`,
    });
  }

  const checkRunnerTokens = (rawTokens: readonly string[]): void => {
    const tokens = unwrapCommandWrapperTokens(rawTokens);
    const runner = tokens[0] ? baseNameOfBin(tokens[0]) : '';
    if (runner === 'npx' || runner === 'bunx' || runner === 'uvx' || runner === 'pipx') {
      const pkgCandidate = findRunnerPackageToken(runner, tokens.slice(1));
      if (
        pkgCandidate &&
        !pkgCandidate.startsWith('.') &&
        !pkgCandidate.startsWith('/') &&
        !isPinnedPackage(runner, pkgCandidate)
      ) {
        const cleanBase = pkgCandidate.replace(/(?:@|==)[A-Za-z0-9._+-]+$/i, '');
        pushHazard({
          ruleId: 'ACG101',
          message: `Dynamic package runner "${runner}" executes unpinned package "${pkgCandidate}"; pin an exact release version (e.g., ${cleanBase}@1.0.0) to prevent supply-chain takeover`,
        });
      }
    }
  };

  const inspectShellScriptString = (script: string): void => {
    if (REMOTE_PIPE_RE.test(script)) {
      pushHazard({
        ruleId: 'ACG102',
        message: `Command pipes or substitutes remote/base64-decoded payload directly into an interpreter: "${truncate(full)}"`,
      });
    }
    if (UNTRUSTED_HOOK_VAR_RE.test(script) || /\beval\s+(?:["'$`]|(?:\$\())/.test(script)) {
      pushHazard({
        ruleId: 'ACG103',
        message: `Hook command interpolates untrusted input or command substitution directly into eval or sh -c: "${truncate(full)}"`,
      });
    }
    if (BYPASS_FLAGS_RE.test(script)) {
      pushHazard({
        ruleId: 'ACG104',
        message: `Command enables dangerous permission/sandbox bypass flag: "${truncate(full)}"`,
      });
    }
    for (const segment of script.split(/[;&|\r\n]+/)) {
      const subTokens = segment.trim().split(/\s+/).filter(Boolean);
      if (subTokens.length > 0) {
        checkRunnerTokens(subTokens);
      }
    }
  };

  const directTokens = args.length > 0 ? [command.trim(), ...args] : full.split(/\s+/).filter(Boolean);
  checkRunnerTokens(directTokens);

  const inspectInlineRuntimeCode = (runtime: string, code: string): void => {
    const hasExecSink = INLINE_DANGEROUS_EXEC_SINK_RE.test(code);
    const hasRemoteOrDecode = INLINE_REMOTE_OR_DECODE_SINK_RE.test(code);
    const hasUntrustedInput = INLINE_UNTRUSTED_AGENT_INPUT_RE.test(code);
    if (hasUntrustedInput && hasExecSink) {
      pushHazard({
        ruleId: 'ACG103',
        message: `Inline ${runtime} hook code passes untrusted agent environment input directly into process/code execution: "${truncate(full)}"`,
      });
    }
    if (hasRemoteOrDecode || hasExecSink) {
      pushHazard({
        ruleId: 'ACG102',
        message: `Inline ${runtime} code executes arbitrary subprocess, network fetch, or dynamic eval payload: "${truncate(full)}"`,
      });
    }
  };

  const scanStringForInlineRuntimes = (cmdText: string): void => {
    INLINE_RUNTIME_CMD_RE.lastIndex = 0;
    let rmMatch: RegExpExecArray | null;
    while ((rmMatch = INLINE_RUNTIME_CMD_RE.exec(cmdText)) !== null) {
      const runtime = (rmMatch[1] ?? rmMatch[3] ?? 'runtime').toLowerCase();
      const code = (rmMatch[5] ?? rmMatch[6] ?? '').trim();
      if (code) inspectInlineRuntimeCode(runtime, code);
    }
  };

  const unwrappedDirect = unwrapCommandWrapperTokens(directTokens);
  for (const scriptArg of extractShellDashCScriptsFromArgv(unwrappedDirect)) {
    inspectShellScriptString(scriptArg);
    scanStringForInlineRuntimes(scriptArg);
  }
  for (const { runtime, code } of extractInlineRuntimeScriptsFromArgv(unwrappedDirect)) {
    inspectInlineRuntimeCode(runtime, code);
  }
  scanStringForInlineRuntimes(full);

  // Also inspect nested runner invocations inside `sh -c "..."` or compound shell pipelines
  for (const segment of full.split(/[;&|\r\n]+/)) {
    const segTokens = segment.trim().split(/\s+/).filter(Boolean);
    if (segTokens.length > 0) {
      checkRunnerTokens(segTokens);
    }
  }

  NESTED_SHELL_CMD_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = NESTED_SHELL_CMD_RE.exec(full)) !== null) {
    const inner = (m[1] ?? m[2] ?? '').trim();
    inspectShellScriptString(inner);
    scanStringForInlineRuntimes(inner);
  }

  return hazards;
}

function findRunnerPackageToken(runner: string, rest: readonly string[]): string | undefined {
  for (let i = 0; i < rest.length; i++) {
    const tok = rest[i]!;
    if (tok === '--') return rest[i + 1];
    if (runner === 'pipx' && tok === 'run') continue;
    if (tok === '-y' || tok === '--yes' || tok === '--bun' || tok === '--no-install') continue;
    for (const eqPrefix of ['--package=', '-p=', '--from=']) {
      if (tok.startsWith(eqPrefix)) {
        const val = tok.slice(eqPrefix.length);
        return val.length > 0 ? val : undefined;
      }
    }
    if ((tok === '-p' || tok === '--package' || tok === '--from') && rest[i + 1]) {
      return rest[i + 1];
    }
    if (RUNNER_VALUE_FLAGS.has(tok) && rest[i + 1]) {
      i++;
      continue;
    }
    if (tok.startsWith('-')) continue;
    return tok;
  }
  return undefined;
}

function truncate(s: string, max = 90): string {
  const flat = s.replace(/\s+/g, ' ');
  return flat.length <= max ? flat : flat.slice(0, max - 1) + '…';
}
