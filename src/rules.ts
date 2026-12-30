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
    shortDescription: 'Remote script piped directly to shell interpreter or base64-decoded execution',
    defaultSeverity: 'error',
    category: 'execution',
  },
  {
    id: 'ACG103',
    name: 'UnsafeHookShellInterpolation',
    shortDescription: 'Unsafe eval or unquoted variable interpolation inside agent shell hook',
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
    id: 'ACG201',
    name: 'HiddenUnicodePromptInjection',
    shortDescription: 'Invisible bidirectional or Unicode Tag-block characters in agent instructions',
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

const PINNED_PKG_RE = /^(?:@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*@(?!latest\b)[0-9A-Za-z._+-]+$/i;
const REMOTE_PIPE_RE =
  /\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\bbase64\s+(?:-d|--decode)\b[^|\n]*\|\s*(?:ba|z)?sh\b/i;
const UNSAFE_INTERP_RE =
  /\beval\s+["'$]|\b(?:ba|z)?sh\s+-c\s+["'][^"']*\$(?:CLAUDE_[A-Z_]+|ARGUMENTS|PROMPT|TOOL_INPUT|\{?(?:CLAUDE_[A-Z_]+|ARGUMENTS|PROMPT|TOOL_INPUT)\}?)/;
const BYPASS_FLAGS_RE = /--dangerously-skip-permissions\b|--dangerously-bypass-approvals-and-sandbox\b/;

/**
 * Deterministically inspects an MCP server `command` + `args` or shell hook command string
 * for unpinned supply-chain runners, pipe-to-shell, unsafe hook interpolation, and sandbox bypasses.
 */
export function analyzeCommandHazards(command: string, args: readonly string[] = []): ShellHazard[] {
  const hazards: ShellHazard[] = [];
  const full = [command, ...args].join(' ').trim();
  const baseBin = command.trim().split(/[\\/]/).pop() ?? '';

  if (REMOTE_PIPE_RE.test(full)) {
    hazards.push({
      ruleId: 'ACG102',
      message: `Command pipes remote or base64-decoded payload directly into a shell interpreter: "${truncate(full)}"`,
    });
  }

  if (UNSAFE_INTERP_RE.test(full)) {
    hazards.push({
      ruleId: 'ACG103',
      message: `Hook command interpolates untrusted agent/tool input directly into eval or sh -c: "${truncate(full)}"`,
    });
  }

  if (BYPASS_FLAGS_RE.test(full)) {
    hazards.push({
      ruleId: 'ACG104',
      message: `Command enables dangerous permission/sandbox bypass flag: "${truncate(full)}"`,
    });
  }

  // Check npx / bunx / uvx / pipx unpinned package execution
  const tokens = args.length > 0 ? [baseBin, ...args] : full.split(/\s+/);
  const runner = tokens[0]?.split(/[\\/]/).pop() ?? '';
  if (runner === 'npx' || runner === 'bunx' || runner === 'uvx' || runner === 'pipx') {
    const pkgCandidate = findRunnerPackageToken(runner, tokens.slice(1));
    if (pkgCandidate && !pkgCandidate.startsWith('.') && !pkgCandidate.startsWith('/') && !PINNED_PKG_RE.test(pkgCandidate)) {
      hazards.push({
        ruleId: 'ACG101',
        message: `Dynamic package runner "${runner}" executes unpinned package "${pkgCandidate}"; pin an exact version (e.g., ${pkgCandidate.replace(/@latest$/i, '')}@1.0.0) to prevent supply-chain takeover`,
      });
    }
  }

  return hazards;
}

function findRunnerPackageToken(runner: string, rest: string[]): string | undefined {
  for (let i = 0; i < rest.length; i++) {
    const tok = rest[i]!;
    if (runner === 'pipx' && tok === 'run') continue;
    if (tok === '-y' || tok === '--yes' || tok === '--bun' || tok === '--no-install') continue;
    if ((tok === '-p' || tok === '--package' || tok === '--from') && rest[i + 1]) {
      return rest[i + 1];
    }
    if (tok.startsWith('-')) continue;
    return tok;
  }
  return undefined;
}

function truncate(s: string, max = 90): string {
  return s.length <= max ? s : s.slice(0, max - 1) + '…';
}
