export type GuardSeverity = 'error' | 'warning' | 'note';

export interface SourceSpan {
  startLine: number;
  startColumn: number;
  endLine: number;
  endColumn: number;
}

export interface GuardRuleDescriptor {
  id: string;
  name: string;
  shortDescription: string;
  defaultSeverity: GuardSeverity;
  category: 'secrets' | 'execution' | 'prompt-injection' | 'opsec';
}

export interface GuardFinding {
  ruleId: string;
  severity: GuardSeverity;
  category: GuardRuleDescriptor['category'];
  file: string;
  span: SourceSpan;
  message: string;
  snippet?: string;
  fingerprint: string;
}

export interface GuardBaseline {
  version: 1;
  ignoredFingerprints: string[];
}

export interface GuardScanOptions {
  /** Scan OPSEC leaks (/Users/<name>, private LAN/Tailscale IPs, .ts.net). Default: true. */
  checkOpsec?: boolean;
  /** Minimum severity that causes scan failure (`passed: false`). Default: 'error'. */
  failOn?: 'error' | 'warning' | 'note';
  /** Optional baseline fingerprints to suppress known findings. */
  baseline?: GuardBaseline;
  /** Optional rule IDs to disable. */
  disableRules?: string[];
  /** Skip files matched by root .gitignore during workspace directory traversal. Default: true. */
  respectGitignore?: boolean;
}

export interface GuardScanResult {
  passed: boolean;
  scannedFiles: string[];
  findings: GuardFinding[];
  suppressedCount: number;
}
