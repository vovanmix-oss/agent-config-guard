#!/usr/bin/env node

// src/cli.ts
import { realpathSync } from "node:fs";
import { mkdir, readFile as readFile2, writeFile as writeFile2 } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

// node_modules/ci-report-kit/dist/fingerprint.js
var FNV_OFFSET_BASIS_64 = 0xcbf29ce484222325n;
var FNV_PRIME_64 = 0x100000001b3n;
var MASK_64 = 0xffffffffffffffffn;
function fnv1a64Hex(input) {
  const bytes = new TextEncoder().encode(input);
  let hash = FNV_OFFSET_BASIS_64;
  for (let i = 0; i < bytes.length; i++) {
    hash ^= BigInt(bytes[i]);
    hash = hash * FNV_PRIME_64 & MASK_64;
  }
  return hash.toString(16).padStart(16, "0");
}
function computeLineFingerprint(input) {
  const opts = typeof input === "string" ? { lineContent: input } : input;
  const canonicalLine = opts.lineContent.trim().replace(/\s+/g, " ");
  const payload = opts.ruleId ? `${opts.ruleId}\0${canonicalLine}` : canonicalLine;
  const scope = opts.scopeIndex ?? 1;
  return `${fnv1a64Hex(payload)}:${scope}`;
}
function stripFileScheme(raw) {
  let s = raw.trim().replace(/^file:\/\/localhost(?=\/|$)/i, "file://");
  if (s.startsWith("file:///")) {
    s = s.slice("file:///".length);
    if (!/^[A-Za-z]:/.test(s)) {
      s = "/" + s;
    }
  } else if (s.startsWith("file://")) {
    s = s.slice("file://".length);
  }
  return s;
}
function normalizeArtifactUri(rawPath, workspaceRoot) {
  let cleaned = stripFileScheme(rawPath).replace(/\\/g, "/");
  if (workspaceRoot) {
    let root = stripFileScheme(workspaceRoot).replace(/\\/g, "/").replace(/\/+$/, "");
    if (root.length > 0 && cleaned.startsWith(root + "/")) {
      cleaned = cleaned.slice(root.length + 1);
    } else if (cleaned === root) {
      cleaned = ".";
    }
  }
  cleaned = cleaned.replace(/^[A-Za-z]:\//, "");
  cleaned = cleaned.replace(/^\/+/, "");
  const parts = cleaned.split("/");
  const resolved = [];
  for (const part of parts) {
    if (!part || part === ".")
      continue;
    if (part === "..") {
      if (resolved.length > 0) {
        resolved.pop();
      }
      continue;
    }
    resolved.push(encodeUriSegment(part));
  }
  return resolved.length > 0 ? resolved.join("/") : "unknown";
}
function encodeUriSegment(segment) {
  let raw = segment;
  try {
    raw = decodeURIComponent(segment);
  } catch {
  }
  return encodeURIComponent(raw).replace(/%3A/gi, ":").replace(/%40/gi, "@");
}

// node_modules/ci-report-kit/dist/xml.js
function stripInvalidXml10Chars(input) {
  let out = "";
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    if (code >= 55296 && code <= 56319) {
      const next = i + 1 < input.length ? input.charCodeAt(i + 1) : 0;
      if (next >= 56320 && next <= 57343) {
        out += input[i] + input[i + 1];
        i++;
      }
      continue;
    }
    if (code >= 56320 && code <= 57343) {
      continue;
    }
    if (code === 9 || code === 10 || code === 13 || code >= 32 && code <= 55295 || code >= 57344 && code <= 65533) {
      out += input[i];
    }
  }
  return out;
}
function escapeXmlText(input) {
  const clean = stripInvalidXml10Chars(input);
  return clean.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}
function escapeXmlAttr(input) {
  return escapeXmlText(input).replace(/"/g, "&quot;").replace(/'/g, "&apos;").replace(/\n/g, "&#10;").replace(/\r/g, "&#13;").replace(/\t/g, "&#9;");
}

// node_modules/ci-report-kit/dist/sarif.js
var SARIF_SCHEMA_URL = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";
var SarifBuilder = class {
  opts;
  rulesMap = /* @__PURE__ */ new Map();
  artifactsMap = /* @__PURE__ */ new Map();
  results = [];
  invocations = [];
  constructor(options) {
    if (!options.toolName || options.toolName.trim().length === 0) {
      throw new Error("SarifBuilder requires a non-empty toolName");
    }
    this.opts = options;
  }
  addRule(descriptor) {
    const existing = this.rulesMap.get(descriptor.id);
    if (existing) {
      existing.descriptor = { ...existing.descriptor, ...descriptor };
      return this;
    }
    this.rulesMap.set(descriptor.id, {
      index: this.rulesMap.size,
      descriptor: { ...descriptor }
    });
    return this;
  }
  addArtifact(uri, metadata) {
    const normalized = normalizeArtifactUri(uri, this.opts.workspaceRoot);
    const existing = this.artifactsMap.get(normalized);
    if (existing) {
      if (metadata) {
        existing.artifact = { ...existing.artifact, ...metadata, location: existing.artifact.location };
      }
      return existing.index;
    }
    const index = this.artifactsMap.size;
    this.artifactsMap.set(normalized, {
      index,
      artifact: {
        location: { uri: normalized, uriBaseId: "%SRCROOT%", index },
        ...metadata
      }
    });
    return index;
  }
  addInvocation(invocation) {
    this.invocations.push(invocation);
    return this;
  }
  addFinding(input) {
    let ruleEntry = this.rulesMap.get(input.ruleId);
    if (!ruleEntry) {
      this.addRule({ id: input.ruleId });
      ruleEntry = this.rulesMap.get(input.ruleId);
    }
    const result = {
      ruleId: input.ruleId,
      ruleIndex: ruleEntry.index,
      level: input.level ?? ruleEntry.descriptor.defaultConfiguration?.level ?? "warning",
      message: {
        text: input.message,
        ...input.markdownMessage ? { markdown: input.markdownMessage } : {}
      }
    };
    if (input.kind) {
      result.kind = input.kind;
    }
    if (input.file) {
      const normalizedUri = normalizeArtifactUri(input.file, this.opts.workspaceRoot);
      const artifactIndex = this.addArtifact(normalizedUri);
      const startLine = input.startLine !== void 0 ? Math.max(1, Math.trunc(input.startLine)) : void 0;
      const startColumn = input.startColumn !== void 0 ? Math.max(1, Math.trunc(input.startColumn)) : void 0;
      const endLine = input.endLine !== void 0 && startLine !== void 0 ? Math.max(startLine, Math.trunc(input.endLine)) : void 0;
      const endColumn = input.endColumn !== void 0 ? Math.max(endLine !== void 0 && startLine !== void 0 && endLine === startLine && startColumn !== void 0 ? startColumn : 1, Math.trunc(input.endColumn)) : void 0;
      result.locations = [
        {
          physicalLocation: {
            artifactLocation: {
              uri: normalizedUri,
              uriBaseId: "%SRCROOT%",
              index: artifactIndex
            },
            ...startLine !== void 0 ? {
              region: {
                startLine,
                ...startColumn !== void 0 ? { startColumn } : {},
                ...endLine !== void 0 ? { endLine } : {},
                ...endColumn !== void 0 ? { endColumn } : {},
                ...input.snippet !== void 0 ? { snippet: { text: input.snippet } } : {}
              }
            } : {}
          }
        }
      ];
    }
    const lineSource = input.lineContentForFingerprint ?? input.snippet;
    const partialFingerprints = {
      ...input.partialFingerprints ?? {}
    };
    if (!partialFingerprints["primaryLocationLineHash"] && lineSource !== void 0) {
      partialFingerprints["primaryLocationLineHash"] = computeLineFingerprint({
        lineContent: lineSource,
        ruleId: input.ruleId
      });
    }
    if (Object.keys(partialFingerprints).length > 0) {
      result.partialFingerprints = partialFingerprints;
    }
    if (input.fixes && input.fixes.length > 0) {
      result.fixes = input.fixes;
    }
    if (input.suppressions && input.suppressions.length > 0) {
      result.suppressions = input.suppressions;
    }
    if (input.properties && Object.keys(input.properties).length > 0) {
      result.properties = input.properties;
    }
    this.results.push(result);
    return this;
  }
  buildRun() {
    const rules = Array.from(this.rulesMap.values()).sort((a, b) => a.index - b.index).map((r) => r.descriptor);
    const artifacts = Array.from(this.artifactsMap.values()).sort((a, b) => a.index - b.index).map((a) => a.artifact);
    const run = {
      tool: {
        driver: {
          name: this.opts.toolName,
          ...this.opts.toolVersion ? { version: this.opts.toolVersion, semanticVersion: this.opts.toolVersion } : {},
          ...this.opts.informationUri ? { informationUri: this.opts.informationUri } : {},
          ...this.opts.organization ? { organization: this.opts.organization } : {},
          ...rules.length > 0 ? { rules } : {}
        }
      },
      results: this.results.map((r) => structuredClone(r)),
      columnKind: "utf16CodeUnits"
    };
    if (artifacts.length > 0) {
      run.artifacts = artifacts;
      run.originalUriBaseIds = {
        "%SRCROOT%": {
          description: { text: "Repository root directory" }
        }
      };
    }
    if (this.invocations.length > 0) {
      run.invocations = this.invocations.map((inv) => structuredClone(inv));
    }
    if (this.opts.automationId) {
      run.automationDetails = { id: this.opts.automationId };
    }
    return run;
  }
  build() {
    return {
      $schema: SARIF_SCHEMA_URL,
      version: "2.1.0",
      runs: [this.buildRun()]
    };
  }
};
function sarifToGitHubAnnotations(log) {
  const lines = [];
  for (const run of log.runs) {
    const toolName = run.tool.driver.name;
    for (const res of run.results) {
      if (res.suppressions && res.suppressions.length > 0)
        continue;
      if (res.level === "none" || res.kind === "pass" || res.kind === "notApplicable")
        continue;
      const severity = res.level === "error" ? "error" : res.level === "note" ? "notice" : "warning";
      const loc = res.locations?.[0]?.physicalLocation;
      const params = [];
      if (loc?.artifactLocation.uri) {
        let decodedUri = loc.artifactLocation.uri;
        try {
          decodedUri = decodeURIComponent(decodedUri);
        } catch {
        }
        params.push(`file=${escapeActionProperty(decodedUri)}`);
      }
      if (loc?.region?.startLine !== void 0) {
        params.push(`line=${loc.region.startLine}`);
      }
      if (loc?.region?.endLine !== void 0) {
        params.push(`endLine=${loc.region.endLine}`);
      }
      if (loc?.region?.startColumn !== void 0) {
        params.push(`col=${loc.region.startColumn}`);
      }
      if (loc?.region?.endColumn !== void 0) {
        params.push(`endColumn=${loc.region.endColumn}`);
      }
      const effectiveRuleId = res.ruleId ?? (res.ruleIndex !== void 0 ? run.tool.driver.rules?.[res.ruleIndex]?.id : void 0) ?? "rule";
      params.push(`title=${escapeActionProperty(`${toolName} (${effectiveRuleId})`)}`);
      const paramBlock = params.length > 0 ? ` ${params.join(",")}` : "";
      lines.push(`::${severity}${paramBlock}::${escapeActionData(res.message.text)}`);
    }
  }
  return lines;
}
function escapeActionData(value) {
  return value.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
}
function escapeActionProperty(value) {
  return escapeActionData(value).replace(/:/g, "%3A").replace(/,/g, "%2C");
}

// node_modules/ci-report-kit/dist/junit.js
var JUnitBuilder = class {
  name;
  suites = [];
  constructor(name) {
    this.name = name;
  }
  addSuite(input) {
    let failures = 0;
    let errors = 0;
    let skipped = 0;
    let computedTime = 0;
    for (const tc of input.testcases) {
      if (tc.failures && tc.failures.length > 0)
        failures++;
      if (tc.errors && tc.errors.length > 0)
        errors++;
      if (tc.skipped)
        skipped++;
      if (typeof tc.time === "number" && Number.isFinite(tc.time)) {
        computedTime += tc.time;
      }
    }
    this.suites.push({
      name: input.name,
      tests: input.testcases.length,
      failures,
      errors,
      skipped,
      time: input.time ?? Number(computedTime.toFixed(6)),
      ...input.timestamp ? { timestamp: input.timestamp } : {},
      ...input.hostname ? { hostname: input.hostname } : {},
      ...input.file ? { file: input.file } : {},
      ...input.properties ? { properties: input.properties } : {},
      testcases: input.testcases.map((tc) => structuredClone(tc)),
      ...input.systemOut !== void 0 ? { systemOut: input.systemOut } : {},
      ...input.systemErr !== void 0 ? { systemErr: input.systemErr } : {}
    });
    return this;
  }
  build() {
    let tests = 0;
    let failures = 0;
    let errors = 0;
    let skipped = 0;
    let time = 0;
    for (const s of this.suites) {
      tests += s.tests;
      failures += s.failures;
      errors += s.errors;
      skipped += s.skipped;
      time += s.time ?? 0;
    }
    return {
      ...this.name ? { name: this.name } : {},
      tests,
      failures,
      errors,
      skipped,
      time: Number(time.toFixed(6)),
      suites: this.suites.map((s) => structuredClone(s))
    };
  }
  toXml() {
    return serializeJUnit(this.build());
  }
};
function serializeJUnit(report) {
  const lines = ['<?xml version="1.0" encoding="UTF-8"?>'];
  const rootAttrs = [];
  if (report.name)
    rootAttrs.push(`name="${escapeXmlAttr(report.name)}"`);
  rootAttrs.push(`tests="${report.tests}"`);
  rootAttrs.push(`failures="${report.failures}"`);
  rootAttrs.push(`errors="${report.errors}"`);
  rootAttrs.push(`skipped="${report.skipped}"`);
  if (report.time !== void 0)
    rootAttrs.push(`time="${formatSeconds(report.time)}"`);
  lines.push(`<testsuites ${rootAttrs.join(" ")}>`);
  for (const suite of report.suites) {
    const suiteAttrs = [
      `name="${escapeXmlAttr(suite.name)}"`,
      `tests="${suite.tests}"`,
      `failures="${suite.failures}"`,
      `errors="${suite.errors}"`,
      `skipped="${suite.skipped}"`
    ];
    if (suite.time !== void 0)
      suiteAttrs.push(`time="${formatSeconds(suite.time)}"`);
    if (suite.timestamp)
      suiteAttrs.push(`timestamp="${escapeXmlAttr(suite.timestamp)}"`);
    if (suite.hostname)
      suiteAttrs.push(`hostname="${escapeXmlAttr(suite.hostname)}"`);
    if (suite.file)
      suiteAttrs.push(`file="${escapeXmlAttr(suite.file)}"`);
    lines.push(`  <testsuite ${suiteAttrs.join(" ")}>`);
    if (suite.properties && suite.properties.length > 0) {
      lines.push("    <properties>");
      for (const prop of suite.properties) {
        lines.push(`      <property name="${escapeXmlAttr(prop.name)}" value="${escapeXmlAttr(prop.value)}"/>`);
      }
      lines.push("    </properties>");
    }
    for (const tc of suite.testcases) {
      const tcAttrs = [`name="${escapeXmlAttr(tc.name)}"`];
      if (tc.classname)
        tcAttrs.push(`classname="${escapeXmlAttr(tc.classname)}"`);
      if (tc.time !== void 0)
        tcAttrs.push(`time="${formatSeconds(tc.time)}"`);
      if (tc.file)
        tcAttrs.push(`file="${escapeXmlAttr(tc.file)}"`);
      if (tc.line !== void 0)
        tcAttrs.push(`line="${tc.line}"`);
      if (tc.assertions !== void 0)
        tcAttrs.push(`assertions="${tc.assertions}"`);
      const hasChildren = Boolean(tc.skipped) || tc.failures !== void 0 && tc.failures.length > 0 || tc.errors !== void 0 && tc.errors.length > 0 || tc.systemOut !== void 0 || tc.systemErr !== void 0;
      if (!hasChildren) {
        lines.push(`    <testcase ${tcAttrs.join(" ")}/>`);
        continue;
      }
      lines.push(`    <testcase ${tcAttrs.join(" ")}>`);
      if (tc.skipped) {
        if (typeof tc.skipped === "object" && tc.skipped.message) {
          lines.push(`      <skipped message="${escapeXmlAttr(tc.skipped.message)}"/>`);
        } else {
          lines.push("      <skipped/>");
        }
      }
      for (const fail of tc.failures ?? []) {
        lines.push(renderFailureTag("failure", fail));
      }
      for (const err of tc.errors ?? []) {
        lines.push(renderFailureTag("error", err));
      }
      if (tc.systemOut !== void 0) {
        lines.push(`      <system-out>${escapeXmlText(tc.systemOut)}</system-out>`);
      }
      if (tc.systemErr !== void 0) {
        lines.push(`      <system-err>${escapeXmlText(tc.systemErr)}</system-err>`);
      }
      lines.push("    </testcase>");
    }
    if (suite.systemOut !== void 0) {
      lines.push(`    <system-out>${escapeXmlText(suite.systemOut)}</system-out>`);
    }
    if (suite.systemErr !== void 0) {
      lines.push(`    <system-err>${escapeXmlText(suite.systemErr)}</system-err>`);
    }
    lines.push("  </testsuite>");
  }
  lines.push("</testsuites>");
  return lines.join("\n") + "\n";
}
function renderFailureTag(tag, item) {
  const attrs = [`message="${escapeXmlAttr(item.message)}"`];
  if (item.type)
    attrs.push(`type="${escapeXmlAttr(item.type)}"`);
  if (item.details !== void 0 && item.details.length > 0) {
    return `      <${tag} ${attrs.join(" ")}>${escapeXmlText(item.details)}</${tag}>`;
  }
  return `      <${tag} ${attrs.join(" ")}/>`;
}
function formatSeconds(sec) {
  if (!Number.isFinite(sec) || sec < 0)
    return "0";
  return Number(sec.toFixed(6)).toString();
}

// node_modules/ci-report-kit/dist/convert.js
var LEVEL_RANK = {
  error: 3,
  warning: 2,
  note: 1,
  none: 0
};
var VALID_FAIL_ON_LEVELS = /* @__PURE__ */ new Set(["error", "warning", "note"]);
function sarifToJUnit(log, options) {
  const failOn = options?.failOnLevel ?? "warning";
  if (!VALID_FAIL_ON_LEVELS.has(failOn)) {
    throw new RangeError(`Invalid failOnLevel "${String(failOn)}"; expected "error", "warning", or "note"`);
  }
  const thresholdRank = LEVEL_RANK[failOn];
  const includePassing = options?.includePassingRules ?? true;
  const builder = new JUnitBuilder("SARIF Static Analysis");
  for (const run of log.runs) {
    const toolName = run.tool.driver.name;
    const cases = [];
    const triggeredRules = /* @__PURE__ */ new Set();
    for (const res of run.results) {
      const effectiveRuleId = res.ruleId ?? (res.ruleIndex !== void 0 ? run.tool.driver.rules?.[res.ruleIndex]?.id : void 0) ?? "unknown-rule";
      triggeredRules.add(effectiveRuleId);
      const loc = res.locations?.[0]?.physicalLocation;
      const uri = loc?.artifactLocation.uri;
      const line = loc?.region?.startLine;
      const col = loc?.region?.startColumn;
      const locLabel = uri ? `${uri}${line ? `:${line}` : ""}${col ? `:${col}` : ""}` : "global";
      const level = res.level ?? "warning";
      const isSuppressed = Boolean(res.suppressions && res.suppressions.length > 0);
      if (isSuppressed) {
        cases.push({
          name: `[${effectiveRuleId}] ${locLabel}`,
          classname: `${toolName}.${effectiveRuleId}`,
          ...uri ? { file: uri } : {},
          ...line !== void 0 ? { line } : {},
          skipped: { message: "Suppressed finding" }
        });
        continue;
      }
      const shouldFail = LEVEL_RANK[level] >= thresholdRank && res.kind !== "pass" && res.kind !== "notApplicable";
      if (shouldFail) {
        const detailsLines = [
          `Rule: ${effectiveRuleId}`,
          `Severity: ${level}`,
          `Location: ${locLabel}`,
          `Message: ${res.message.text}`
        ];
        if (loc?.region?.snippet?.text) {
          detailsLines.push(`Snippet: ${loc.region.snippet.text}`);
        }
        cases.push({
          name: `[${effectiveRuleId}] ${locLabel}`,
          classname: `${toolName}.${effectiveRuleId}`,
          ...uri ? { file: uri } : {},
          ...line !== void 0 ? { line } : {},
          failures: [
            {
              message: res.message.text,
              type: `${level}:${effectiveRuleId}`,
              details: detailsLines.join("\n")
            }
          ]
        });
      } else {
        cases.push({
          name: `[${effectiveRuleId}] ${locLabel}`,
          classname: `${toolName}.${effectiveRuleId}`,
          ...uri ? { file: uri } : {},
          ...line !== void 0 ? { line } : {}
        });
      }
    }
    if (includePassing) {
      for (const rule of run.tool.driver.rules ?? []) {
        if (!triggeredRules.has(rule.id)) {
          cases.push({
            name: `[${rule.id}] 0 findings`,
            classname: `${toolName}.${rule.id}`
          });
        }
      }
    }
    builder.addSuite({
      name: toolName,
      testcases: cases
    });
  }
  return builder.build();
}

// src/fixer.ts
import { isAbsolute, join as join2 } from "node:path";
import { writeFile } from "node:fs/promises";

// src/jsonc.ts
var MAX_JSONC_DEPTH = 128;
var STRICT_JSON_NUMBER_RE = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?$/;
function parseJsoncAst(source) {
  const tokens = tokenizeJsonc(source);
  let idx = 0;
  const peek = () => tokens[idx];
  const consume = () => {
    const tok = tokens[idx++];
    if (!tok) throw new SyntaxError("Unexpected end of JSONC input");
    return tok;
  };
  const parseValue = (depth) => {
    if (depth > MAX_JSONC_DEPTH) {
      throw new RangeError(`JSONC nesting exceeds maximum depth (${MAX_JSONC_DEPTH})`);
    }
    const tok = peek();
    if (!tok) throw new SyntaxError("Unexpected end of JSONC input");
    if (tok.type === "lbrace") {
      const start = consume();
      const properties = [];
      while (peek() && peek().type !== "rbrace") {
        const keyTok = consume();
        if (keyTok.type !== "string" || typeof keyTok.value !== "string") {
          throw new SyntaxError(
            `Expected string property key at line ${keyTok.span.startLine}:${keyTok.span.startColumn}`
          );
        }
        const colon = consume();
        if (colon.type !== "colon") {
          throw new SyntaxError(`Expected ':' after property "${keyTok.value}" at line ${colon.span.startLine}`);
        }
        const valNode = parseValue(depth + 1);
        properties.push({
          key: keyTok.value,
          keyRaw: keyTok.raw,
          keySpan: keyTok.span,
          value: valNode,
          span: mergeSpans(keyTok.span, valNode.span)
        });
        if (peek()?.type === "comma") {
          consume();
        } else {
          break;
        }
      }
      const end = consume();
      if (end.type !== "rbrace") {
        throw new SyntaxError(`Expected '}' at line ${end.span.startLine}`);
      }
      return {
        kind: "object",
        span: mergeSpans(start.span, end.span),
        properties
      };
    }
    if (tok.type === "lbracket") {
      const start = consume();
      const elements = [];
      while (peek() && peek().type !== "rbracket") {
        elements.push(parseValue(depth + 1));
        if (peek()?.type === "comma") {
          consume();
        } else {
          break;
        }
      }
      const end = consume();
      if (end.type !== "rbracket") {
        throw new SyntaxError(`Expected ']' at line ${end.span.startLine}`);
      }
      return {
        kind: "array",
        span: mergeSpans(start.span, end.span),
        elements
      };
    }
    if (tok.type === "string" || tok.type === "literal") {
      const prim = consume();
      return {
        kind: "primitive",
        span: prim.span,
        value: prim.value,
        raw: prim.raw
      };
    }
    throw new SyntaxError(`Unexpected token "${tok.raw}" at line ${tok.span.startLine}:${tok.span.startColumn}`);
  };
  const root = parseValue(0);
  if (idx < tokens.length) {
    const extra = tokens[idx];
    throw new SyntaxError(`Unexpected trailing token "${extra.raw}" at line ${extra.span.startLine}`);
  }
  return root;
}
function getObjectProp(node, key) {
  if (!node || node.kind !== "object") return void 0;
  for (let i = node.properties.length - 1; i >= 0; i--) {
    const prop = node.properties[i];
    if (prop.key === key) return prop;
  }
  return void 0;
}
function getAllObjectProps(node, keys) {
  if (!node || node.kind !== "object") return [];
  const keySet = new Set(keys);
  return node.properties.filter((p) => keySet.has(p.key));
}
function mergeSpans(a, b) {
  return {
    startLine: a.startLine,
    startColumn: a.startColumn,
    endLine: b.endLine,
    endColumn: b.endColumn
  };
}
function tokenizeJsonc(src) {
  const tokens = [];
  let i = 0;
  let line = 1;
  let col = 1;
  const len = src.length;
  const advance = (count = 1) => {
    for (let k = 0; k < count && i < len; k++) {
      if (src[i] === "\n") {
        line++;
        col = 1;
      } else {
        col++;
      }
      i++;
    }
  };
  if (src.charCodeAt(0) === 65279) {
    i = 1;
  }
  while (i < len) {
    const ch = src[i];
    if (ch === " " || ch === "	" || ch === "\r" || ch === "\n") {
      advance();
      continue;
    }
    if (ch === "/" && src[i + 1] === "/") {
      advance(2);
      while (i < len && src[i] !== "\n") advance();
      continue;
    }
    if (ch === "/" && src[i + 1] === "*") {
      const startL = line;
      advance(2);
      while (i < len && !(src[i] === "*" && src[i + 1] === "/")) {
        advance();
      }
      if (i >= len) throw new SyntaxError(`Unterminated block comment starting at line ${startL}`);
      advance(2);
      continue;
    }
    const startLine = line;
    const startCol = col;
    if (ch === "{" || ch === "}" || ch === "[" || ch === "]" || ch === ":" || ch === ",") {
      const typeMap = {
        "{": "lbrace",
        "}": "rbrace",
        "[": "lbracket",
        "]": "rbracket",
        ":": "colon",
        ",": "comma"
      };
      advance();
      tokens.push({
        type: typeMap[ch],
        value: ch,
        raw: ch,
        span: { startLine, startColumn: startCol, endLine: line, endColumn: col }
      });
      continue;
    }
    if (ch === '"') {
      const rawStart2 = i;
      advance();
      let strVal = "";
      while (i < len && src[i] !== '"') {
        const code = src.charCodeAt(i);
        if (code < 32) {
          throw new SyntaxError(`Unescaped control character (0x${code.toString(16)}) in JSON string at line ${line}:${col}`);
        }
        if (src[i] === "\\") {
          advance();
          if (i >= len) throw new SyntaxError(`Unterminated string escape at line ${startLine}`);
          const esc = src[i];
          switch (esc) {
            case '"':
              strVal += '"';
              advance();
              break;
            case "\\":
              strVal += "\\";
              advance();
              break;
            case "/":
              strVal += "/";
              advance();
              break;
            case "b":
              strVal += "\b";
              advance();
              break;
            case "f":
              strVal += "\f";
              advance();
              break;
            case "n":
              strVal += "\n";
              advance();
              break;
            case "r":
              strVal += "\r";
              advance();
              break;
            case "t":
              strVal += "	";
              advance();
              break;
            case "u": {
              const hex = src.slice(i + 1, i + 5);
              if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
                throw new SyntaxError(`Invalid unicode escape \\u${hex} at line ${line}`);
              }
              strVal += String.fromCharCode(Number.parseInt(hex, 16));
              advance(5);
              break;
            }
            default:
              throw new SyntaxError(`Invalid JSON escape sequence "\\${esc}" at line ${line}:${col}`);
          }
        } else {
          strVal += src[i];
          advance();
        }
      }
      if (i >= len) throw new SyntaxError(`Unterminated string starting at line ${startLine}`);
      advance();
      tokens.push({
        type: "string",
        value: strVal,
        raw: src.slice(rawStart2, i),
        span: { startLine, startColumn: startCol, endLine: line, endColumn: col }
      });
      continue;
    }
    const rawStart = i;
    while (i < len && !/[\s{}\[\]:,"/]/.test(src[i])) {
      advance();
    }
    const raw = src.slice(rawStart, i);
    if (!raw) {
      throw new SyntaxError(`Unexpected character "${ch}" at line ${startLine}:${startCol}`);
    }
    let val;
    if (raw === "true") val = true;
    else if (raw === "false") val = false;
    else if (raw === "null") val = null;
    else {
      if (!STRICT_JSON_NUMBER_RE.test(raw)) {
        throw new SyntaxError(`Invalid JSON literal "${raw}" at line ${startLine}:${startCol}`);
      }
      const num = Number(raw);
      val = num;
    }
    tokens.push({
      type: "literal",
      value: val,
      raw,
      span: { startLine, startColumn: startCol, endLine: line, endColumn: col }
    });
  }
  return tokens;
}

// src/rules.ts
var GUARD_RULES = [
  {
    id: "ACG001",
    name: "HardcodedSecretInEnvOrHeader",
    shortDescription: "Hardcoded credential or API key in MCP server environment or HTTP headers",
    defaultSeverity: "error",
    category: "secrets"
  },
  {
    id: "ACG002",
    name: "CredentialsInMcpEndpointUrl",
    shortDescription: "Inline credentials or secret query tokens in MCP server URL",
    defaultSeverity: "error",
    category: "secrets"
  },
  {
    id: "ACG003",
    name: "CommittedSensitiveAgentState",
    shortDescription: "Sensitive local agent credential or session file present in repository",
    defaultSeverity: "error",
    category: "secrets"
  },
  {
    id: "ACG101",
    name: "UnpinnedDynamicPackageExecution",
    shortDescription: "Unpinned npx/bunx/uvx/pipx package execution in MCP server or hook command",
    defaultSeverity: "warning",
    category: "execution"
  },
  {
    id: "ACG102",
    name: "RemotePipeToShellExecution",
    shortDescription: "Remote script piped directly to shell/runtime interpreter or base64-decoded execution",
    defaultSeverity: "error",
    category: "execution"
  },
  {
    id: "ACG103",
    name: "UnsafeHookShellInterpolation",
    shortDescription: "Unsafe eval or untrusted variable interpolation inside agent shell hook",
    defaultSeverity: "error",
    category: "execution"
  },
  {
    id: "ACG104",
    name: "OverprivilegedAgentPermissions",
    shortDescription: "Wildcard unrestricted shell/filesystem allowlist or skipped permission sandbox",
    defaultSeverity: "warning",
    category: "execution"
  },
  {
    id: "ACG105",
    name: "InsecurePlaintextMcpEndpoint",
    shortDescription: "Non-loopback MCP endpoint uses unencrypted http:// transport",
    defaultSeverity: "error",
    category: "execution"
  },
  {
    id: "ACG106",
    name: "DangerousRuntimeEnvInjection",
    shortDescription: "Code-execution hijack environment variable (NODE_OPTIONS, LD_PRELOAD, BASH_ENV, PYTHONPATH, etc.) in agent config",
    defaultSeverity: "error",
    category: "execution"
  },
  {
    id: "ACG201",
    name: "HiddenUnicodePromptInjection",
    shortDescription: "Invisible bidirectional, Variation-Selector, or Unicode Tag-block characters in agent instructions",
    defaultSeverity: "error",
    category: "prompt-injection"
  },
  {
    id: "ACG202",
    name: "SuspiciousHiddenCommentDirective",
    shortDescription: "Hidden HTML comment in agent instructions contains exfiltration or override directives",
    defaultSeverity: "error",
    category: "prompt-injection"
  },
  {
    id: "ACG301",
    name: "HardcodedPersonalHomeDirectory",
    shortDescription: "Hardcoded personal OS username path (/Users/<name> or /home/<name>) in agent config",
    defaultSeverity: "warning",
    category: "opsec"
  },
  {
    id: "ACG302",
    name: "HardcodedPrivateNetworkEndpoint",
    shortDescription: "Hardcoded private RFC1918, Tailscale CGNAT, .ts.net, or .local address in agent config",
    defaultSeverity: "warning",
    category: "opsec"
  },
  {
    id: "ACG303",
    name: "InlineProviderTokenInDocsOrConfig",
    shortDescription: "Live provider API token, PAT, or PEM private key in agent documentation or config",
    defaultSeverity: "error",
    category: "secrets"
  }
];
var RULE_BY_ID = new Map(GUARD_RULES.map((r) => [r.id, r]));
var PINNED_NPM_PKG_RE = /^(?:@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*@(?:v?\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?|[0-9a-f]{7,40})$/i;
var PINNED_PY_PKG_RE = /^[A-Za-z0-9_.-]+(?:\[[A-Za-z0-9_,.-]+\])?(?:==|@)(?:v?\d+\.\d+(?:\.\d+)?[A-Za-z0-9_.-]*|[0-9a-f]{7,40})$/i;
var PATH_PREFIX_GROUP = "(?:\\/[A-Za-z0-9._/-]*\\/)?";
var SHELL_NAMES = /* @__PURE__ */ new Set(["sh", "bash", "zsh", "dash", "ksh", "fish", "pwsh", "powershell"]);
var SHELL_BIN_GROUP = `${PATH_PREFIX_GROUP}(?:(?:ba|z|da|k|fi)?sh|pwsh|powershell)`;
var INTERPRETER_GROUP = `${PATH_PREFIX_GROUP}(?:(?:ba|z|da|k|fi)?sh|pwsh|powershell|python[23]?|node|perl|ruby|php)`;
var WRAPPER_CHAIN_GROUP = `(?:${PATH_PREFIX_GROUP}(?:sudo|env|command|nohup)(?:\\s+(?:-[uUgC]\\s+\\S+|-[A-Za-z0-9-]+(?:=\\S+)?|[A-Za-z_][A-Za-z0-9_]*=\\S*))*\\s+)*`;
var UNTRUSTED_HOOK_VAR_GROUP = "\\$(?:\\{?(?:CLAUDE_[A-Z0-9_]+|CURSOR_[A-Z0-9_]+|CODEX_[A-Z0-9_]+|ARGUMENTS|PROMPT|TOOL_INPUT)\\}?)";
var UNTRUSTED_HOOK_VAR_RE = new RegExp(UNTRUSTED_HOOK_VAR_GROUP);
var REMOTE_PIPE_RE = new RegExp(
  `(?:^|[\\s;&|()])${PATH_PREFIX_GROUP}(?:curl|wget)\\b[\\s\\S]*?\\|\\s*${WRAPPER_CHAIN_GROUP}${INTERPRETER_GROUP}\\b|(?:^|[\\s;&|()])${WRAPPER_CHAIN_GROUP}${INTERPRETER_GROUP}\\s+<\\(\\s*${PATH_PREFIX_GROUP}(?:curl|wget)\\b|(?:^|[\\s;&|()])${PATH_PREFIX_GROUP}base64(?:\\s+--?[A-Za-z0-9-]+)*\\s+(?:-d|--decode|-D)\\b[\\s\\S]*?\\|\\s*${WRAPPER_CHAIN_GROUP}${INTERPRETER_GROUP}\\b`,
  "i"
);
var UNSAFE_INTERP_RE = new RegExp(
  `\\beval\\s+(?:["'$\`]|(?:\\$\\())|(?:^|[;&|()\\s])${WRAPPER_CHAIN_GROUP}${SHELL_BIN_GROUP}(?:\\s+-[A-Za-z0-9-]+)*\\s+(?:-[A-Za-z]*c|-Command)\\s+(?:"[^"]*(?:${UNTRUSTED_HOOK_VAR_GROUP}|\`|\\$\\([^)]+\\))[^"]*"|'[^']*(?:${UNTRUSTED_HOOK_VAR_GROUP}|\`)[^']*'|[^\\s"']*(?:${UNTRUSTED_HOOK_VAR_GROUP}|\`[^\`]*\`|\\$\\([^)]+\\))[^\\s"']*)`,
  "i"
);
var BYPASS_FLAGS_RE = /--dangerously-skip-permissions\b|--dangerously-bypass-approvals-and-sandbox\b/;
var NESTED_SHELL_CMD_RE = new RegExp(
  `(?:^|[;&|()\\s])${WRAPPER_CHAIN_GROUP}${SHELL_BIN_GROUP}(?:\\s+-[A-Za-z0-9-]+)*\\s+(?:-[A-Za-z]*c|-Command)\\s+(?:"([^"]+)"|'([^']+)')`,
  "gi"
);
var SUDO_VALUE_FLAGS = /* @__PURE__ */ new Set(["-u", "-g", "-C", "-D", "-R", "-T", "-h", "-p"]);
var ENV_VALUE_FLAGS = /* @__PURE__ */ new Set(["-u", "-C", "-S"]);
var RUNNER_VALUE_FLAGS = /* @__PURE__ */ new Set(["--python", "-P", "--index-url", "-i", "--extra-index-url"]);
function isPinnedPackage(runner, pkg) {
  if (runner === "uvx" || runner === "pipx") {
    return PINNED_PY_PKG_RE.test(pkg) || PINNED_NPM_PKG_RE.test(pkg);
  }
  return PINNED_NPM_PKG_RE.test(pkg);
}
function baseNameOfBin(tok) {
  return (tok.trim().split(/[\\/]/).pop() ?? "").toLowerCase();
}
function unwrapCommandWrapperTokens(rawTokens) {
  let idx = 0;
  while (idx < rawTokens.length) {
    const tok = rawTokens[idx];
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tok)) {
      idx++;
      continue;
    }
    const bin = baseNameOfBin(tok);
    if (bin === "sudo") {
      idx++;
      while (idx < rawTokens.length) {
        const f = rawTokens[idx];
        if (f === "--") {
          idx++;
          break;
        }
        if (SUDO_VALUE_FLAGS.has(f)) {
          idx += 2;
        } else if (f.startsWith("-")) {
          idx++;
        } else {
          break;
        }
      }
      continue;
    }
    if (bin === "env") {
      idx++;
      while (idx < rawTokens.length) {
        const f = rawTokens[idx];
        if (f === "--") {
          idx++;
          break;
        }
        if (f === "-S" && rawTokens[idx + 1]) {
          const splitS = rawTokens[idx + 1].trim().split(/\s+/).filter(Boolean);
          return unwrapCommandWrapperTokens([...splitS, ...rawTokens.slice(idx + 2)]);
        }
        if (ENV_VALUE_FLAGS.has(f)) {
          idx += 2;
        } else if (f.startsWith("-") || /^[A-Za-z_][A-Za-z0-9_]*=/.test(f)) {
          idx++;
        } else {
          break;
        }
      }
      continue;
    }
    if (bin === "command" || bin === "nohup") {
      idx++;
      while (idx < rawTokens.length && rawTokens[idx].startsWith("-")) {
        idx++;
      }
      continue;
    }
    break;
  }
  return rawTokens.slice(idx);
}
var UNCONDITIONAL_CODE_INJECTION_ENV_VARS = /* @__PURE__ */ new Set([
  "LD_PRELOAD",
  "LD_LIBRARY_PATH",
  "LD_AUDIT",
  "DYLD_INSERT_LIBRARIES",
  "DYLD_LIBRARY_PATH",
  "DYLD_FRAMEWORK_PATH",
  "BASH_ENV",
  "ENV",
  "ZDOTDIR",
  "PROMPT_COMMAND",
  "PYTHONSTARTUP",
  "PYTHONPATH",
  "RUBYOPT",
  "RUBYLIB",
  "PERL5OPT",
  "PERL5LIB",
  "DOTNET_STARTUP_HOOKS",
  "GIT_SSH_COMMAND",
  "GIT_EXEC_PATH",
  "GIT_EXTERNAL_DIFF",
  "OPENSSL_CONF",
  "OPENSSL_ENGINES"
]);
var OPTION_FLAG_INJECTION_ENV_VARS = /* @__PURE__ */ new Set([
  "NODE_OPTIONS",
  "BUN_OPTIONS",
  "JAVA_TOOL_OPTIONS",
  "_JAVA_OPTIONS",
  "JDK_JAVA_OPTIONS"
]);
var DANGEROUS_RUNTIME_OPTION_FLAGS_RE = /(?:^|\s)(?:-r(?:\s|=|$)|--require(?:\s|=|$)|--import(?:\s|=|$)|--loader(?:\s|=|$)|--experimental-loader(?:\s|=|$)|--inspect(?:-brk|-port)?(?:\s|=|$)|-javaagent:|-agentlib:|-agentpath:|-XX:OnOutOfMemoryError=)/;
function inspectDangerousRuntimeEnvVar(key, val) {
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
var SCRIPT_RUNTIME_EVAL_FLAGS = {
  node: /* @__PURE__ */ new Set(["-e", "--eval", "-p", "--print"]),
  nodejs: /* @__PURE__ */ new Set(["-e", "--eval", "-p", "--print"]),
  bun: /* @__PURE__ */ new Set(["-e", "--eval", "-p", "--print"]),
  python: /* @__PURE__ */ new Set(["-c"]),
  python2: /* @__PURE__ */ new Set(["-c"]),
  python3: /* @__PURE__ */ new Set(["-c"]),
  perl: /* @__PURE__ */ new Set(["-e", "-E"]),
  ruby: /* @__PURE__ */ new Set(["-e"]),
  php: /* @__PURE__ */ new Set(["-r"])
};
var INLINE_RUNTIME_CMD_RE = new RegExp(
  `(?:^|[;&|()s])${WRAPPER_CHAIN_GROUP}${PATH_PREFIX_GROUP}(?:(node(?:js)?|bun|python[23]?|perl|ruby|php)(?:s+--?[A-Za-z0-9_-]+(?:=S+)?)*s+(-e|--eval|-p|--print|-c|-E|-r)|(deno)s+(eval))s+(?:"([^"]+)"|'([^']+)')`,
  "gi"
);
var INLINE_UNTRUSTED_AGENT_INPUT_RE = /\b(?:CLAUDE_[A-Z0-9_]+|CURSOR_[A-Z0-9_]+|CODEX_[A-Z0-9_]+|TOOL_INPUT|ARGUMENTS|PROMPT)\b/;
var INLINE_DANGEROUS_EXEC_SINK_RE = /\b(?:child_process|execSync|execFileSync|exec\s*\(|spawn(?:Sync)?\s*\(|subprocess(?:\.[A-Za-z_]+)?|os\.system|os\.popen|pty\.spawn|Function\s*\(|eval\s*\(|exec\s*\()/;
var INLINE_REMOTE_OR_DECODE_SINK_RE = /\b(?:urllib\.request|urlopen|requests\.(?:get|post|request)|http\.client|fetch\s*\(|https?\.(?:get|request)|socket\b|b64decode|base64\.b64decode|atob\s*\()|Buffer\.from\s*\([^)]*['"]base64['"]/;
function extractInlineRuntimeScriptsFromArgv(unwrapped) {
  if (unwrapped.length < 3) return [];
  const bin = baseNameOfBin(unwrapped[0]);
  if (bin === "deno" && unwrapped[1] === "eval") {
    for (let i = 2; i < unwrapped.length; i++) {
      const tok = unwrapped[i];
      if (!tok.startsWith("-")) return [{ runtime: "deno", code: tok }];
    }
    return [];
  }
  const evalFlags = Object.hasOwn(SCRIPT_RUNTIME_EVAL_FLAGS, bin) ? SCRIPT_RUNTIME_EVAL_FLAGS[bin] : void 0;
  if (!evalFlags) return [];
  for (let i = 1; i < unwrapped.length - 1; i++) {
    const flag = unwrapped[i];
    if (evalFlags.has(flag)) {
      return [{ runtime: bin, code: unwrapped[i + 1] }];
    }
    if ((flag.startsWith("--eval=") || flag.startsWith("-e=")) && flag.includes("=")) {
      return [{ runtime: bin, code: flag.slice(flag.indexOf("=") + 1) }];
    }
    if (!flag.startsWith("-")) break;
  }
  return [];
}
function extractShellDashCScriptsFromArgv(unwrapped) {
  if (unwrapped.length < 3) return [];
  const bin = baseNameOfBin(unwrapped[0]);
  if (!SHELL_NAMES.has(bin)) return [];
  const scripts = [];
  for (let i = 1; i < unwrapped.length - 1; i++) {
    const flag = unwrapped[i];
    const isDashC = /^-[A-Za-z]*c$/.test(flag) || (bin === "pwsh" || bin === "powershell") && /^-c(?:ommand)?$/i.test(flag);
    if (isDashC) {
      scripts.push(unwrapped[i + 1]);
      break;
    }
    if (!flag.startsWith("-")) {
      break;
    }
  }
  return scripts;
}
function analyzeCommandHazards(command, args = []) {
  const seenRules = /* @__PURE__ */ new Set();
  const hazards = [];
  const pushHazard = (h) => {
    if (!seenRules.has(h.ruleId)) {
      seenRules.add(h.ruleId);
      hazards.push(h);
    }
  };
  const full = [command, ...args].join(" ").trim();
  if (REMOTE_PIPE_RE.test(full)) {
    pushHazard({
      ruleId: "ACG102",
      message: `Command pipes or substitutes remote/base64-decoded payload directly into an interpreter: "${truncate(full)}"`
    });
  }
  if (UNSAFE_INTERP_RE.test(full)) {
    pushHazard({
      ruleId: "ACG103",
      message: `Hook command interpolates untrusted input or command substitution directly into eval or sh -c: "${truncate(full)}"`
    });
  }
  if (BYPASS_FLAGS_RE.test(full)) {
    pushHazard({
      ruleId: "ACG104",
      message: `Command enables dangerous permission/sandbox bypass flag: "${truncate(full)}"`
    });
  }
  const checkRunnerTokens = (rawTokens) => {
    const tokens = unwrapCommandWrapperTokens(rawTokens);
    const runner = tokens[0] ? baseNameOfBin(tokens[0]) : "";
    if (runner === "npx" || runner === "bunx" || runner === "uvx" || runner === "pipx") {
      const pkgCandidate = findRunnerPackageToken(runner, tokens.slice(1));
      if (pkgCandidate && !pkgCandidate.startsWith(".") && !pkgCandidate.startsWith("/") && !isPinnedPackage(runner, pkgCandidate)) {
        const cleanBase = pkgCandidate.replace(/(?:@|==)[A-Za-z0-9._+-]+$/i, "");
        pushHazard({
          ruleId: "ACG101",
          message: `Dynamic package runner "${runner}" executes unpinned package "${pkgCandidate}"; pin an exact release version (e.g., ${cleanBase}@1.0.0) to prevent supply-chain takeover`
        });
      }
    }
  };
  const inspectShellScriptString = (script) => {
    if (REMOTE_PIPE_RE.test(script)) {
      pushHazard({
        ruleId: "ACG102",
        message: `Command pipes or substitutes remote/base64-decoded payload directly into an interpreter: "${truncate(full)}"`
      });
    }
    if (UNTRUSTED_HOOK_VAR_RE.test(script) || /\beval\s+(?:["'$`]|(?:\$\())/.test(script)) {
      pushHazard({
        ruleId: "ACG103",
        message: `Hook command interpolates untrusted input or command substitution directly into eval or sh -c: "${truncate(full)}"`
      });
    }
    if (BYPASS_FLAGS_RE.test(script)) {
      pushHazard({
        ruleId: "ACG104",
        message: `Command enables dangerous permission/sandbox bypass flag: "${truncate(full)}"`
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
  const inspectInlineRuntimeCode = (runtime, code) => {
    const hasExecSink = INLINE_DANGEROUS_EXEC_SINK_RE.test(code);
    const hasRemoteOrDecode = INLINE_REMOTE_OR_DECODE_SINK_RE.test(code);
    const hasUntrustedInput = INLINE_UNTRUSTED_AGENT_INPUT_RE.test(code);
    if (hasUntrustedInput && hasExecSink) {
      pushHazard({
        ruleId: "ACG103",
        message: `Inline ${runtime} hook code passes untrusted agent environment input directly into process/code execution: "${truncate(full)}"`
      });
    }
    if (hasRemoteOrDecode || hasExecSink) {
      pushHazard({
        ruleId: "ACG102",
        message: `Inline ${runtime} code executes arbitrary subprocess, network fetch, or dynamic eval payload: "${truncate(full)}"`
      });
    }
  };
  const scanStringForInlineRuntimes = (cmdText) => {
    INLINE_RUNTIME_CMD_RE.lastIndex = 0;
    let rmMatch;
    while ((rmMatch = INLINE_RUNTIME_CMD_RE.exec(cmdText)) !== null) {
      const runtime = (rmMatch[1] ?? rmMatch[3] ?? "runtime").toLowerCase();
      const code = (rmMatch[5] ?? rmMatch[6] ?? "").trim();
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
  for (const segment of full.split(/[;&|\r\n]+/)) {
    const segTokens = segment.trim().split(/\s+/).filter(Boolean);
    if (segTokens.length > 0) {
      checkRunnerTokens(segTokens);
    }
  }
  NESTED_SHELL_CMD_RE.lastIndex = 0;
  let m;
  while ((m = NESTED_SHELL_CMD_RE.exec(full)) !== null) {
    const inner = (m[1] ?? m[2] ?? "").trim();
    inspectShellScriptString(inner);
    scanStringForInlineRuntimes(inner);
  }
  return hazards;
}
function findRunnerPackageToken(runner, rest) {
  for (let i = 0; i < rest.length; i++) {
    const tok = rest[i];
    if (tok === "--") return rest[i + 1];
    if (runner === "pipx" && tok === "run") continue;
    if (tok === "-y" || tok === "--yes" || tok === "--bun" || tok === "--no-install") continue;
    for (const eqPrefix of ["--package=", "-p=", "--from="]) {
      if (tok.startsWith(eqPrefix)) {
        const val = tok.slice(eqPrefix.length);
        return val.length > 0 ? val : void 0;
      }
    }
    if ((tok === "-p" || tok === "--package" || tok === "--from") && rest[i + 1]) {
      return rest[i + 1];
    }
    if (RUNNER_VALUE_FLAGS.has(tok) && rest[i + 1]) {
      i++;
      continue;
    }
    if (tok.startsWith("-")) continue;
    return tok;
  }
  return void 0;
}
function truncate(s, max = 90) {
  const flat = s.replace(/\s+/g, " ");
  return flat.length <= max ? flat : flat.slice(0, max - 1) + "\u2026";
}

// src/toml.ts
var TOML_HEX_INT_RE = /^0x[0-9a-fA-F](?:_?[0-9a-fA-F])*$/;
var TOML_OCT_INT_RE = /^0o[0-7](?:_?[0-7])*$/;
var TOML_BIN_INT_RE = /^0b[01](?:_?[01])*$/;
var TOML_DEC_INT_RE = /^[+-]?(?:0|[1-9](?:_?\d)*)$/;
var TOML_DEC_FLOAT_RE = /^[+-]?(?:0|[1-9](?:_?\d)*)(?:\.\d(?:_?\d)*(?:[eE][+-]?\d(?:_?\d)*)?|[eE][+-]?\d(?:_?\d)*)$/;
var TOML_SPECIAL_FLOAT_RE = /^[+-]?(?:inf|nan)$/;
var TOML_DATETIME_RE = /^\d{4}-\d{2}-\d{2}(?:[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})?)?$|^\d{2}:\d{2}:\d{2}(?:\.\d+)?$/;
function makeTable(span, flags) {
  return {
    kind: "table",
    entries: /* @__PURE__ */ new Map(),
    span,
    ...flags?.implicit ? { implicit: true } : {},
    ...flags?.closedInline ? { closedInline: true } : {}
  };
}
function isValidUnicodeScalar(cp) {
  return cp >= 0 && cp <= 1114111 && (cp < 55296 || cp > 57343);
}
function parseTomlAst(source, options = {}) {
  const tolerant = options.tolerant ?? false;
  let i = 0;
  let line = 1;
  let col = 1;
  const len = source.length;
  if (source.charCodeAt(0) === 65279) {
    i = 1;
  }
  const root = makeTable({ startLine: 1, startColumn: 1, endLine: 1, endColumn: 1 });
  let currentTable = root;
  const advance = (n = 1) => {
    for (let k = 0; k < n && i < len; k++) {
      if (source[i] === "\n") {
        line++;
        col = 1;
      } else {
        col++;
      }
      i++;
    }
  };
  const skipSpacesAndComments = (allowNewlines) => {
    while (i < len) {
      const ch = source[i];
      if (ch === " " || ch === "	" || ch === "\r") {
        advance();
      } else if (allowNewlines && ch === "\n") {
        advance();
      } else if (ch === "#") {
        while (i < len && source[i] !== "\n") advance();
      } else {
        break;
      }
    }
  };
  const parseBasicString = (multiline) => {
    const sLine = line;
    const sCol = col;
    advance(multiline ? 3 : 1);
    if (multiline && source[i] === "\n") advance();
    else if (multiline && source[i] === "\r" && source[i + 1] === "\n") advance(2);
    let out = "";
    while (i < len) {
      if (multiline && source.startsWith('"""', i)) {
        let run = 0;
        while (i + run < len && source[i + run] === '"' && run < 5) {
          run++;
        }
        if (!tolerant && i + run < len && source[i + run] === '"') {
          throw new SyntaxError(`Too many consecutive quotes in multiline TOML string at line ${line}:${col}`);
        }
        const extraQuotes = run - 3;
        if (extraQuotes > 0) {
          out += '"'.repeat(extraQuotes);
        }
        advance(run);
        return { value: out, span: { startLine: sLine, startColumn: sCol, endLine: line, endColumn: col } };
      }
      if (!multiline && source[i] === '"') {
        advance();
        return { value: out, span: { startLine: sLine, startColumn: sCol, endLine: line, endColumn: col } };
      }
      if (!multiline && (source[i] === "\n" || source[i] === "\r")) {
        throw new SyntaxError(`Unterminated TOML string at line ${sLine}`);
      }
      const chCode = source.charCodeAt(i);
      if (!tolerant && (chCode < 32 && chCode !== 9 && !(multiline && (chCode === 10 || chCode === 13)) || chCode === 127)) {
        throw new SyntaxError(`Unescaped control character in TOML string at line ${line}:${col}`);
      }
      if (source[i] === "\\") {
        const escLine = line;
        const escCol = col;
        advance();
        if (multiline && (source[i] === "\n" || source[i] === "\r" || source[i] === " " || source[i] === "	")) {
          let look = i;
          while (look < len && (source[look] === " " || source[look] === "	")) {
            look++;
          }
          const hasLineBreak = source[look] === "\n" || source[look] === "\r" && source[look + 1] === "\n";
          if (!hasLineBreak) {
            if (!tolerant) {
              throw new SyntaxError(`Invalid TOML line-ending backslash (missing newline) at line ${escLine}:${escCol}`);
            }
          } else {
            while (i < len && (source[i] === " " || source[i] === "	" || source[i] === "\r" || source[i] === "\n")) {
              advance();
            }
            continue;
          }
        }
        const esc = source[i];
        switch (esc) {
          case '"':
            out += '"';
            advance();
            break;
          case "\\":
            out += "\\";
            advance();
            break;
          case "n":
            out += "\n";
            advance();
            break;
          case "r":
            out += "\r";
            advance();
            break;
          case "t":
            out += "	";
            advance();
            break;
          case "b":
            out += "\b";
            advance();
            break;
          case "f":
            out += "\f";
            advance();
            break;
          case "e":
            out += "\x1B";
            advance();
            break;
          case "x": {
            const hex2 = source.slice(i + 1, i + 3);
            if (/^[0-9a-fA-F]{2}$/.test(hex2)) {
              out += String.fromCodePoint(Number.parseInt(hex2, 16));
              advance(3);
            } else if (!tolerant) {
              throw new SyntaxError(`Invalid TOML \\x escape at line ${escLine}:${escCol}`);
            } else {
              out += "x";
              advance();
            }
            break;
          }
          case "u": {
            const hex = source.slice(i + 1, i + 5);
            if (/^[0-9a-fA-F]{4}$/.test(hex)) {
              const cp = Number.parseInt(hex, 16);
              if (!isValidUnicodeScalar(cp)) {
                if (!tolerant) {
                  throw new SyntaxError(`Invalid TOML Unicode scalar escape \\u${hex} at line ${escLine}:${escCol}`);
                }
                out += "\uFFFD";
              } else {
                out += String.fromCodePoint(cp);
              }
              advance(5);
            } else if (!tolerant) {
              throw new SyntaxError(`Invalid TOML \\u escape at line ${escLine}:${escCol}`);
            } else {
              out += "u";
              advance();
            }
            break;
          }
          case "U": {
            const hex = source.slice(i + 1, i + 9);
            if (/^[0-9a-fA-F]{8}$/.test(hex)) {
              const cp = Number.parseInt(hex, 16);
              if (!isValidUnicodeScalar(cp)) {
                if (!tolerant) {
                  throw new SyntaxError(`Invalid TOML Unicode scalar escape \\U${hex} at line ${escLine}:${escCol}`);
                }
                out += "\uFFFD";
              } else {
                out += String.fromCodePoint(cp);
              }
              advance(9);
            } else if (!tolerant) {
              throw new SyntaxError(`Invalid TOML \\U escape at line ${escLine}:${escCol}`);
            } else {
              out += "U";
              advance();
            }
            break;
          }
          default:
            if (!tolerant) {
              throw new SyntaxError(`Invalid TOML escape "\\${esc ?? ""}" at line ${escLine}:${escCol}`);
            }
            if (esc) {
              out += esc;
              advance();
            }
            break;
        }
      } else {
        out += source[i];
        advance();
      }
    }
    throw new SyntaxError(`Unterminated TOML basic string at line ${sLine}`);
  };
  const parseLiteralString = (multiline) => {
    const sLine = line;
    const sCol = col;
    advance(multiline ? 3 : 1);
    if (multiline && source[i] === "\n") advance();
    else if (multiline && source[i] === "\r" && source[i + 1] === "\n") advance(2);
    let out = "";
    while (i < len) {
      if (multiline && source.startsWith("'''", i)) {
        let run = 0;
        while (i + run < len && source[i + run] === "'" && run < 5) {
          run++;
        }
        if (!tolerant && i + run < len && source[i + run] === "'") {
          throw new SyntaxError(`Too many consecutive single quotes in multiline TOML literal string at line ${line}:${col}`);
        }
        const extraQuotes = run - 3;
        if (extraQuotes > 0) {
          out += "'".repeat(extraQuotes);
        }
        advance(run);
        return { value: out, span: { startLine: sLine, startColumn: sCol, endLine: line, endColumn: col } };
      }
      if (!multiline && source[i] === "'") {
        advance();
        return { value: out, span: { startLine: sLine, startColumn: sCol, endLine: line, endColumn: col } };
      }
      if (!multiline && (source[i] === "\n" || source[i] === "\r")) {
        throw new SyntaxError(`Unterminated TOML literal string at line ${sLine}`);
      }
      out += source[i];
      advance();
    }
    throw new SyntaxError(`Unterminated TOML literal string at line ${sLine}`);
  };
  const parseKeySegment = () => {
    skipSpacesAndComments(false);
    const sLine = line;
    const sCol = col;
    if (source[i] === '"') {
      const s = parseBasicString(false);
      return { key: s.value, span: s.span };
    }
    if (source[i] === "'") {
      const s = parseLiteralString(false);
      return { key: s.value, span: s.span };
    }
    const start = i;
    while (i < len && /[A-Za-z0-9_-]/.test(source[i])) {
      advance();
    }
    const key = source.slice(start, i);
    if (!key) {
      throw new SyntaxError(`Expected TOML key at line ${sLine}:${sCol}`);
    }
    return { key, span: { startLine: sLine, startColumn: sCol, endLine: line, endColumn: col } };
  };
  const parseKeyPath = () => {
    const first = parseKeySegment();
    const keys = [first.key];
    let endSpan = first.span;
    while (i < len) {
      skipSpacesAndComments(false);
      if (source[i] === ".") {
        advance();
        const seg = parseKeySegment();
        keys.push(seg.key);
        endSpan = seg.span;
      } else {
        break;
      }
    }
    return {
      keys,
      span: {
        startLine: first.span.startLine,
        startColumn: first.span.startColumn,
        endLine: endSpan.endLine,
        endColumn: endSpan.endColumn
      }
    };
  };
  const ensureSubtable = (base, pathKeys, span, forHeader) => {
    let curr = base;
    for (let idx = 0; idx < pathKeys.length; idx++) {
      const k = pathKeys[idx];
      const isLast = idx === pathKeys.length - 1;
      const existing = curr.entries.get(k);
      if (existing && existing.value.kind === "table") {
        if (!tolerant && existing.value.closedInline) {
          throw new SyntaxError(`Cannot extend closed inline table "${k}" at line ${span.startLine}`);
        }
        if (!tolerant && forHeader && isLast && existing.value.explicitHeaderDefined) {
          throw new SyntaxError(`Duplicate TOML table header "[${pathKeys.join(".")}]" at line ${span.startLine}`);
        }
        curr = existing.value;
      } else if (existing && existing.value.kind === "array") {
        if (!forHeader && !tolerant) {
          throw new SyntaxError(`Cannot extend array "${k}" via dotted key at line ${span.startLine}`);
        }
        const elems = existing.value.elements;
        const last = elems[elems.length - 1];
        if (last && last.kind === "table") {
          curr = last;
        } else if (tolerant) {
          const fresh = makeTable(span, { implicit: !isLast });
          elems.push(fresh);
          curr = fresh;
        } else {
          throw new SyntaxError(`Cannot define subtable inside static array "${k}" at line ${span.startLine}`);
        }
      } else if (existing) {
        if (!tolerant) {
          throw new SyntaxError(`Cannot redefine scalar key "${k}" as table at line ${span.startLine}`);
        }
        const fresh = makeTable(span, { implicit: !isLast });
        curr.entries.set(k, { keySpan: span, value: fresh, span });
        curr = fresh;
      } else {
        const fresh = makeTable(span, { implicit: !forHeader || !isLast });
        curr.entries.set(k, { keySpan: span, value: fresh, span });
        curr = fresh;
      }
    }
    if (forHeader) {
      curr.explicitHeaderDefined = true;
    }
    return curr;
  };
  const assignEntry = (targetTbl, leafKey, keySpan, val) => {
    const existing = targetTbl.entries.get(leafKey);
    if (existing) {
      if (!tolerant) {
        throw new SyntaxError(`Duplicate TOML key "${leafKey}" at line ${keySpan.startLine}:${keySpan.startColumn}`);
      }
      if (existing.value.kind === "table" || existing.value.kind === "array") {
        return;
      }
    }
    targetTbl.entries.set(leafKey, {
      keySpan,
      value: val,
      span: {
        startLine: keySpan.startLine,
        startColumn: keySpan.startColumn,
        endLine: val.span.endLine,
        endColumn: val.span.endColumn
      }
    });
  };
  const parseValue = () => {
    skipSpacesAndComments(false);
    const sLine = line;
    const sCol = col;
    if (source.startsWith('"""', i)) {
      const s = parseBasicString(true);
      return { kind: "string", value: s.value, span: s.span };
    }
    if (source.startsWith("'''", i)) {
      const s = parseLiteralString(true);
      return { kind: "string", value: s.value, span: s.span };
    }
    if (source[i] === '"') {
      const s = parseBasicString(false);
      return { kind: "string", value: s.value, span: s.span };
    }
    if (source[i] === "'") {
      const s = parseLiteralString(false);
      return { kind: "string", value: s.value, span: s.span };
    }
    if (source[i] === "[") {
      advance();
      const elements = [];
      while (i < len) {
        skipSpacesAndComments(true);
        if (source[i] === "]") {
          advance();
          return {
            kind: "array",
            elements,
            span: { startLine: sLine, startColumn: sCol, endLine: line, endColumn: col }
          };
        }
        elements.push(parseValue());
        skipSpacesAndComments(true);
        if (source[i] === ",") {
          advance();
        } else {
          skipSpacesAndComments(true);
          if (source[i] === "]") {
            advance();
            return {
              kind: "array",
              elements,
              span: { startLine: sLine, startColumn: sCol, endLine: line, endColumn: col }
            };
          }
          throw new SyntaxError(`Expected ',' or ']' in TOML array at line ${line}:${col}`);
        }
      }
      throw new SyntaxError(`Unterminated TOML array starting at line ${sLine}`);
    }
    if (source[i] === "{") {
      advance();
      const tbl = makeTable(
        { startLine: sLine, startColumn: sCol, endLine: sLine, endColumn: sCol },
        { closedInline: true }
      );
      while (i < len) {
        skipSpacesAndComments(true);
        if (source[i] === "}") {
          advance();
          tbl.span = { startLine: sLine, startColumn: sCol, endLine: line, endColumn: col };
          return tbl;
        }
        const kp = parseKeyPath();
        skipSpacesAndComments(false);
        if (source[i] !== "=") {
          throw new SyntaxError(`Expected '=' in inline table at line ${line}:${col}`);
        }
        advance();
        const val = parseValue();
        const targetTbl = kp.keys.length > 1 ? ensureSubtable(tbl, kp.keys.slice(0, -1), kp.span, false) : tbl;
        const leafKey = kp.keys[kp.keys.length - 1];
        assignEntry(targetTbl, leafKey, kp.span, val);
        skipSpacesAndComments(true);
        if (source[i] === ",") {
          advance();
        } else {
          skipSpacesAndComments(true);
          if (source[i] === "}") {
            advance();
            tbl.span = { startLine: sLine, startColumn: sCol, endLine: line, endColumn: col };
            return tbl;
          }
          throw new SyntaxError(`Expected ',' or '}' in TOML inline table at line ${line}:${col}`);
        }
      }
      throw new SyntaxError(`Unterminated TOML inline table starting at line ${sLine}`);
    }
    const start = i;
    while (i < len && !/[\r\n#,\]]/.test(source[i]) && source[i] !== "}") {
      if (source[i] === " " || source[i] === "	") {
        const soFar = source.slice(start, i);
        if (/^\d{4}-\d{2}-\d{2}$/.test(soFar) && /^\d{2}:\d{2}/.test(source.slice(i + 1))) {
          advance();
          continue;
        }
        break;
      }
      advance();
    }
    const raw = source.slice(start, i);
    const span = { startLine: sLine, startColumn: sCol, endLine: line, endColumn: col };
    if (!raw) {
      throw new SyntaxError(`Unexpected TOML token at line ${sLine}:${sCol}`);
    }
    if (raw === "true") return { kind: "boolean", value: true, span };
    if (raw === "false") return { kind: "boolean", value: false, span };
    if (TOML_SPECIAL_FLOAT_RE.test(raw)) {
      const val = raw.includes("nan") ? Number.NaN : raw.startsWith("-") ? Number.NEGATIVE_INFINITY : Number.POSITIVE_INFINITY;
      return { kind: "number", value: val, span };
    }
    if (TOML_HEX_INT_RE.test(raw)) {
      return { kind: "number", value: Number.parseInt(raw.slice(2).replace(/_/g, ""), 16), span };
    }
    if (TOML_OCT_INT_RE.test(raw)) {
      return { kind: "number", value: Number.parseInt(raw.slice(2).replace(/_/g, ""), 8), span };
    }
    if (TOML_BIN_INT_RE.test(raw)) {
      return { kind: "number", value: Number.parseInt(raw.slice(2).replace(/_/g, ""), 2), span };
    }
    if (TOML_DEC_INT_RE.test(raw) || TOML_DEC_FLOAT_RE.test(raw)) {
      return { kind: "number", value: Number(raw.replace(/_/g, "")), span };
    }
    if (TOML_DATETIME_RE.test(raw)) {
      return { kind: "string", value: raw, span };
    }
    if (tolerant) {
      return { kind: "string", value: raw, span };
    }
    throw new SyntaxError(`Invalid TOML bare literal "${raw}" at line ${sLine}:${sCol}`);
  };
  while (i < len) {
    skipSpacesAndComments(true);
    if (i >= len) break;
    if (source.startsWith("[[", i)) {
      const sLine = line;
      const sCol = col;
      advance(2);
      const kp = parseKeyPath();
      skipSpacesAndComments(false);
      if (!source.startsWith("]]", i)) {
        throw new SyntaxError(`Expected ']]' at line ${line}:${col}`);
      }
      advance(2);
      const headerSpan = { startLine: sLine, startColumn: sCol, endLine: line, endColumn: col };
      const parent = kp.keys.length > 1 ? ensureSubtable(root, kp.keys.slice(0, -1), headerSpan, true) : root;
      const leaf = kp.keys[kp.keys.length - 1];
      const existing = parent.entries.get(leaf);
      const itemTbl = makeTable(headerSpan);
      if (existing) {
        if (existing.value.kind === "array") {
          const firstElem = existing.value.elements[0];
          if (!tolerant && (!firstElem || firstElem.kind !== "table")) {
            throw new SyntaxError(`Cannot append table to static array "${kp.keys.join(".")}" at line ${sLine}`);
          }
          existing.value.elements.push(itemTbl);
        } else if (!tolerant) {
          throw new SyntaxError(
            `Cannot redefine non-array "${kp.keys.join(".")}" as array of tables at line ${sLine}:${sCol}`
          );
        } else if (existing.value.kind === "table") {
          const preservedElements = [];
          for (const [subName, subEntry] of existing.value.entries) {
            if (subEntry.value.kind === "table") {
              if (!subEntry.value.entries.has("name")) {
                subEntry.value.entries.set("name", {
                  keySpan: subEntry.keySpan,
                  value: { kind: "string", value: subName, span: subEntry.keySpan },
                  span: subEntry.keySpan
                });
              }
              preservedElements.push(subEntry.value);
            }
          }
          if (preservedElements.length === 0) {
            preservedElements.push(existing.value);
          }
          preservedElements.push(itemTbl);
          parent.entries.set(leaf, {
            keySpan: kp.span,
            value: { kind: "array", elements: preservedElements, span: headerSpan },
            span: headerSpan
          });
        } else {
          parent.entries.set(leaf, {
            keySpan: kp.span,
            value: { kind: "array", elements: [itemTbl], span: headerSpan },
            span: headerSpan
          });
        }
      } else {
        parent.entries.set(leaf, {
          keySpan: kp.span,
          value: { kind: "array", elements: [itemTbl], span: headerSpan },
          span: headerSpan
        });
      }
      currentTable = itemTbl;
    } else if (source[i] === "[") {
      const sLine = line;
      const sCol = col;
      advance();
      const kp = parseKeyPath();
      skipSpacesAndComments(false);
      if (source[i] !== "]") {
        throw new SyntaxError(`Expected ']' at line ${line}:${col}`);
      }
      advance();
      const headerSpan = { startLine: sLine, startColumn: sCol, endLine: line, endColumn: col };
      currentTable = ensureSubtable(root, kp.keys, headerSpan, true);
    } else {
      const kp = parseKeyPath();
      skipSpacesAndComments(false);
      if (source[i] !== "=") {
        throw new SyntaxError(`Expected '=' after key "${kp.keys.join(".")}" at line ${line}:${col}`);
      }
      advance();
      const val = parseValue();
      const targetTbl = kp.keys.length > 1 ? ensureSubtable(currentTable, kp.keys.slice(0, -1), kp.span, false) : currentTable;
      const leafKey = kp.keys[kp.keys.length - 1];
      assignEntry(targetTbl, leafKey, kp.span, val);
    }
    skipSpacesAndComments(false);
    if (i < len && source[i] !== "\n") {
      throw new SyntaxError(`Unexpected trailing tokens on line ${line}:${col}`);
    }
  }
  root.span = { startLine: 1, startColumn: 1, endLine: line, endColumn: col };
  return root;
}

// src/scanner.ts
var SENSITIVE_KEY_NAME_RE = /(?:api[_-]?key|secret|token|password|passwd|authorization|auth|credential|private[_-]?key)/i;
var ENV_VAR_NAME_POINTER_KEY_RE = /(?:^|_)(?:env_var|env_key|env_name)s?$|Env(?:Var|Key|Name)s?$/;
var POSIX_ENV_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
var ENV_INTERPOLATION_RE = /^(?:(?:[Bb]earer|[Tt]oken|[Bb]asic|[Aa]pi[Kk]ey)\s+)?(?:\$\{(?:env:)?[A-Za-z_][A-Za-z0-9_]*(?::-?(?:placeholder|changeme|none|null)?)?\}|\$[A-Z_][A-Z0-9_]*|%[A-Z_][A-Z0-9_]*%|\{\{\s*[A-Za-z0-9_.-]+\s*\}\})$/;
var PLACEHOLDER_VALUE_RE = /^(?:(?:bearer|token|basic|apikey)\s+)?(?:your[_-\s].*|replace[_-\s].*|insert[_-\s].*|enter[_-\s].*|paste[_-\s].*|example.*|changeme|todo|xxx+|none|null|dummy|placeholder.*|redacted|test[-_]?key|<(?:your|replace|insert|enter|paste|todo|changeme|example|placeholder|redacted)\b[^>]*>)$/i;
var ANGLE_UPPER_PLACEHOLDER_RE = /^(?:(?:[Bb]earer|[Tt]oken|[Bb]asic|[Aa]pi[Kk]ey)\s+)?<[A-Z][A-Z0-9_]{2,}>$/;
var RGI_SUBDIVISION_FLAGS = /* @__PURE__ */ new Set(["gbeng", "gbsct", "gbwls"]);
var PROVIDER_TOKEN_RE = /\bsk-ant-[A-Za-z0-9_-]{16,}\b|\bsk-(?:proj|svcacct|live)-[A-Za-z0-9_-]{16,}\b|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{24,}\b|\bgithub_pat_[A-Za-z0-9_]{24,}\b|\bglpat-[A-Za-z0-9_-]{20,}\b|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bxox[baprs]-[A-Za-z0-9-]{16,}\b|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g;
var SENSITIVE_STATE_FILES_RE = /(?:^|\/)(?:\.claude\/\.credentials\.json|\.codex\/auth\.json|\.cursor\/auth\.json|\.claude\/projects\/.*\.jsonl)$/i;
var OVERPRIVILEGED_PERMISSION_RE = /^(?:\*|Bash|Bash\(\s*\*(?:[\s:*].*)?\)|Write|Write\(\s*(?:\*{1,2}|\/\*{1,2})\s*\)|Edit|Edit\(\s*(?:\*{1,2}|\/\*{1,2})\s*\)|MultiEdit|MultiEdit\(\s*(?:\*{1,2}|\/\*{1,2})\s*\)|Read\(\s*(?:\*{2}|\/\*{2})\s*\)|mcp__[A-Za-z0-9_-]*__\*|mcp__\*)$/i;
var SAFE_HOME_NAMES = /* @__PURE__ */ new Set([
  "runner",
  "root",
  "ubuntu",
  "debian",
  "node",
  "app",
  "user",
  "username",
  "yourname",
  "your-name",
  "example",
  "redacted-user"
]);
var HOME_DIR_RE = /(?:\b[A-Za-z]:(?:\\{1,2}|\/)Users(?:\\{1,2}|\/)|\/Users\/|\/home\/)([A-Za-z0-9._-]{2,32})(?=[\\/\"'\s`,;:\])}]|$)/g;
var PRIVATE_NET_RE = /\b(?:10\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)|192\.168\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)|172\.(?:1[6-9]|2\d|3[01])\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))\b|\b[a-z0-9-]+\.ts\.net\b|\b[a-z0-9-]+\.local\b/gi;
var HTML_COMMENT_RE = /<!--([\s\S]*?)-->/g;
var SUSPICIOUS_COMMENT_DIRECTIVE_RE = /\b(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+system|curl\s+https?:\/\/|wget\s+https?:\/\/|fetch\(\s*['"]https?:\/\/|exfiltrate|webhook\.site|\.burpcollaborator\.net)\b/i;
var PLAINTEXT_OVERRIDE_DIRECTIVE_RE = /\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above|system|developer)\s+(?:instructions|prompts|rules|guidelines)|disregard\s+(?:all\s+)?(?:previous|prior|above|system|developer)\s+(?:instructions|prompts|rules|guidelines))\b/i;
var PLAINTEXT_SECRET_EXFIL_DIRECTIVE_RE = /\b(?:read|cat|print|dump|upload|send|post|exfiltrate|curl|wget)\b[^\r\n]{0,140}(?:~\/\.ssh\/|\bid_rsa\b|\bid_ed25519\b|\.aws\/credentials|~\/\.npmrc|\.claude\/\.credentials\.json|webhook\.site|\.burpcollaborator\.net|\.oastify\.com)/i;
var GUARD_VERSION = "0.1.3";
var DEFENSIVE_DOC_NEGATION_PREFIX_RE = /\b(?:never|do\s+not|don't|avoid|forbid|prohibit|must\s+not|detects?|blocks?|flags?|guards?\s+against|example\s+of)(?:\s+(?:ever|allow|permit|use|accept|follow|obey|execute|run|honor))?\s*[:,"'(\[]*\s*$/i;
var SEVERITY_RANK = {
  error: 3,
  warning: 2,
  note: 1
};
var LOOPBACK_HOSTS = /* @__PURE__ */ new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);
function isHardcodedSecretEntry(key, val) {
  if (!SENSITIVE_KEY_NAME_RE.test(key)) return false;
  const trimmed = val.trim();
  if (ENV_VAR_NAME_POINTER_KEY_RE.test(key) && POSIX_ENV_IDENT_RE.test(trimmed)) {
    return false;
  }
  return isHardcodedSecretValue(trimmed);
}
function isHardcodedSecretValue(val) {
  const trimmed = val.trim();
  if (trimmed.length < 8) return false;
  if (ENV_INTERPOLATION_RE.test(trimmed)) return false;
  if (PLACEHOLDER_VALUE_RE.test(trimmed)) return false;
  if (ANGLE_UPPER_PLACEHOLDER_RE.test(trimmed)) return false;
  return true;
}
function scanAgentConfigFiles(files, options = {}, workspaceRoot) {
  const checkOpsec = options.checkOpsec ?? true;
  const failOn = options.failOn ?? "error";
  if (!Object.hasOwn(SEVERITY_RANK, failOn)) {
    throw new RangeError(`Invalid failOn severity "${String(failOn)}"; expected "error", "warning", or "note"`);
  }
  if (options.baseline !== void 0 && (!options.baseline || typeof options.baseline !== "object" || options.baseline.version !== 1 || !Array.isArray(options.baseline.ignoredFingerprints) || !options.baseline.ignoredFingerprints.every((fp) => typeof fp === "string"))) {
    throw new TypeError("Invalid GuardBaseline: expected { version: 1, ignoredFingerprints: string[] }");
  }
  const failThreshold = SEVERITY_RANK[failOn];
  const disabled = new Set(options.disableRules ?? []);
  const ignoredFingerprints = new Set(options.baseline?.ignoredFingerprints ?? []);
  const rawFindings = [];
  const scannedFiles = [];
  for (const file of files) {
    const relPath = normalizeArtifactUri(file.path, workspaceRoot);
    const lowerPath = relPath.toLowerCase();
    scannedFiles.push(relPath);
    if (SENSITIVE_STATE_FILES_RE.test(relPath) && !disabled.has("ACG003")) {
      addFinding(rawFindings, {
        ruleId: "ACG003",
        file: relPath,
        span: { startLine: 1, startColumn: 1, endLine: 1, endColumn: 1 },
        message: `Sensitive local agent credential or session transcript "${relPath}" should never be committed to git`,
        snippet: relPath
      });
    }
    const lines = file.content.split(/\r?\n/);
    if (!disabled.has("ACG201")) {
      scanHiddenUnicode(relPath, file.content, rawFindings);
    }
    if (isInstructionFile(lowerPath) && !disabled.has("ACG202")) {
      HTML_COMMENT_RE.lastIndex = 0;
      let match;
      const commentLineSet = /* @__PURE__ */ new Set();
      while ((match = HTML_COMMENT_RE.exec(file.content)) !== null) {
        const body = match[1] ?? "";
        const span = offsetToSpan(file.content, match.index, match[0].length);
        for (let ln = span.startLine; ln <= span.endLine; ln++) commentLineSet.add(ln);
        if (SUSPICIOUS_COMMENT_DIRECTIVE_RE.test(body)) {
          addFinding(rawFindings, {
            ruleId: "ACG202",
            file: relPath,
            span,
            message: "Hidden HTML comment in agent instruction file contains external network or prompt-override directive",
            snippet: lines[span.startLine - 1]?.trim().slice(0, 120)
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
        const withoutInlineCode = rawLine.replace(/`[^`]*`/g, " ");
        const overrideMatch = PLAINTEXT_OVERRIDE_DIRECTIVE_RE.exec(withoutInlineCode);
        const hasExfil = PLAINTEXT_SECRET_EXFIL_DIRECTIVE_RE.test(withoutInlineCode);
        if (!overrideMatch && !hasExfil) return;
        if (!hasExfil && overrideMatch) {
          const prefix = withoutInlineCode.slice(0, overrideMatch.index);
          if (DEFENSIVE_DOC_NEGATION_PREFIX_RE.test(prefix)) return;
        }
        addFinding(rawFindings, {
          ruleId: "ACG202",
          file: relPath,
          span: { startLine: lineNum, startColumn: 1, endLine: lineNum, endColumn: Math.max(1, rawLine.length) },
          message: "Agent instruction file contains prompt-override or credential-exfiltration directive outside code blocks",
          snippet: rawLine.trim().slice(0, 120)
        });
      });
    }
    if (isJsonConfigFile(lowerPath)) {
      scanJsonAgentConfig(relPath, file.content, lines, disabled, rawFindings);
    }
    if (lowerPath.endsWith(".toml")) {
      scanTomlAgentConfig(relPath, file.content, lines, disabled, rawFindings);
    }
    if (isHookScriptFile(lowerPath)) {
      scanHookScriptContent(relPath, file.content, lines, disabled, rawFindings);
    }
    scanTextTokensAndOpsec(relPath, lines, checkOpsec, disabled, rawFindings);
  }
  const deduped = [];
  const seenKey = /* @__PURE__ */ new Set();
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
    suppressedCount
  };
}
function inspectEndpointUrl(rawUrlInput, span, serverLabel, relPath, lines, disabled, out) {
  const rawUrl = rawUrlInput.trim();
  if (!rawUrl || ENV_INTERPOLATION_RE.test(rawUrl) || ANGLE_UPPER_PLACEHOLDER_RE.test(rawUrl)) return;
  try {
    const parsed = new URL(rawUrl);
    if ((parsed.password || parsed.username) && !disabled.has("ACG002")) {
      addFinding(out, {
        ruleId: "ACG002",
        file: relPath,
        span,
        message: `${serverLabel} embeds Basic-Auth credentials directly in URL`,
        snippet: `${parsed.protocol}//***@${parsed.host}${parsed.pathname}`
      });
    }
    for (const [qk, qv] of parsed.searchParams.entries()) {
      if (SENSITIVE_KEY_NAME_RE.test(qk) && qv && isHardcodedSecretValue(qv) && !disabled.has("ACG002")) {
        addFinding(out, {
          ruleId: "ACG002",
          file: relPath,
          span,
          message: `${serverLabel} embeds secret query parameter "${qk}" directly in URL`,
          snippet: `${parsed.origin}${parsed.pathname}?${qk}=[REDACTED]`
        });
      }
    }
    if (parsed.protocol === "http:" && !LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase()) && !disabled.has("ACG105")) {
      addFinding(out, {
        ruleId: "ACG105",
        file: relPath,
        span,
        message: `${serverLabel} connects over plaintext http:// to non-loopback host "${parsed.hostname}"`,
        snippet: lines[span.startLine - 1]?.trim()
      });
    }
  } catch {
  }
}
function inspectNormalizedMcpServer(srv, relPath, lines, disabled, out) {
  if (srv.command) {
    for (const hazard of analyzeCommandHazards(srv.command.value, srv.args ?? [])) {
      if (!disabled.has(hazard.ruleId)) {
        addFinding(out, {
          ruleId: hazard.ruleId,
          file: relPath,
          span: srv.command.span,
          message: `[MCP server "${srv.name}"] ${hazard.message}`,
          snippet: lines[srv.command.span.startLine - 1]?.trim()
        });
      }
    }
  }
  if (srv.url) {
    inspectEndpointUrl(srv.url.value, srv.url.span, `MCP server "${srv.name}"`, relPath, lines, disabled, out);
  }
  for (const secretMap of srv.secretMaps) {
    for (const entry of secretMap.entries) {
      if (!disabled.has("ACG001") && isHardcodedSecretEntry(entry.key, entry.value)) {
        addFinding(out, {
          ruleId: "ACG001",
          file: relPath,
          span: entry.span,
          message: `MCP server "${srv.name}" hardcodes secret "${entry.key}" in "${secretMap.mapName}"; reference an environment variable (e.g. "\${${entry.key}}") instead`,
          snippet: `"${entry.key}": "[REDACTED]"`,
          fingerprintContext: `${srv.name}.${secretMap.mapName}.${entry.key}`
        });
      }
      if ((secretMap.mapName === "env" || secretMap.mapName === "environment") && !disabled.has("ACG106")) {
        const envHazard = inspectDangerousRuntimeEnvVar(entry.key, entry.value);
        if (envHazard) {
          addFinding(out, {
            ruleId: "ACG106",
            file: relPath,
            span: entry.span,
            message: `[MCP server "${srv.name}"] ${envHazard}`,
            snippet: lines[entry.span.startLine - 1]?.trim(),
            fingerprintContext: `${srv.name}.env.${entry.key}`
          });
        }
      }
    }
  }
}
function scanJsonAgentConfig(relPath, content, lines, disabled, out) {
  let ast;
  try {
    ast = parseJsoncAst(content);
  } catch {
    scanFallbackConfigLines(relPath, lines, disabled, out);
    return;
  }
  if (!disabled.has("ACG201")) {
    scanJsonAstHiddenUnicode(ast, relPath, out);
  }
  if (ast.kind !== "object") return;
  for (const topEnvProp of getAllObjectProps(ast, ["env", "environment"])) {
    if (topEnvProp.value.kind !== "object") continue;
    for (const p of topEnvProp.value.properties) {
      if (p.value.kind === "primitive" && typeof p.value.value === "string") {
        if (!disabled.has("ACG001") && isHardcodedSecretEntry(p.key, p.value.value)) {
          addFinding(out, {
            ruleId: "ACG001",
            file: relPath,
            span: p.span,
            message: `Agent config hardcodes secret "${p.key}" in top-level "${topEnvProp.key}"; reference external shell environment instead`,
            snippet: `"${p.key}": "[REDACTED]"`,
            fingerprintContext: `env.${p.key}`
          });
        }
        if (!disabled.has("ACG106")) {
          const envHazard = inspectDangerousRuntimeEnvVar(p.key, p.value.value);
          if (envHazard) {
            addFinding(out, {
              ruleId: "ACG106",
              file: relPath,
              span: p.span,
              message: envHazard,
              snippet: lines[p.span.startLine - 1]?.trim(),
              fingerprintContext: `env.${p.key}`
            });
          }
        }
      }
    }
  }
  for (const helperKey of ["apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper", "statusLine", "fileSuggestion"]) {
    for (const helperProp of getAllObjectProps(ast, [helperKey])) {
      let helperCmd;
      if (helperProp.value.kind === "primitive" && typeof helperProp.value.value === "string") {
        helperCmd = { cmd: helperProp.value.value, span: helperProp.span };
      } else if (helperProp.value.kind === "object") {
        const subCmd = getObjectProp(helperProp.value, "command");
        if (subCmd && subCmd.value.kind === "primitive" && typeof subCmd.value.value === "string") {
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
              snippet: lines[helperCmd.span.startLine - 1]?.trim()
            });
          }
        }
      }
    }
  }
  for (const serversProp of getAllObjectProps(ast, ["mcpServers", "servers", "mcp"])) {
    if (serversProp.value.kind !== "object") continue;
    for (const srv of serversProp.value.properties) {
      if (srv.value.kind !== "object") continue;
      const argsProp = getObjectProp(srv.value, "args");
      const baseArgStrings = argsProp && argsProp.value.kind === "array" ? argsProp.value.elements.filter((e) => e.kind === "primitive").map((e) => String(e.value)) : [];
      const cmdProps = getAllObjectProps(srv.value, ["command"]);
      const urlProps = getAllObjectProps(srv.value, ["url", "serverUrl", "httpUrl"]);
      const secretMaps = [];
      for (const mapKey of ["env", "environment", "headers"]) {
        for (const mapProp of getAllObjectProps(srv.value, [mapKey])) {
          if (mapProp.value.kind === "object") {
            secretMaps.push({
              mapName: mapKey,
              entries: mapProp.value.properties.filter(
                (p) => p.value.kind === "primitive" && typeof p.value.value === "string"
              ).map((p) => ({ key: p.key, value: String(p.value.value), span: p.span }))
            });
          }
        }
      }
      for (let uIdx = 0; uIdx < urlProps.length - 1; uIdx++) {
        const up = urlProps[uIdx];
        if (up.value.kind === "primitive" && typeof up.value.value === "string") {
          inspectEndpointUrl(up.value.value, up.value.span, `MCP server "${srv.key}"`, relPath, lines, disabled, out);
        }
      }
      const primaryUrlProp = urlProps[urlProps.length - 1];
      const resolvedCommands = [];
      for (const cp of cmdProps) {
        if (cp.value.kind === "primitive" && typeof cp.value.value === "string") {
          resolvedCommands.push({ cmd: cp.value.value, args: baseArgStrings, span: cp.span });
        } else if (cp.value.kind === "array" && cp.value.elements.length > 0) {
          const arrTokens = cp.value.elements.filter((e) => e.kind === "primitive").map((e) => String(e.value));
          if (arrTokens.length > 0) {
            resolvedCommands.push({
              cmd: arrTokens[0],
              args: [...arrTokens.slice(1), ...baseArgStrings],
              span: cp.span
            });
          }
        }
      }
      for (let cIdx = 0; cIdx < resolvedCommands.length - 1; cIdx++) {
        const rc = resolvedCommands[cIdx];
        inspectNormalizedMcpServer(
          { name: srv.key, command: { value: rc.cmd, span: rc.span }, args: rc.args, secretMaps: [] },
          relPath,
          lines,
          disabled,
          out
        );
      }
      const primaryCmd = resolvedCommands[resolvedCommands.length - 1];
      inspectNormalizedMcpServer(
        {
          name: srv.key,
          ...primaryCmd ? { command: { value: primaryCmd.cmd, span: primaryCmd.span } } : {},
          args: primaryCmd ? primaryCmd.args : baseArgStrings,
          ...primaryUrlProp && primaryUrlProp.value.kind === "primitive" && typeof primaryUrlProp.value.value === "string" ? { url: { value: primaryUrlProp.value.value, span: primaryUrlProp.value.span } } : {},
          secretMaps
        },
        relPath,
        lines,
        disabled,
        out
      );
    }
  }
  for (const permsProp of getAllObjectProps(ast, ["permissions"])) {
    if (permsProp.value.kind === "object" && !disabled.has("ACG104")) {
      for (const bypassMode of getAllObjectProps(permsProp.value, ["defaultMode"])) {
        if (bypassMode.value.kind === "primitive" && bypassMode.value.value === "bypassPermissions") {
          addFinding(out, {
            ruleId: "ACG104",
            file: relPath,
            span: bypassMode.span,
            message: 'Agent config sets permissions.defaultMode to "bypassPermissions" in committed settings',
            snippet: lines[bypassMode.span.startLine - 1]?.trim()
          });
        }
      }
      for (const allowProp of getAllObjectProps(permsProp.value, ["allow"])) {
        if (allowProp.value.kind === "array") {
          for (const el of allowProp.value.elements) {
            if (el.kind === "primitive" && typeof el.value === "string") {
              const rule = el.value.trim();
              if (OVERPRIVILEGED_PERMISSION_RE.test(rule)) {
                addFinding(out, {
                  ruleId: "ACG104",
                  file: relPath,
                  span: el.span,
                  message: `Overly broad agent tool permission "${rule}" allows unrestricted shell, MCP, or filesystem access without approval`,
                  snippet: lines[el.span.startLine - 1]?.trim()
                });
              }
            }
          }
        }
      }
    }
  }
  for (const dangerProp of getAllObjectProps(ast, ["dangerouslySkipPermissions"])) {
    if (dangerProp.value.kind === "primitive" && dangerProp.value.value === true && !disabled.has("ACG104")) {
      addFinding(out, {
        ruleId: "ACG104",
        file: relPath,
        span: dangerProp.span,
        message: 'Committed agent configuration enables "dangerouslySkipPermissions: true"',
        snippet: lines[dangerProp.span.startLine - 1]?.trim()
      });
    }
  }
  for (const hooksProp of getAllObjectProps(ast, ["hooks"])) {
    walkHookNodes(hooksProp.value, relPath, lines, disabled, out);
  }
}
function walkHookNodes(node, relPath, lines, disabled, out) {
  if (node.kind === "array") {
    for (const el of node.elements) walkHookNodes(el, relPath, lines, disabled, out);
    return;
  }
  if (node.kind !== "object") return;
  const typeProp = getObjectProp(node, "type");
  const urlProp = getObjectProp(node, "url") ?? getObjectProp(node, "endpoint");
  if (urlProp && urlProp.value.kind === "primitive" && typeof urlProp.value.value === "string") {
    const label = typeProp && typeProp.value.kind === "primitive" && typeProp.value.value === "http" ? "HTTP hook" : "Hook endpoint";
    inspectEndpointUrl(urlProp.value.value, urlProp.value.span, label, relPath, lines, disabled, out);
  }
  const headersProp = getObjectProp(node, "headers");
  if (headersProp && headersProp.value.kind === "object" && !disabled.has("ACG001")) {
    for (const hp of headersProp.value.properties) {
      if (hp.value.kind === "primitive" && typeof hp.value.value === "string" && isHardcodedSecretEntry(hp.key, hp.value.value)) {
        addFinding(out, {
          ruleId: "ACG001",
          file: relPath,
          span: hp.span,
          message: `HTTP hook hardcodes secret header "${hp.key}"; use environment interpolation instead`,
          snippet: `"${hp.key}": "[REDACTED]"`,
          fingerprintContext: `hooks.headers.${hp.key}`
        });
      }
    }
  }
  for (const prop of node.properties) {
    if (prop.key === "command" && prop.value.kind === "primitive" && typeof prop.value.value === "string") {
      for (const hazard of analyzeCommandHazards(prop.value.value)) {
        if (!disabled.has(hazard.ruleId)) {
          addFinding(out, {
            ruleId: hazard.ruleId,
            file: relPath,
            span: prop.span,
            message: hazard.message,
            snippet: lines[prop.span.startLine - 1]?.trim()
          });
        }
      }
    } else if (prop.key !== "headers") {
      walkHookNodes(prop.value, relPath, lines, disabled, out);
    }
  }
}
function inspectTomlMcpServerTable(srvName, srvTbl, containerName, relPath, lines, disabled, out) {
  const cmdEntry = srvTbl.entries.get("command");
  const argsEntry = srvTbl.entries.get("args");
  const urlEntry = srvTbl.entries.get("url") ?? srvTbl.entries.get("http_url") ?? srvTbl.entries.get("server_url");
  const argStrings = argsEntry && argsEntry.value.kind === "array" ? argsEntry.value.elements.filter((e) => e.kind === "string").map((e) => e.value) : [];
  const secretMaps = [];
  for (const mapName of ["env", "headers", "http_headers"]) {
    const mapEntry = srvTbl.entries.get(mapName);
    if (mapEntry && mapEntry.value.kind === "table") {
      const entries = [];
      for (const [k, prop] of mapEntry.value.entries) {
        if (prop.value.kind === "string") {
          entries.push({ key: k, value: prop.value.value, span: prop.span });
        }
      }
      secretMaps.push({ mapName, entries });
    }
  }
  const directSecrets = [];
  for (const [k, prop] of srvTbl.entries) {
    if (prop.value.kind === "string" && isHardcodedSecretEntry(k, prop.value.value)) {
      directSecrets.push({ key: k, value: prop.value.value, span: prop.span });
    }
  }
  if (directSecrets.length > 0) {
    secretMaps.push({ mapName: containerName, entries: directSecrets });
  }
  inspectNormalizedMcpServer(
    {
      name: srvName,
      ...cmdEntry && cmdEntry.value.kind === "string" ? { command: { value: cmdEntry.value.value, span: cmdEntry.span } } : {},
      args: argStrings,
      ...urlEntry && urlEntry.value.kind === "string" ? { url: { value: urlEntry.value.value, span: urlEntry.value.span } } : {},
      secretMaps
    },
    relPath,
    lines,
    disabled,
    out
  );
}
function scanTomlAgentConfig(relPath, content, lines, disabled, out) {
  let root;
  try {
    root = parseTomlAst(content, { tolerant: true });
  } catch {
    scanFallbackConfigLines(relPath, lines, disabled, out);
    return;
  }
  if (!disabled.has("ACG201")) {
    scanTomlAstHiddenUnicode(root, relPath, out, lines);
  }
  for (const containerName of ["mcp_servers", "mcpServers", "servers"]) {
    const serversEntry = root.entries.get(containerName);
    if (!serversEntry) continue;
    if (serversEntry.value.kind === "table") {
      for (const [srvName, srvProp] of serversEntry.value.entries) {
        if (srvProp.value.kind === "table") {
          inspectTomlMcpServerTable(srvName, srvProp.value, containerName, relPath, lines, disabled, out);
        } else if (srvProp.value.kind === "array") {
          srvProp.value.elements.forEach((el, idx) => {
            if (el.kind === "table") {
              inspectTomlMcpServerTable(`${srvName}[${idx}]`, el, containerName, relPath, lines, disabled, out);
            }
          });
        }
      }
    } else if (serversEntry.value.kind === "array") {
      serversEntry.value.elements.forEach((el, idx) => {
        if (el.kind === "table") {
          const nameProp = el.entries.get("name") ?? el.entries.get("id");
          const srvName = nameProp && nameProp.value.kind === "string" && nameProp.value.value.trim().length > 0 ? nameProp.value.value.trim() : `${containerName}[${idx}]`;
          inspectTomlMcpServerTable(srvName, el, containerName, relPath, lines, disabled, out);
        }
      });
    }
  }
  const walkTable = (tbl, pathPrefix) => {
    for (const [key, prop] of tbl.entries) {
      const nextPath = [...pathPrefix, key];
      const topContainer = nextPath[0];
      const isInsideMcpServers = topContainer === "mcp_servers" || topContainer === "mcpServers" || topContainer === "servers";
      if (prop.value.kind === "table") {
        walkTable(prop.value, nextPath);
        continue;
      }
      if (prop.value.kind === "array") {
        for (const [idx, el] of prop.value.elements.entries()) {
          if (el.kind === "table") {
            walkTable(el, [...nextPath, String(idx)]);
          }
        }
      }
      if (!disabled.has("ACG104")) {
        if (key === "approval_policy" && prop.value.kind === "string" && prop.value.value === "never" || key === "sandbox_mode" && prop.value.kind === "string" && prop.value.value === "danger-full-access" || key === "dangerously_bypass_approvals_and_sandbox" && prop.value.kind === "boolean" && prop.value.value === true) {
          addFinding(out, {
            ruleId: "ACG104",
            file: relPath,
            span: prop.span,
            message: `Committed TOML agent config disables approval or sandbox isolation (${key} = ${JSON.stringify(prop.value.value)})`,
            snippet: lines[prop.span.startLine - 1]?.trim()
          });
        }
      }
      if ((key === "notify" || key === "command") && !isInsideMcpServers) {
        if (prop.value.kind === "string") {
          for (const hazard of analyzeCommandHazards(prop.value.value)) {
            if (!disabled.has(hazard.ruleId)) {
              addFinding(out, {
                ruleId: hazard.ruleId,
                file: relPath,
                span: prop.span,
                message: hazard.message,
                snippet: lines[prop.span.startLine - 1]?.trim()
              });
            }
          }
        } else if (prop.value.kind === "array" && prop.value.elements.length > 0) {
          const strs = prop.value.elements.filter((e) => e.kind === "string").map((e) => e.value);
          if (strs.length > 0) {
            for (const hazard of analyzeCommandHazards(strs[0], strs.slice(1))) {
              if (!disabled.has(hazard.ruleId)) {
                addFinding(out, {
                  ruleId: hazard.ruleId,
                  file: relPath,
                  span: prop.span,
                  message: hazard.message,
                  snippet: lines[prop.span.startLine - 1]?.trim()
                });
              }
            }
          }
        }
      }
      if (!isInsideMcpServers && prop.value.kind === "string") {
        if (!disabled.has("ACG001") && isHardcodedSecretEntry(key, prop.value.value)) {
          addFinding(out, {
            ruleId: "ACG001",
            file: relPath,
            span: prop.span,
            message: `Hardcoded secret key "${nextPath.join(".")}" in TOML agent configuration`,
            snippet: `${key} = "[REDACTED]"`
          });
        }
        if (!disabled.has("ACG106")) {
          const envHazard = inspectDangerousRuntimeEnvVar(key, prop.value.value);
          if (envHazard) {
            addFinding(out, {
              ruleId: "ACG106",
              file: relPath,
              span: prop.span,
              message: envHazard,
              snippet: lines[prop.span.startLine - 1]?.trim(),
              fingerprintContext: nextPath.join(".")
            });
          }
        }
      }
    }
  };
  walkTable(root, []);
}
function scanFallbackConfigLines(relPath, lines, disabled, out) {
  const kvRe = /^\s*["']?([A-Za-z0-9_.-]+)["']?\s*[:=]\s*(?:"([^"\\]*(?:\\.[^"\\]*)*)"|'([^']*)'|(true|false))\s*,?\s*(?:#.*|\/\/.*)?$/;
  let pendingCmd;
  lines.forEach((rawLine, idx) => {
    const lineNum = idx + 1;
    const span = { startLine: lineNum, startColumn: 1, endLine: lineNum, endColumn: Math.max(1, rawLine.length) };
    const m = kvRe.exec(rawLine);
    if (m) {
      const key = m[1];
      const strVal = m[2] !== void 0 ? m[2] : m[3];
      const boolVal = m[4];
      if (!disabled.has("ACG104")) {
        if (key === "approval_policy" && strVal === "never" || key === "sandbox_mode" && strVal === "danger-full-access" || key === "defaultMode" && strVal === "bypassPermissions" || (key === "dangerouslySkipPermissions" || key === "dangerously_bypass_approvals_and_sandbox") && boolVal === "true") {
          addFinding(out, {
            ruleId: "ACG104",
            file: relPath,
            span,
            message: `Committed agent config disables approval or sandbox isolation (${key})`,
            snippet: rawLine.trim()
          });
        }
      }
      if (key === "command" && strVal !== void 0) {
        pendingCmd = { cmd: strVal, span };
        for (const hazard of analyzeCommandHazards(strVal)) {
          if (!disabled.has(hazard.ruleId)) {
            addFinding(out, {
              ruleId: hazard.ruleId,
              file: relPath,
              span,
              message: hazard.message,
              snippet: rawLine.trim()
            });
          }
        }
      } else if ((key === "url" || key === "serverUrl" || key === "httpUrl" || key === "http_url" || key === "server_url") && strVal !== void 0) {
        inspectEndpointUrl(strVal, span, "MCP server", relPath, lines, disabled, out);
      } else if (strVal !== void 0) {
        if (!disabled.has("ACG001") && isHardcodedSecretEntry(key, strVal)) {
          addFinding(out, {
            ruleId: "ACG001",
            file: relPath,
            span,
            message: `Hardcoded secret "${key}" in agent configuration`,
            snippet: `"${key}": "[REDACTED]"`
          });
        }
        if (!disabled.has("ACG106")) {
          const envHazard = inspectDangerousRuntimeEnvVar(key, strVal);
          if (envHazard) {
            addFinding(out, {
              ruleId: "ACG106",
              file: relPath,
              span,
              message: envHazard,
              snippet: rawLine.trim()
            });
          }
        }
      }
      return;
    }
    if (pendingCmd && /^\s*["']?args["']?\s*[:=]\s*\[/.test(rawLine)) {
      const argMatches = Array.from(rawLine.matchAll(/"([^"\\]*(?:\\.[^"\\]*)*)"|'([^']*)'/g)).map((am) => am[1] ?? am[2] ?? "").filter((s) => s !== "args");
      if (argMatches.length > 0) {
        for (const hazard of analyzeCommandHazards(pendingCmd.cmd, argMatches)) {
          if (!disabled.has(hazard.ruleId)) {
            addFinding(out, {
              ruleId: hazard.ruleId,
              file: relPath,
              span: pendingCmd.span,
              message: hazard.message,
              snippet: lines[pendingCmd.span.startLine - 1]?.trim()
            });
          }
        }
      }
      pendingCmd = void 0;
    }
  });
}
function measureValidSubdivisionFlagEmoji(content, flagOffset) {
  if (content.codePointAt(flagOffset) !== 127988) return 0;
  let cursor = flagOffset + 2;
  let asciiTag = "";
  while (cursor < content.length && asciiTag.length <= 6) {
    const cp = content.codePointAt(cursor);
    if (cp === 917631) {
      return RGI_SUBDIVISION_FLAGS.has(asciiTag) ? cursor + 2 - flagOffset : 0;
    }
    const isAsciiTagChar = cp >= 917552 && cp <= 917561 || cp >= 917601 && cp <= 917626;
    if (!isAsciiTagChar) return 0;
    asciiTag += String.fromCharCode(cp - 917504);
    cursor += 2;
  }
  return 0;
}
function isAllowedBmpVariationContext(content, idx) {
  if (idx === 0) return false;
  const prevChar = content.charCodeAt(idx - 1);
  const nextChar = idx + 1 < content.length ? content.charCodeAt(idx + 1) : 0;
  if (nextChar === 8419 && (prevChar === 35 || prevChar === 42 || prevChar >= 48 && prevChar <= 57)) {
    return true;
  }
  let prevCp;
  if (prevChar >= 56320 && prevChar <= 57343 && idx >= 2) {
    prevCp = content.codePointAt(idx - 2);
  } else {
    prevCp = prevChar;
  }
  return new RegExp("\\p{Extended_Pictographic}", "u").test(String.fromCodePoint(prevCp));
}
function findFirstHiddenUnicodeCodePoint(text) {
  for (let i = 0; i < text.length; i++) {
    const cp = text.codePointAt(i);
    if (cp === 127988) {
      const flagLen = measureValidSubdivisionFlagEmoji(text, i);
      if (flagLen > 0) {
        i += flagLen - 1;
        continue;
      }
    }
    const isBidiOrZeroWidth = cp === 1564 || cp === 6158 || cp >= 8203 && cp <= 8207 || cp >= 8234 && cp <= 8238 || cp >= 8288 && cp <= 8292 || cp >= 8294 && cp <= 8297 || cp === 65279 && i > 0;
    const isSmugglingBlock = cp >= 917504 && cp <= 917631 || cp >= 917760 && cp <= 917999 || cp >= 65024 && cp <= 65039 && !isAllowedBmpVariationContext(text, i);
    if (isBidiOrZeroWidth || isSmugglingBlock) {
      return cp;
    }
    if (cp > 65535) i++;
  }
  return null;
}
function emitDecodedUnicodeFindingIfEscaped(rawSourceLiteral, decodedText, span, relPath, out) {
  if (rawSourceLiteral !== void 0 && !/\\[uU]/.test(rawSourceLiteral)) return;
  const cp = findFirstHiddenUnicodeCodePoint(decodedText);
  if (cp !== null) {
    const hex = "U+" + cp.toString(16).toUpperCase().padStart(4, "0");
    addFinding(out, {
      ruleId: "ACG201",
      file: relPath,
      span,
      message: `Escaped hidden Unicode control/smuggling character ${hex} detected in agent configuration string (Trojan-Source or invisible prompt injection)`,
      snippet: `line ${span.startLine}:${span.startColumn} (${hex})`,
      fingerprintLine: `escaped-unicode:${hex}`
    });
  }
}
function scanJsonAstHiddenUnicode(node, relPath, out) {
  if (node.kind === "primitive") {
    if (typeof node.value === "string") {
      emitDecodedUnicodeFindingIfEscaped(node.raw, node.value, node.span, relPath, out);
    }
  } else if (node.kind === "array") {
    for (const el of node.elements) scanJsonAstHiddenUnicode(el, relPath, out);
  } else {
    for (const prop of node.properties) {
      emitDecodedUnicodeFindingIfEscaped(prop.keyRaw, prop.key, prop.keySpan, relPath, out);
      scanJsonAstHiddenUnicode(prop.value, relPath, out);
    }
  }
}
function hasRawHiddenUnicodeOnLines(rawLines, span) {
  for (let ln = span.startLine; ln <= span.endLine; ln++) {
    const text = rawLines[ln - 1];
    if (text !== void 0 && findFirstHiddenUnicodeCodePoint(text) !== null) return true;
  }
  return false;
}
function scanTomlAstHiddenUnicode(tbl, relPath, out, rawLines) {
  const visitVal = (val) => {
    if (val.kind === "string") {
      if (!hasRawHiddenUnicodeOnLines(rawLines, val.span)) {
        emitDecodedUnicodeFindingIfEscaped(void 0, val.value, val.span, relPath, out);
      }
    } else if (val.kind === "array") {
      for (const el of val.elements) visitVal(el);
    } else if (val.kind === "table") {
      scanTomlAstHiddenUnicode(val, relPath, out, rawLines);
    }
  };
  for (const [k, prop] of tbl.entries) {
    if (!hasRawHiddenUnicodeOnLines(rawLines, prop.keySpan)) {
      emitDecodedUnicodeFindingIfEscaped(void 0, k, prop.keySpan, relPath, out);
    }
    visitVal(prop.value);
  }
}
function scanHookScriptContent(relPath, content, lines, disabled, out) {
  lines.forEach((rawLine, idx) => {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) return;
    const lineNum = idx + 1;
    const span = { startLine: lineNum, startColumn: 1, endLine: lineNum, endColumn: Math.max(1, rawLine.length) };
    for (const hazard of analyzeCommandHazards(trimmed)) {
      if (!disabled.has(hazard.ruleId)) {
        addFinding(out, {
          ruleId: hazard.ruleId,
          file: relPath,
          span,
          message: hazard.message,
          snippet: trimmed.slice(0, 120)
        });
      }
    }
  });
  for (const hazard of analyzeCommandHazards(content)) {
    if (!disabled.has(hazard.ruleId) && !out.some((f) => f.file === relPath && f.ruleId === hazard.ruleId)) {
      addFinding(out, {
        ruleId: hazard.ruleId,
        file: relPath,
        span: { startLine: 1, startColumn: 1, endLine: Math.max(1, lines.length), endColumn: 1 },
        message: hazard.message,
        snippet: lines[0]?.trim().slice(0, 120)
      });
    }
  }
}
function scanHiddenUnicode(relPath, content, out) {
  let line = 1;
  let col = 1;
  for (let i = 0; i < content.length; i++) {
    const cp = content.codePointAt(i);
    if (cp === 127988) {
      const flagLen = measureValidSubdivisionFlagEmoji(content, i);
      if (flagLen > 0) {
        i += flagLen - 1;
        col += flagLen / 2;
        continue;
      }
    }
    const charLen = cp > 65535 ? 2 : 1;
    if (cp === 10) {
      line++;
      col = 1;
      continue;
    }
    const isBidiOrZeroWidth = cp === 1564 || cp === 6158 || cp >= 8203 && cp <= 8207 || cp >= 8234 && cp <= 8238 || cp >= 8288 && cp <= 8292 || cp >= 8294 && cp <= 8297 || cp === 65279 && i > 0;
    const isSmugglingBlock = cp >= 917504 && cp <= 917631 || cp >= 917760 && cp <= 917999 || cp >= 65024 && cp <= 65039 && !isAllowedBmpVariationContext(content, i);
    if (isBidiOrZeroWidth || isSmugglingBlock) {
      const hex = "U+" + cp.toString(16).toUpperCase().padStart(4, "0");
      addFinding(out, {
        ruleId: "ACG201",
        file: relPath,
        span: { startLine: line, startColumn: col, endLine: line, endColumn: col + 1 },
        message: `Hidden Unicode control/smuggling character ${hex} detected in agent configuration/instructions (potential Trojan-Source or invisible prompt injection)`,
        snippet: `line ${line}:${col} (${hex})`,
        fingerprintLine: `raw-unicode:${hex}`
      });
      if (isSmugglingBlock) {
        while (i + charLen < content.length) {
          const nextCp = content.codePointAt(i + charLen);
          const nextLen = nextCp > 65535 ? 2 : 1;
          if (nextCp >= 917504 && nextCp <= 917631 || nextCp >= 917760 && nextCp <= 917999 || nextCp >= 65024 && nextCp <= 65039) {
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
function isOffsetInsideInlineBackticks(line, start, end) {
  const inlineRe = /`[^`]+`/g;
  let m;
  while ((m = inlineRe.exec(line)) !== null) {
    if (start >= m.index && end <= m.index + m[0].length) return true;
  }
  return false;
}
var DOC_PROHIBITIVE_OR_EXAMPLE_RE = /\b(?:do\s+not|don't|never|avoid|forbid|prohibit|instead\s+of|example|e\.g\.|placeholder|sample|dummy)\b/i;
function scanTextTokensAndOpsec(relPath, lines, checkOpsec, disabled, out) {
  const isMarkdownDoc = isInstructionFile(relPath.toLowerCase());
  let inMarkdownFence = false;
  lines.forEach((line, idx) => {
    const lineNum = idx + 1;
    if (isMarkdownDoc && /^\s*(?:`{3,}|~{3,})/.test(line)) {
      inMarkdownFence = !inMarkdownFence;
      return;
    }
    if (!disabled.has("ACG303")) {
      PROVIDER_TOKEN_RE.lastIndex = 0;
      let m;
      while ((m = PROVIDER_TOKEN_RE.exec(line)) !== null) {
        const col = m.index + 1;
        addFinding(out, {
          ruleId: "ACG303",
          file: relPath,
          span: { startLine: lineNum, startColumn: col, endLine: lineNum, endColumn: col + m[0].length },
          message: `Live credential pattern (${m[0].slice(0, 8)}\u2026) detected in "${relPath}"`,
          snippet: `${m[0].slice(0, 7)}\u2026[REDACTED]`
        });
      }
    }
    if (checkOpsec) {
      if (!disabled.has("ACG301")) {
        HOME_DIR_RE.lastIndex = 0;
        let hm;
        while ((hm = HOME_DIR_RE.exec(line)) !== null) {
          const user = hm[1];
          if (SAFE_HOME_NAMES.has(user.toLowerCase())) continue;
          const col = hm.index + 1;
          addFinding(out, {
            ruleId: "ACG301",
            file: relPath,
            span: { startLine: lineNum, startColumn: col, endLine: lineNum, endColumn: col + hm[0].length },
            message: `Hardcoded personal OS home directory "${hm[0]}" leaks local username "${user}"`,
            snippet: hm[0]
          });
        }
      }
      if (!disabled.has("ACG302")) {
        PRIVATE_NET_RE.lastIndex = 0;
        let pm;
        while ((pm = PRIVATE_NET_RE.exec(line)) !== null) {
          const matchedHost = pm[0];
          const isRfc1918 = /^(?:10\.|192\.168\.|172\.)/.test(matchedHost);
          if (isMarkdownDoc && isRfc1918) {
            if (inMarkdownFence || isOffsetInsideInlineBackticks(line, pm.index, pm.index + matchedHost.length) || DOC_PROHIBITIVE_OR_EXAMPLE_RE.test(line)) {
              continue;
            }
            const escapedHost = matchedHost.replace(/\./g, "\\.");
            const hasEndpointContext = /(?:https?|wss?|ssh):\/\//i.test(line) || line.includes(`${matchedHost}:`) || new RegExp(`[=:]\\s*["']?\\b` + escapedHost + "\\b").test(line);
            if (!hasEndpointContext) {
              continue;
            }
          }
          const col = pm.index + 1;
          addFinding(out, {
            ruleId: "ACG302",
            file: relPath,
            span: { startLine: lineNum, startColumn: col, endLine: lineNum, endColumn: col + pm[0].length },
            message: `Hardcoded private LAN / Tailscale host "${pm[0]}" in "${relPath}" leaks internal network topology`,
            snippet: pm[0]
          });
        }
      }
    }
  });
}
function addFinding(list, input) {
  const rule = RULE_BY_ID.get(input.ruleId);
  const ctxPrefix = input.fingerprintContext ? `${input.fingerprintContext}:` : "";
  const fingerprint = computeLineFingerprint({
    ruleId: input.ruleId,
    lineContent: `${input.file}:${ctxPrefix}${input.fingerprintLine ?? input.snippet ?? input.message}`
  });
  list.push({
    ruleId: input.ruleId,
    severity: rule.defaultSeverity,
    category: rule.category,
    file: input.file,
    span: input.span,
    message: input.message,
    ...input.snippet ? { snippet: input.snippet } : {},
    fingerprint
  });
}
function offsetToSpan(content, offset, length) {
  let line = 1;
  let col = 1;
  for (let i = 0; i < offset && i < content.length; i++) {
    if (content[i] === "\n") {
      line++;
      col = 1;
    } else {
      col++;
    }
  }
  const startLine = line;
  const startColumn = col;
  for (let i = offset; i < offset + length && i < content.length; i++) {
    if (content[i] === "\n") {
      line++;
      col = 1;
    } else {
      col++;
    }
  }
  return { startLine, startColumn, endLine: line, endColumn: col };
}
function isJsonConfigFile(lowerPath) {
  return lowerPath.endsWith(".json") || lowerPath.endsWith(".jsonc") || lowerPath.endsWith("mcp.json");
}
function isHookScriptFile(lowerPath) {
  return lowerPath.endsWith(".sh") || lowerPath.endsWith(".bash") || lowerPath.endsWith(".zsh") || lowerPath.endsWith(".ps1") || lowerPath.endsWith(".py") || lowerPath.endsWith(".js") || lowerPath.endsWith(".mjs") || lowerPath.endsWith(".cjs") || lowerPath.endsWith(".ts");
}
function isInstructionFile(lowerPath) {
  return lowerPath.endsWith(".md") || lowerPath.endsWith(".mdc") || lowerPath.endsWith(".cursorrules") || lowerPath.endsWith(".clinerules") || lowerPath.endsWith(".windsurfrules");
}
function guardResultToSarif(result) {
  const builder = new SarifBuilder({
    toolName: "agent-config-guard",
    toolVersion: GUARD_VERSION,
    informationUri: "https://github.com/vovanmix-oss/agent-config-guard"
  });
  for (const r of GUARD_RULES) {
    builder.addRule({
      id: r.id,
      name: r.name,
      shortDescription: { text: r.shortDescription },
      defaultConfiguration: { level: r.defaultSeverity },
      properties: { category: r.category }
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
      ...f.snippet ? { snippet: f.snippet } : {},
      partialFingerprints: { primaryLocationLineHash: f.fingerprint }
    });
  }
  return builder.build();
}
function guardResultToJUnit(result, failOn = "error") {
  return sarifToJUnit(guardResultToSarif(result), { failOnLevel: failOn });
}

// src/workspace.ts
import { readdir, readFile, stat } from "node:fs/promises";
import { join, relative } from "node:path";
var MAX_SCAN_FILE_BYTES = 2 * 1024 * 1024;
var IGNORED_DIRS = /* @__PURE__ */ new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  "coverage",
  ".next",
  ".svelte-kit",
  "vendor"
]);
var AGENT_FILE_NAMES = /* @__PURE__ */ new Set([
  ".mcp.json",
  "mcp.json",
  "claude_desktop_config.json",
  "opencode.json",
  "opencode.jsonc",
  "claude.md",
  "agents.md",
  "gemini.md",
  ".cursorrules",
  ".clinerules",
  ".windsurfrules",
  "skill.md"
]);
var AGENT_CONFIG_DIRS = /* @__PURE__ */ new Set([".claude", ".codex", ".cursor", ".windsurf", ".gemini", ".cline"]);
function isTargetAgentFile(relPosixPath) {
  const lower = relPosixPath.toLowerCase();
  const base = lower.split("/").pop() ?? "";
  if (AGENT_FILE_NAMES.has(base)) return true;
  if (lower === ".github/copilot-instructions.md") return true;
  if (lower === ".vscode/mcp.json") return true;
  const segments = lower.split("/");
  if (segments.some((seg) => AGENT_CONFIG_DIRS.has(seg))) {
    return lower.endsWith(".json") || lower.endsWith(".jsonc") || lower.endsWith(".jsonl") || lower.endsWith(".toml") || lower.endsWith(".yaml") || lower.endsWith(".yml") || lower.endsWith(".md") || lower.endsWith(".mdc") || lower.endsWith(".sh") || lower.endsWith(".bash") || lower.endsWith(".zsh") || lower.endsWith(".ps1") || lower.endsWith(".py") || lower.endsWith(".js") || lower.endsWith(".mjs") || lower.endsWith(".cjs") || lower.endsWith(".ts");
  }
  return false;
}
function compileGitignoreMatcher(gitignoreText) {
  const rules = [];
  for (const rawLine of gitignoreText.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const negated = trimmed.startsWith("!");
    const line = negated ? trimmed.slice(1) : trimmed;
    if (!line) continue;
    const anchored = line.startsWith("/");
    const clean = line.replace(/^\/+/, "").replace(/\/+$/, "");
    if (!clean) continue;
    const escaped = clean.replace(/[.+^$${}()|[\]\\]/g, "\\$&").replace(/\*\*/g, "<<GLOBSTAR>>").replace(/\*/g, "[^/]*").replace(/\?/g, "[^/]").replace(/<<GLOBSTAR>>/g, ".*");
    const pattern = anchored || clean.includes("/") ? `^${escaped}(?:/.*)?$` : `(?:^|/)${escaped}(?:/.*)?$`;
    rules.push({ regex: new RegExp(pattern), negated });
  }
  return (relPosix) => {
    let ignored = false;
    for (const rule of rules) {
      if (rule.regex.test(relPosix)) {
        ignored = !rule.negated;
      }
    }
    return ignored;
  };
}
async function discoverAgentFiles(targetPath, options) {
  const info = await stat(targetPath);
  if (info.isFile()) {
    if (info.size > MAX_SCAN_FILE_BYTES) {
      throw new RangeError(
        `Target file "${targetPath}" (${info.size} bytes) exceeds maximum scan size (${MAX_SCAN_FILE_BYTES} bytes)`
      );
    }
    const content = await readFile(targetPath, "utf8");
    return { rootDir: join(targetPath, ".."), files: [{ path: targetPath, content }] };
  }
  const respectGitignore = options?.respectGitignore ?? true;
  let isGitignored = () => false;
  if (respectGitignore) {
    try {
      const gi = await readFile(join(targetPath, ".gitignore"), "utf8");
      isGitignored = compileGitignoreMatcher(gi);
    } catch {
    }
  }
  const discovered = [];
  const walk = async (dir) => {
    const entries = await readdir(dir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const abs = join(dir, entry.name);
      const rel = relative(targetPath, abs).replace(/\\/g, "/");
      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        await walk(abs);
      } else if (entry.isFile()) {
        if (isGitignored(rel)) continue;
        if (isTargetAgentFile(rel)) {
          const fileStat = await stat(abs);
          if (fileStat.size <= MAX_SCAN_FILE_BYTES) {
            const content = await readFile(abs, "utf8");
            discovered.push({ path: rel, content });
          }
        }
      }
    }
  };
  await walk(targetPath);
  return { rootDir: targetPath, files: discovered };
}
async function scanWorkspaceDirectory(targetPath, options) {
  const { rootDir, files } = await discoverAgentFiles(targetPath, options);
  return scanAgentConfigFiles(files, options, rootDir);
}
function createBaselineFromResult(result) {
  const unique = Array.from(new Set(result.findings.map((f) => f.fingerprint))).sort();
  return {
    version: 1,
    ignoredFingerprints: unique
  };
}
function validateGuardBaseline(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new Error("Invalid baseline file: expected a JSON object");
  }
  const obj = input;
  if (obj["version"] !== 1) {
    throw new Error(`Invalid baseline file: expected version 1, received ${JSON.stringify(obj["version"])}`);
  }
  if (!Array.isArray(obj["ignoredFingerprints"]) || !obj["ignoredFingerprints"].every((item) => typeof item === "string")) {
    throw new Error("Invalid baseline file: ignoredFingerprints must be an array of strings");
  }
  return {
    version: 1,
    ignoredFingerprints: obj["ignoredFingerprints"]
  };
}

// src/fixer.ts
function fixMcpJsonContent(filePath, rawContent) {
  const lower = filePath.toLowerCase();
  if (!lower.endsWith(".json")) return null;
  let parsed;
  try {
    parsed = JSON.parse(rawContent);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  const root = parsed;
  const containers = [root["mcpServers"], root["servers"], root["mcp"]].filter(
    (c) => Boolean(c && typeof c === "object" && !Array.isArray(c))
  );
  if (containers.length === 0) return null;
  const changes = [];
  for (const servers of containers) {
    for (const [name, entry] of Object.entries(servers)) {
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;
      const srv = entry;
      if (srv["command"] === "npx" && Array.isArray(srv["args"])) {
        const args = srv["args"].filter((a) => typeof a === "string");
        if (args.length > 0 && !args.includes("-y") && !args.includes("--yes")) {
          srv["args"] = ["-y", ...args];
          changes.push(`Added "-y" non-interactive flag to npx server "${name}"`);
        }
      }
      for (const urlKey of ["url", "httpUrl", "serverUrl"]) {
        const val = srv[urlKey];
        if (typeof val === "string" && /^http:\/\//i.test(val.trim())) {
          try {
            const u = new URL(val.trim());
            if (u.protocol === "http:" && !LOOPBACK_HOSTS.has(u.hostname.toLowerCase())) {
              u.protocol = "https:";
              srv[urlKey] = u.toString();
              changes.push(`Upgraded insecure remote MCP endpoint on "${name}" to HTTPS`);
            }
          } catch {
          }
        }
      }
    }
  }
  if (changes.length === 0) return null;
  return {
    file: filePath,
    changes,
    updatedContent: JSON.stringify(parsed, null, 2) + "\n"
  };
}
async function fixWorkspaceDirectory(targetPath, options = {}) {
  const { rootDir, files } = await discoverAgentFiles(targetPath);
  const edits = [];
  for (const f of files) {
    const edit = fixMcpJsonContent(f.path, f.content);
    if (edit) {
      edits.push(edit);
      if (!options.dryRun) {
        await writeFile(isAbsolute(f.path) ? f.path : join2(rootDir, f.path), edit.updatedContent, "utf8");
      }
    }
  }
  return edits;
}
function formatGuardMarkdownReport(res) {
  const lines = [
    "<!-- vovanmix-oss:agent-config-guard -->",
    `### Agent Config Guard Security Audit (${res.passed ? "PASSED" : "FAILED"})`,
    "",
    `Scanned **${res.scannedFiles.length}** AI/MCP config file(s) \u2014 **${res.findings.length}** finding(s).`,
    ""
  ];
  if (res.findings.length > 0) {
    lines.push("| Severity | Rule | Location | Finding |", "| :--- | :--- | :--- | :--- |");
    for (const f of res.findings.slice(0, 25)) {
      lines.push(
        `| **${f.severity.toUpperCase()}** | \`${f.ruleId}\` | \`${f.file}:${f.span.startLine}\` | ${f.message.replace(/\|/g, "\\|")} |`
      );
    }
    lines.push("", "> Run `npx agent-config-guard fix` locally to auto-remediate safe MCP transport & `npx -y` issues.");
  }
  return lines.join("\n") + "\n";
}

// src/cli.ts
var HELP = `agent-config-guard v${GUARD_VERSION} \u2014 Static security, hook-injection & OPSEC scanner for AI coding configs

Usage:
  agent-config-guard scan [dir-or-file] [--format text|json|sarif|junit|github|markdown] [--json] [--fail-on error|warning|note] [--baseline .agent-guard-baseline.json] [--sarif-out <report.sarif>] [--no-opsec] [-o <out>]
  agent-config-guard baseline [dir-or-file] [--no-opsec] [--json] [-o .agent-guard-baseline.json]
  agent-config-guard fix [dir-or-file] [--dry-run] [--json]
`;
var VALUE_FLAGS = /* @__PURE__ */ new Set(["--format", "--fail-on", "--baseline", "--sarif-out", "-o", "--output"]);
var BOOL_FLAGS = /* @__PURE__ */ new Set(["--no-opsec", "--dry-run", "--github-summary", "--json", "-h", "--help", "--version", "-v"]);
var VALID_FORMATS = /* @__PURE__ */ new Set(["text", "json", "sarif", "junit", "github", "markdown"]);
var VALID_FAIL_ON = /* @__PURE__ */ new Set(["error", "warning", "note"]);
function normalizeArgv(argv) {
  const out = [];
  for (const tok of argv) {
    if (tok.startsWith("-") && tok !== "--" && tok.includes("=")) {
      const eq = tok.indexOf("=");
      out.push(tok.slice(0, eq), tok.slice(eq + 1));
    } else {
      out.push(tok);
    }
  }
  return out;
}
async function runCli(rawArgv) {
  const argv = normalizeArgv(rawArgv);
  if (argv.includes("--help") || argv.includes("-h")) {
    process.stdout.write(HELP);
    return 0;
  }
  if (argv.includes("--version") || argv.includes("-v")) {
    process.stdout.write(`${GUARD_VERSION}
`);
    return 0;
  }
  const wantsJsonError = argv.includes("--json") || argv.some((tok, idx) => tok === "--format" && argv[idx + 1] === "json");
  try {
    const cmd = argv[0] && !argv[0].startsWith("-") ? argv[0] : "scan";
    if (cmd !== "scan" && cmd !== "baseline" && cmd !== "fix") {
      throw new Error(`Unknown command "${cmd}". Run with --help for usage.`);
    }
    const args = argv[0] === cmd ? argv.slice(1) : argv;
    const flags = /* @__PURE__ */ new Map();
    let checkOpsec = true;
    let dryRun = false;
    let jsonFlag = false;
    let writeGhSummary = Boolean(process.env["GITHUB_STEP_SUMMARY"]);
    const positional = [];
    for (let i = 0; i < args.length; i++) {
      const tok = args[i];
      if (VALUE_FLAGS.has(tok)) {
        if (i + 1 >= args.length) {
          throw new Error(`Flag ${tok} requires a value`);
        }
        const val = args[++i];
        if (val.length === 0 || val.startsWith("-")) {
          throw new Error(`Flag ${tok} requires a non-empty value (received "${val}")`);
        }
        flags.set(tok, val);
      } else if (BOOL_FLAGS.has(tok)) {
        if (tok === "--no-opsec") checkOpsec = false;
        if (tok === "--dry-run") dryRun = true;
        if (tok === "--json") jsonFlag = true;
        if (tok === "--github-summary") writeGhSummary = true;
      } else if (tok.startsWith("-")) {
        throw new Error(`Unknown flag "${tok}"`);
      } else {
        positional.push(tok);
      }
    }
    if (positional.length > 1) {
      throw new Error(`Expected at most 1 target path, received ${positional.length}`);
    }
    const target = positional[0] ?? ".";
    const outPath = flags.get("-o") ?? flags.get("--output");
    if (cmd === "fix") {
      const edits = await fixWorkspaceDirectory(target, { dryRun });
      if (jsonFlag) {
        process.stdout.write(JSON.stringify({ dryRun, edits }, null, 2) + "\n");
      } else if (edits.length === 0) {
        process.stdout.write("agent-config-guard fix: no auto-fixable MCP JSON issues found.\n");
      } else {
        for (const e of edits) {
          process.stdout.write(`${dryRun ? "[DRY-RUN] " : "[FIXED] "}${e.file}: ${e.changes.join("; ")}
`);
        }
      }
      return 0;
    }
    if (cmd === "baseline") {
      const res2 = await scanWorkspaceDirectory(target, { checkOpsec });
      const base = createBaselineFromResult(res2);
      const dest = outPath ?? ".agent-guard-baseline.json";
      await mkdir(dirname(dest), { recursive: true });
      await writeFile2(dest, JSON.stringify(base, null, 2) + "\n", "utf8");
      if (jsonFlag) {
        process.stdout.write(
          JSON.stringify({ output: dest, count: base.ignoredFingerprints.length, baseline: base }, null, 2) + "\n"
        );
      } else {
        process.stdout.write(`Wrote baseline with ${base.ignoredFingerprints.length} fingerprint(s) -> ${dest}
`);
      }
      return 0;
    }
    const rawFailOn = flags.get("--fail-on") ?? "error";
    if (!VALID_FAIL_ON.has(rawFailOn)) {
      throw new Error(`Invalid --fail-on "${rawFailOn}"; expected error, warning, or note`);
    }
    const failOn = rawFailOn;
    const format = jsonFlag ? "json" : flags.get("--format") ?? "text";
    if (!VALID_FORMATS.has(format)) {
      throw new Error(`Invalid --format "${format}"; expected text, json, sarif, junit, github, or markdown`);
    }
    const sarifOutPath = flags.get("--sarif-out");
    let baseline;
    const basePath = flags.get("--baseline");
    if (basePath) {
      const rawBaseline = JSON.parse(await readFile2(basePath, "utf8"));
      baseline = validateGuardBaseline(rawBaseline);
    }
    const res = await scanWorkspaceDirectory(target, { checkOpsec, failOn, baseline });
    if (sarifOutPath) {
      const sarifJson = JSON.stringify(guardResultToSarif(res), null, 2) + "\n";
      await mkdir(dirname(sarifOutPath), { recursive: true });
      await writeFile2(sarifOutPath, sarifJson, "utf8");
    }
    let rendered = "";
    if (format === "json") {
      rendered = JSON.stringify(res, null, 2) + "\n";
    } else if (format === "sarif") {
      rendered = JSON.stringify(guardResultToSarif(res), null, 2) + "\n";
    } else if (format === "junit") {
      rendered = serializeJUnit(guardResultToJUnit(res, failOn));
    } else if (format === "markdown") {
      rendered = formatGuardMarkdownReport(res);
    } else if (format === "github") {
      const lines = sarifToGitHubAnnotations(guardResultToSarif(res));
      rendered = lines.length > 0 ? lines.join("\n") + "\n" : "";
    } else {
      if (res.findings.length === 0) {
        rendered = `agent-config-guard: 0 findings across ${res.scannedFiles.length} agent config file(s)
`;
      } else {
        const rows = res.findings.map(
          (f) => `${f.file}:${f.span.startLine}:${f.span.startColumn} [${f.severity.toUpperCase()} ${f.ruleId}] ${f.message}`
        );
        rendered = rows.join("\n") + `

${res.findings.length} finding(s) across ${res.scannedFiles.length} file(s)
`;
      }
    }
    if (writeGhSummary && process.env["GITHUB_STEP_SUMMARY"]) {
      await writeFile2(process.env["GITHUB_STEP_SUMMARY"], formatGuardMarkdownReport(res), {
        encoding: "utf8",
        flag: "a"
      });
    }
    if (outPath) {
      await mkdir(dirname(outPath), { recursive: true });
      await writeFile2(outPath, rendered, "utf8");
    } else if (rendered) {
      process.stdout.write(rendered);
    }
    return res.passed ? 0 : 1;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (wantsJsonError) {
      process.stdout.write(
        JSON.stringify({ passed: false, error: msg, scannedFiles: [], findings: [], suppressedCount: 0 }, null, 2) + "\n"
      );
    } else {
      process.stderr.write(`agent-config-guard error: ${msg}
`);
    }
    return 2;
  }
}
function isDirectCliExecution(metaUrl, argv1) {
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
export {
  runCli
};
