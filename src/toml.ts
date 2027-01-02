import type { SourceSpan } from './types.js';

export type TomlValueNode =
  | { kind: 'string'; value: string; span: SourceSpan }
  | { kind: 'boolean'; value: boolean; span: SourceSpan }
  | { kind: 'number'; value: number; span: SourceSpan }
  | { kind: 'array'; elements: TomlValueNode[]; span: SourceSpan }
  | {
      kind: 'table';
      entries: Map<string, { keySpan: SourceSpan; value: TomlValueNode; span: SourceSpan }>;
      span: SourceSpan;
      implicit?: boolean;
      closedInline?: boolean;
      explicitHeaderDefined?: boolean;
    };

export type TomlTableNode = Extract<TomlValueNode, { kind: 'table' }>;

export interface ParseTomlOptions {
  /**
   * When true, invalid Unicode scalar escapes (`\uD800`, `\U00110000`) and mixed
   * `[table]` / `[[table]]` collisions are tolerated without dropping prior tables
   * so security scanning cannot be short-circuited or bypassed.
   */
  tolerant?: boolean;
}

const TOML_HEX_INT_RE = /^0x[0-9a-fA-F](?:_?[0-9a-fA-F])*$/;
const TOML_OCT_INT_RE = /^0o[0-7](?:_?[0-7])*$/;
const TOML_BIN_INT_RE = /^0b[01](?:_?[01])*$/;
const TOML_DEC_INT_RE = /^[+-]?(?:0|[1-9](?:_?\d)*)$/;
const TOML_DEC_FLOAT_RE =
  /^[+-]?(?:0|[1-9](?:_?\d)*)(?:\.\d(?:_?\d)*(?:[eE][+-]?\d(?:_?\d)*)?|[eE][+-]?\d(?:_?\d)*)$/;
const TOML_SPECIAL_FLOAT_RE = /^[+-]?(?:inf|nan)$/;
const TOML_DATETIME_RE =
  /^\d{4}-\d{2}-\d{2}(?:[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})?)?$|^\d{2}:\d{2}:\d{2}(?:\.\d+)?$/;

function makeTable(span: SourceSpan, flags?: { implicit?: boolean; closedInline?: boolean }): TomlTableNode {
  return {
    kind: 'table',
    entries: new Map(),
    span,
    ...(flags?.implicit ? { implicit: true } : {}),
    ...(flags?.closedInline ? { closedInline: true } : {}),
  };
}

function isValidUnicodeScalar(cp: number): boolean {
  return cp >= 0 && cp <= 0x10ffff && (cp < 0xd800 || cp > 0xdfff);
}

/**
 * Zero-dependency TOML 1.0 parser tailored for AI agent configurations (`.codex/config.toml`),
 * supporting `[table]` and `[[array_of_tables]]` headers, dotted keys, basic/literal/multiline
 * strings (including 4-5 closing quotes), multiline arrays, inline tables, booleans, numbers,
 * and 1-based source spans.
 */
export function parseTomlAst(source: string, options: ParseTomlOptions = {}): TomlTableNode {
  const tolerant = options.tolerant ?? false;
  let i = 0;
  let line = 1;
  let col = 1;
  const len = source.length;

  if (source.charCodeAt(0) === 0xfeff) {
    i = 1;
  }

  const root = makeTable({ startLine: 1, startColumn: 1, endLine: 1, endColumn: 1 });
  let currentTable: TomlTableNode = root;

  const advance = (n = 1): void => {
    for (let k = 0; k < n && i < len; k++) {
      if (source[i] === '\n') {
        line++;
        col = 1;
      } else {
        col++;
      }
      i++;
    }
  };

  const skipSpacesAndComments = (allowNewlines: boolean): void => {
    while (i < len) {
      const ch = source[i]!;
      if (ch === ' ' || ch === '\t' || ch === '\r') {
        advance();
      } else if (allowNewlines && ch === '\n') {
        advance();
      } else if (ch === '#') {
        while (i < len && source[i] !== '\n') advance();
      } else {
        break;
      }
    }
  };

  const parseBasicString = (multiline: boolean): { value: string; span: SourceSpan } => {
    const sLine = line;
    const sCol = col;
    advance(multiline ? 3 : 1);
    if (multiline && source[i] === '\n') advance();
    else if (multiline && source[i] === '\r' && source[i + 1] === '\n') advance(2);

    let out = '';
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
      if (!multiline && (source[i] === '\n' || source[i] === '\r')) {
        throw new SyntaxError(`Unterminated TOML string at line ${sLine}`);
      }
      const chCode = source.charCodeAt(i);
      if (!tolerant && ((chCode < 0x20 && chCode !== 0x09 && !(multiline && (chCode === 0x0a || chCode === 0x0d))) || chCode === 0x7f)) {
        throw new SyntaxError(`Unescaped control character in TOML string at line ${line}:${col}`);
      }
      if (source[i] === '\\') {
        const escLine = line;
        const escCol = col;
        advance();
        if (multiline && (source[i] === '\n' || source[i] === '\r' || source[i] === ' ' || source[i] === '\t')) {
          let look = i;
          while (look < len && (source[look] === ' ' || source[look] === '\t')) {
            look++;
          }
          const hasLineBreak = source[look] === '\n' || (source[look] === '\r' && source[look + 1] === '\n');
          if (!hasLineBreak) {
            if (!tolerant) {
              throw new SyntaxError(`Invalid TOML line-ending backslash (missing newline) at line ${escLine}:${escCol}`);
            }
          } else {
            while (i < len && (source[i] === ' ' || source[i] === '\t' || source[i] === '\r' || source[i] === '\n')) {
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
          case '\\':
            out += '\\';
            advance();
            break;
          case 'n':
            out += '\n';
            advance();
            break;
          case 'r':
            out += '\r';
            advance();
            break;
          case 't':
            out += '\t';
            advance();
            break;
          case 'b':
            out += '\b';
            advance();
            break;
          case 'f':
            out += '\f';
            advance();
            break;
          case 'e':
            out += '\x1b';
            advance();
            break;
          case 'x': {
            const hex2 = source.slice(i + 1, i + 3);
            if (/^[0-9a-fA-F]{2}$/.test(hex2)) {
              out += String.fromCodePoint(Number.parseInt(hex2, 16));
              advance(3);
            } else if (!tolerant) {
              throw new SyntaxError(`Invalid TOML \\x escape at line ${escLine}:${escCol}`);
            } else {
              out += 'x';
              advance();
            }
            break;
          }
          case 'u': {
            const hex = source.slice(i + 1, i + 5);
            if (/^[0-9a-fA-F]{4}$/.test(hex)) {
              const cp = Number.parseInt(hex, 16);
              if (!isValidUnicodeScalar(cp)) {
                if (!tolerant) {
                  throw new SyntaxError(`Invalid TOML Unicode scalar escape \\u${hex} at line ${escLine}:${escCol}`);
                }
                out += '\uFFFD';
              } else {
                out += String.fromCodePoint(cp);
              }
              advance(5);
            } else if (!tolerant) {
              throw new SyntaxError(`Invalid TOML \\u escape at line ${escLine}:${escCol}`);
            } else {
              out += 'u';
              advance();
            }
            break;
          }
          case 'U': {
            const hex = source.slice(i + 1, i + 9);
            if (/^[0-9a-fA-F]{8}$/.test(hex)) {
              const cp = Number.parseInt(hex, 16);
              if (!isValidUnicodeScalar(cp)) {
                if (!tolerant) {
                  throw new SyntaxError(`Invalid TOML Unicode scalar escape \\U${hex} at line ${escLine}:${escCol}`);
                }
                out += '\uFFFD';
              } else {
                out += String.fromCodePoint(cp);
              }
              advance(9);
            } else if (!tolerant) {
              throw new SyntaxError(`Invalid TOML \\U escape at line ${escLine}:${escCol}`);
            } else {
              out += 'U';
              advance();
            }
            break;
          }
          default:
            if (!tolerant) {
              throw new SyntaxError(`Invalid TOML escape "\\${esc ?? ''}" at line ${escLine}:${escCol}`);
            }
            if (esc) {
              out += esc;
              advance();
            }
            break;
        }
      } else {
        out += source[i]!;
        advance();
      }
    }
    throw new SyntaxError(`Unterminated TOML basic string at line ${sLine}`);
  };

  const parseLiteralString = (multiline: boolean): { value: string; span: SourceSpan } => {
    const sLine = line;
    const sCol = col;
    advance(multiline ? 3 : 1);
    if (multiline && source[i] === '\n') advance();
    else if (multiline && source[i] === '\r' && source[i + 1] === '\n') advance(2);

    let out = '';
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
      if (!multiline && (source[i] === '\n' || source[i] === '\r')) {
        throw new SyntaxError(`Unterminated TOML literal string at line ${sLine}`);
      }
      out += source[i]!;
      advance();
    }
    throw new SyntaxError(`Unterminated TOML literal string at line ${sLine}`);
  };

  const parseKeySegment = (): { key: string; span: SourceSpan } => {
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
    while (i < len && /[A-Za-z0-9_-]/.test(source[i]!)) {
      advance();
    }
    const key = source.slice(start, i);
    if (!key) {
      throw new SyntaxError(`Expected TOML key at line ${sLine}:${sCol}`);
    }
    return { key, span: { startLine: sLine, startColumn: sCol, endLine: line, endColumn: col } };
  };

  const parseKeyPath = (): { keys: string[]; span: SourceSpan } => {
    const first = parseKeySegment();
    const keys = [first.key];
    let endSpan = first.span;
    while (i < len) {
      skipSpacesAndComments(false);
      if (source[i] === '.') {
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
        endColumn: endSpan.endColumn,
      },
    };
  };

  const ensureSubtable = (
    base: TomlTableNode,
    pathKeys: string[],
    span: SourceSpan,
    forHeader: boolean,
  ): TomlTableNode => {
    let curr = base;
    for (let idx = 0; idx < pathKeys.length; idx++) {
      const k = pathKeys[idx]!;
      const isLast = idx === pathKeys.length - 1;
      const existing = curr.entries.get(k);
      if (existing && existing.value.kind === 'table') {
        if (!tolerant && existing.value.closedInline) {
          throw new SyntaxError(`Cannot extend closed inline table "${k}" at line ${span.startLine}`);
        }
        if (!tolerant && forHeader && isLast && existing.value.explicitHeaderDefined) {
          throw new SyntaxError(`Duplicate TOML table header "[${pathKeys.join('.')}]" at line ${span.startLine}`);
        }
        curr = existing.value;
      } else if (existing && existing.value.kind === 'array') {
        if (!forHeader && !tolerant) {
          throw new SyntaxError(`Cannot extend array "${k}" via dotted key at line ${span.startLine}`);
        }
        const elems = existing.value.elements;
        const last = elems[elems.length - 1];
        if (last && last.kind === 'table') {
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

  const assignEntry = (
    targetTbl: TomlTableNode,
    leafKey: string,
    keySpan: SourceSpan,
    val: TomlValueNode,
  ): void => {
    const existing = targetTbl.entries.get(leafKey);
    if (existing) {
      if (!tolerant) {
        throw new SyntaxError(`Duplicate TOML key "${leafKey}" at line ${keySpan.startLine}:${keySpan.startColumn}`);
      }
      // In tolerant security-scan mode, never allow an array-of-tables or table to be silently wiped by a scalar
      if (existing.value.kind === 'table' || existing.value.kind === 'array') {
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
        endColumn: val.span.endColumn,
      },
    });
  };

  const parseValue = (): TomlValueNode => {
    skipSpacesAndComments(false);
    const sLine = line;
    const sCol = col;

    if (source.startsWith('"""', i)) {
      const s = parseBasicString(true);
      return { kind: 'string', value: s.value, span: s.span };
    }
    if (source.startsWith("'''", i)) {
      const s = parseLiteralString(true);
      return { kind: 'string', value: s.value, span: s.span };
    }
    if (source[i] === '"') {
      const s = parseBasicString(false);
      return { kind: 'string', value: s.value, span: s.span };
    }
    if (source[i] === "'") {
      const s = parseLiteralString(false);
      return { kind: 'string', value: s.value, span: s.span };
    }

    if (source[i] === '[') {
      advance();
      const elements: TomlValueNode[] = [];
      while (i < len) {
        skipSpacesAndComments(true);
        if (source[i] === ']') {
          advance();
          return {
            kind: 'array',
            elements,
            span: { startLine: sLine, startColumn: sCol, endLine: line, endColumn: col },
          };
        }
        elements.push(parseValue());
        skipSpacesAndComments(true);
        if (source[i] === ',') {
          advance();
        } else {
          skipSpacesAndComments(true);
          if (source[i] === ']') {
            advance();
            return {
              kind: 'array',
              elements,
              span: { startLine: sLine, startColumn: sCol, endLine: line, endColumn: col },
            };
          }
          throw new SyntaxError(`Expected ',' or ']' in TOML array at line ${line}:${col}`);
        }
      }
      throw new SyntaxError(`Unterminated TOML array starting at line ${sLine}`);
    }

    if (source[i] === '{') {
      advance();
      const tbl = makeTable(
        { startLine: sLine, startColumn: sCol, endLine: sLine, endColumn: sCol },
        { closedInline: true },
      );
      while (i < len) {
        skipSpacesAndComments(true);
        if (source[i] === '}') {
          advance();
          tbl.span = { startLine: sLine, startColumn: sCol, endLine: line, endColumn: col };
          return tbl;
        }
        const kp = parseKeyPath();
        skipSpacesAndComments(false);
        if (source[i] !== '=') {
          throw new SyntaxError(`Expected '=' in inline table at line ${line}:${col}`);
        }
        advance();
        const val = parseValue();
        const targetTbl = kp.keys.length > 1 ? ensureSubtable(tbl, kp.keys.slice(0, -1), kp.span, false) : tbl;
        const leafKey = kp.keys[kp.keys.length - 1]!;
        assignEntry(targetTbl, leafKey, kp.span, val);
        skipSpacesAndComments(true);
        if (source[i] === ',') {
          advance();
        } else {
          skipSpacesAndComments(true);
          if (source[i] === '}') {
            advance();
            tbl.span = { startLine: sLine, startColumn: sCol, endLine: line, endColumn: col };
            return tbl;
          }
          throw new SyntaxError(`Expected ',' or '}' in TOML inline table at line ${line}:${col}`);
        }
      }
      throw new SyntaxError(`Unterminated TOML inline table starting at line ${sLine}`);
    }

    // Bare literal (boolean, integer, float, or ISO date/time)
    const start = i;
    while (i < len && !/[\r\n#,\]]/.test(source[i]!) && source[i] !== '}') {
      // Allow single space inside local/offset date-time `YYYY-MM-DD HH:MM:SS`
      if (source[i] === ' ' || source[i] === '\t') {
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
    const span: SourceSpan = { startLine: sLine, startColumn: sCol, endLine: line, endColumn: col };
    if (!raw) {
      throw new SyntaxError(`Unexpected TOML token at line ${sLine}:${sCol}`);
    }
    if (raw === 'true') return { kind: 'boolean', value: true, span };
    if (raw === 'false') return { kind: 'boolean', value: false, span };

    if (TOML_SPECIAL_FLOAT_RE.test(raw)) {
      const val = raw.includes('nan')
        ? Number.NaN
        : raw.startsWith('-')
          ? Number.NEGATIVE_INFINITY
          : Number.POSITIVE_INFINITY;
      return { kind: 'number', value: val, span };
    }
    if (TOML_HEX_INT_RE.test(raw)) {
      return { kind: 'number', value: Number.parseInt(raw.slice(2).replace(/_/g, ''), 16), span };
    }
    if (TOML_OCT_INT_RE.test(raw)) {
      return { kind: 'number', value: Number.parseInt(raw.slice(2).replace(/_/g, ''), 8), span };
    }
    if (TOML_BIN_INT_RE.test(raw)) {
      return { kind: 'number', value: Number.parseInt(raw.slice(2).replace(/_/g, ''), 2), span };
    }
    if (TOML_DEC_INT_RE.test(raw) || TOML_DEC_FLOAT_RE.test(raw)) {
      return { kind: 'number', value: Number(raw.replace(/_/g, '')), span };
    }
    if (TOML_DATETIME_RE.test(raw)) {
      return { kind: 'string', value: raw, span };
    }
    if (tolerant) {
      return { kind: 'string', value: raw, span };
    }
    throw new SyntaxError(`Invalid TOML bare literal "${raw}" at line ${sLine}:${sCol}`);
  };

  while (i < len) {
    skipSpacesAndComments(true);
    if (i >= len) break;

    if (source.startsWith('[[', i)) {
      const sLine = line;
      const sCol = col;
      advance(2);
      const kp = parseKeyPath();
      skipSpacesAndComments(false);
      if (!source.startsWith(']]', i)) {
        throw new SyntaxError(`Expected ']]' at line ${line}:${col}`);
      }
      advance(2);
      const headerSpan: SourceSpan = { startLine: sLine, startColumn: sCol, endLine: line, endColumn: col };
      const parent = kp.keys.length > 1 ? ensureSubtable(root, kp.keys.slice(0, -1), headerSpan, true) : root;
      const leaf = kp.keys[kp.keys.length - 1]!;
      const existing = parent.entries.get(leaf);
      const itemTbl = makeTable(headerSpan);
      if (existing) {
        if (existing.value.kind === 'array') {
          const firstElem = existing.value.elements[0];
          if (!tolerant && (!firstElem || firstElem.kind !== 'table')) {
            throw new SyntaxError(`Cannot append table to static array "${kp.keys.join('.')}" at line ${sLine}`);
          }
          existing.value.elements.push(itemTbl);
        } else if (!tolerant) {
          throw new SyntaxError(
            `Cannot redefine non-array "${kp.keys.join('.')}" as array of tables at line ${sLine}:${sCol}`,
          );
        } else if (existing.value.kind === 'table') {
          // Tolerant security-scan mode: preserve all sub-tables from `[mcp_servers.*]` alongside `[[mcp_servers]]`
          const preservedElements: TomlValueNode[] = [];
          for (const [subName, subEntry] of existing.value.entries) {
            if (subEntry.value.kind === 'table') {
              if (!subEntry.value.entries.has('name')) {
                subEntry.value.entries.set('name', {
                  keySpan: subEntry.keySpan,
                  value: { kind: 'string', value: subName, span: subEntry.keySpan },
                  span: subEntry.keySpan,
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
            value: { kind: 'array', elements: preservedElements, span: headerSpan },
            span: headerSpan,
          });
        } else {
          parent.entries.set(leaf, {
            keySpan: kp.span,
            value: { kind: 'array', elements: [itemTbl], span: headerSpan },
            span: headerSpan,
          });
        }
      } else {
        parent.entries.set(leaf, {
          keySpan: kp.span,
          value: { kind: 'array', elements: [itemTbl], span: headerSpan },
          span: headerSpan,
        });
      }
      currentTable = itemTbl;
    } else if (source[i] === '[') {
      const sLine = line;
      const sCol = col;
      advance();
      const kp = parseKeyPath();
      skipSpacesAndComments(false);
      if (source[i] !== ']') {
        throw new SyntaxError(`Expected ']' at line ${line}:${col}`);
      }
      advance();
      const headerSpan: SourceSpan = { startLine: sLine, startColumn: sCol, endLine: line, endColumn: col };
      currentTable = ensureSubtable(root, kp.keys, headerSpan, true);
    } else {
      const kp = parseKeyPath();
      skipSpacesAndComments(false);
      if (source[i] !== '=') {
        throw new SyntaxError(`Expected '=' after key "${kp.keys.join('.')}" at line ${line}:${col}`);
      }
      advance();
      const val = parseValue();
      const targetTbl =
        kp.keys.length > 1 ? ensureSubtable(currentTable, kp.keys.slice(0, -1), kp.span, false) : currentTable;
      const leafKey = kp.keys[kp.keys.length - 1]!;
      assignEntry(targetTbl, leafKey, kp.span, val);
    }

    skipSpacesAndComments(false);
    if (i < len && source[i] !== '\n') {
      throw new SyntaxError(`Unexpected trailing tokens on line ${line}:${col}`);
    }
  }

  root.span = { startLine: 1, startColumn: 1, endLine: line, endColumn: col };
  return root;
}
