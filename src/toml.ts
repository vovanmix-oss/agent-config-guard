import type { SourceSpan } from './types.js';

export type TomlValueNode =
  | { kind: 'string'; value: string; span: SourceSpan }
  | { kind: 'boolean'; value: boolean; span: SourceSpan }
  | { kind: 'number'; value: number; span: SourceSpan }
  | { kind: 'array'; elements: TomlValueNode[]; span: SourceSpan }
  | { kind: 'table'; entries: Map<string, { keySpan: SourceSpan; value: TomlValueNode; span: SourceSpan }>; span: SourceSpan };

export type TomlTableNode = Extract<TomlValueNode, { kind: 'table' }>;

export interface ParseTomlOptions {
  /**
   * When true, invalid Unicode scalar escapes (`\uD800`, `\U00110000`) are replaced
   * with U+FFFD instead of throwing so security scanning cannot be short-circuited.
   */
  tolerant?: boolean;
}

function makeTable(span: SourceSpan): TomlTableNode {
  return { kind: 'table', entries: new Map(), span };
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
        // TOML 1.0.0 allows up to 2 unescaped quotes immediately before the closing """ (4 or 5 total quotes)
        let run = 0;
        while (i + run < len && source[i + run] === '"' && run < 5) {
          run++;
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
      if (!multiline && source[i] === '\n') {
        throw new SyntaxError(`Unterminated TOML string at line ${sLine}`);
      }
      if (source[i] === '\\') {
        const escLine = line;
        const escCol = col;
        advance();
        if (multiline && (source[i] === '\n' || source[i] === '\r' || source[i] === ' ' || source[i] === '\t')) {
          while (i < len && (source[i] === ' ' || source[i] === '\t' || source[i] === '\r' || source[i] === '\n')) {
            advance();
          }
          continue;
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
        // TOML 1.0.0 allows up to 2 single quotes right before the closing ''' (4 or 5 total quotes)
        let run = 0;
        while (i + run < len && source[i + run] === "'" && run < 5) {
          run++;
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
      if (!multiline && source[i] === '\n') {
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

  const ensureSubtable = (base: TomlTableNode, pathKeys: string[], span: SourceSpan): TomlTableNode => {
    let curr = base;
    for (const k of pathKeys) {
      const existing = curr.entries.get(k);
      if (existing && existing.value.kind === 'table') {
        curr = existing.value;
      } else if (existing && existing.value.kind === 'array') {
        const elems = existing.value.elements;
        const last = elems[elems.length - 1];
        if (last && last.kind === 'table') {
          curr = last;
        } else {
          const fresh = makeTable(span);
          elems.push(fresh);
          curr = fresh;
        }
      } else {
        const fresh = makeTable(span);
        curr.entries.set(k, { keySpan: span, value: fresh, span });
        curr = fresh;
      }
    }
    return curr;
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
      const tbl = makeTable({ startLine: sLine, startColumn: sCol, endLine: sLine, endColumn: sCol });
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
        const targetTbl = kp.keys.length > 1 ? ensureSubtable(tbl, kp.keys.slice(0, -1), kp.span) : tbl;
        const leafKey = kp.keys[kp.keys.length - 1]!;
        targetTbl.entries.set(leafKey, {
          keySpan: kp.span,
          value: val,
          span: {
            startLine: kp.span.startLine,
            startColumn: kp.span.startColumn,
            endLine: val.span.endLine,
            endColumn: val.span.endColumn,
          },
        });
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

    // Bare literal (boolean, number, date/time fallback as string)
    const start = i;
    while (i < len && !/[\s,#\]}]/.test(source[i]!)) {
      advance();
    }
    const raw = source.slice(start, i);
    const span: SourceSpan = { startLine: sLine, startColumn: sCol, endLine: line, endColumn: col };
    if (raw === 'true') return { kind: 'boolean', value: true, span };
    if (raw === 'false') return { kind: 'boolean', value: false, span };
    const cleanedNum = raw.replace(/_/g, '');
    const num = Number(cleanedNum);
    if (raw.length > 0 && Number.isFinite(num)) {
      return { kind: 'number', value: num, span };
    }
    if (raw.length > 0) {
      return { kind: 'string', value: raw, span };
    }
    throw new SyntaxError(`Unexpected TOML token at line ${sLine}:${sCol}`);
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
      const parent = kp.keys.length > 1 ? ensureSubtable(root, kp.keys.slice(0, -1), headerSpan) : root;
      const leaf = kp.keys[kp.keys.length - 1]!;
      const existing = parent.entries.get(leaf);
      const itemTbl = makeTable(headerSpan);
      if (existing && existing.value.kind === 'array') {
        existing.value.elements.push(itemTbl);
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
      currentTable = ensureSubtable(root, kp.keys, headerSpan);
    } else {
      const kp = parseKeyPath();
      skipSpacesAndComments(false);
      if (source[i] !== '=') {
        throw new SyntaxError(`Expected '=' after key "${kp.keys.join('.')}" at line ${line}:${col}`);
      }
      advance();
      const val = parseValue();
      const targetTbl = kp.keys.length > 1 ? ensureSubtable(currentTable, kp.keys.slice(0, -1), kp.span) : currentTable;
      const leafKey = kp.keys[kp.keys.length - 1]!;
      targetTbl.entries.set(leafKey, {
        keySpan: kp.span,
        value: val,
        span: {
          startLine: kp.span.startLine,
          startColumn: kp.span.startColumn,
          endLine: val.span.endLine,
          endColumn: val.span.endColumn,
        },
      });
    }

    skipSpacesAndComments(false);
    if (i < len && source[i] !== '\n') {
      throw new SyntaxError(`Unexpected trailing tokens on line ${line}:${col}`);
    }
  }

  root.span = { startLine: 1, startColumn: 1, endLine: line, endColumn: col };
  return root;
}
