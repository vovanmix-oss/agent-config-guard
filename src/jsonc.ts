import type { SourceSpan } from './types.js';

export type JsoncNode = JsoncObjectNode | JsoncArrayNode | JsoncPrimitiveNode;

export interface JsoncObjectNode {
  kind: 'object';
  span: SourceSpan;
  properties: JsoncPropertyNode[];
}

export interface JsoncPropertyNode {
  key: string;
  keyRaw: string;
  keySpan: SourceSpan;
  value: JsoncNode;
  span: SourceSpan;
}

export interface JsoncArrayNode {
  kind: 'array';
  span: SourceSpan;
  elements: JsoncNode[];
}

export interface JsoncPrimitiveNode {
  kind: 'primitive';
  span: SourceSpan;
  value: string | number | boolean | null;
  raw: string;
}

interface Token {
  type: 'lbrace' | 'rbrace' | 'lbracket' | 'rbracket' | 'colon' | 'comma' | 'string' | 'literal';
  value: string | number | boolean | null;
  raw: string;
  span: SourceSpan;
}

const MAX_JSONC_DEPTH = 128;
const STRICT_JSON_NUMBER_RE = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?$/;

/**
 * Zero-dependency RFC 8259 + JSONC AST parser supporting `//` line comments, `/* ... *\/`
 * block comments, and trailing commas while preserving exact 1-based line and column spans.
 */
export function parseJsoncAst(source: string): JsoncNode {
  const tokens = tokenizeJsonc(source);
  let idx = 0;

  const peek = (): Token | undefined => tokens[idx];
  const consume = (): Token => {
    const tok = tokens[idx++];
    if (!tok) throw new SyntaxError('Unexpected end of JSONC input');
    return tok;
  };

  const parseValue = (depth: number): JsoncNode => {
    if (depth > MAX_JSONC_DEPTH) {
      throw new RangeError(`JSONC nesting exceeds maximum depth (${MAX_JSONC_DEPTH})`);
    }
    const tok = peek();
    if (!tok) throw new SyntaxError('Unexpected end of JSONC input');

    if (tok.type === 'lbrace') {
      const start = consume();
      const properties: JsoncPropertyNode[] = [];
      while (peek() && peek()!.type !== 'rbrace') {
        const keyTok = consume();
        if (keyTok.type !== 'string' || typeof keyTok.value !== 'string') {
          throw new SyntaxError(
            `Expected string property key at line ${keyTok.span.startLine}:${keyTok.span.startColumn}`,
          );
        }
        const colon = consume();
        if (colon.type !== 'colon') {
          throw new SyntaxError(`Expected ':' after property "${keyTok.value}" at line ${colon.span.startLine}`);
        }
        const valNode = parseValue(depth + 1);
        properties.push({
          key: keyTok.value,
          keyRaw: keyTok.raw,
          keySpan: keyTok.span,
          value: valNode,
          span: mergeSpans(keyTok.span, valNode.span),
        });
        if (peek()?.type === 'comma') {
          consume();
        } else {
          break;
        }
      }
      const end = consume();
      if (end.type !== 'rbrace') {
        throw new SyntaxError(`Expected '}' at line ${end.span.startLine}`);
      }
      return {
        kind: 'object',
        span: mergeSpans(start.span, end.span),
        properties,
      };
    }

    if (tok.type === 'lbracket') {
      const start = consume();
      const elements: JsoncNode[] = [];
      while (peek() && peek()!.type !== 'rbracket') {
        elements.push(parseValue(depth + 1));
        if (peek()?.type === 'comma') {
          consume();
        } else {
          break;
        }
      }
      const end = consume();
      if (end.type !== 'rbracket') {
        throw new SyntaxError(`Expected ']' at line ${end.span.startLine}`);
      }
      return {
        kind: 'array',
        span: mergeSpans(start.span, end.span),
        elements,
      };
    }

    if (tok.type === 'string' || tok.type === 'literal') {
      const prim = consume();
      return {
        kind: 'primitive',
        span: prim.span,
        value: prim.value,
        raw: prim.raw,
      };
    }

    throw new SyntaxError(`Unexpected token "${tok.raw}" at line ${tok.span.startLine}:${tok.span.startColumn}`);
  };

  const root = parseValue(0);
  if (idx < tokens.length) {
    const extra = tokens[idx]!;
    throw new SyntaxError(`Unexpected trailing token "${extra.raw}" at line ${extra.span.startLine}`);
  }
  return root;
}

/**
 * Returns the last matching property on a JSONC object node, matching `JSON.parse`
 * duplicate-key semantics so an earlier benign duplicate key cannot shadow a later payload.
 */
export function getObjectProp(node: JsoncNode | undefined, key: string): JsoncPropertyNode | undefined {
  if (!node || node.kind !== 'object') return undefined;
  for (let i = node.properties.length - 1; i >= 0; i--) {
    const prop = node.properties[i]!;
    if (prop.key === key) return prop;
  }
  return undefined;
}

/**
 * Returns all properties matching any of the candidate keys in source order so security
 * inspection evaluates every duplicate container/field without blind spots.
 */
export function getAllObjectProps(node: JsoncNode | undefined, keys: readonly string[]): JsoncPropertyNode[] {
  if (!node || node.kind !== 'object') return [];
  const keySet = new Set(keys);
  return node.properties.filter((p) => keySet.has(p.key));
}

function mergeSpans(a: SourceSpan, b: SourceSpan): SourceSpan {
  return {
    startLine: a.startLine,
    startColumn: a.startColumn,
    endLine: b.endLine,
    endColumn: b.endColumn,
  };
}

function tokenizeJsonc(src: string): Token[] {
  const tokens: Token[] = [];
  let i = 0;
  let line = 1;
  let col = 1;
  const len = src.length;

  const advance = (count = 1): void => {
    for (let k = 0; k < count && i < len; k++) {
      if (src[i] === '\n') {
        line++;
        col = 1;
      } else {
        col++;
      }
      i++;
    }
  };

  // Strip UTF-8 BOM at start
  if (src.charCodeAt(0) === 0xfeff) {
    i = 1;
  }

  while (i < len) {
    const ch = src[i]!;
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
      advance();
      continue;
    }

    // Single-line comment
    if (ch === '/' && src[i + 1] === '/') {
      advance(2);
      while (i < len && src[i] !== '\n') advance();
      continue;
    }

    // Multi-line comment
    if (ch === '/' && src[i + 1] === '*') {
      const startL = line;
      advance(2);
      while (i < len && !(src[i] === '*' && src[i + 1] === '/')) {
        advance();
      }
      if (i >= len) throw new SyntaxError(`Unterminated block comment starting at line ${startL}`);
      advance(2);
      continue;
    }

    const startLine = line;
    const startCol = col;

    if (ch === '{' || ch === '}' || ch === '[' || ch === ']' || ch === ':' || ch === ',') {
      const typeMap = {
        '{': 'lbrace',
        '}': 'rbrace',
        '[': 'lbracket',
        ']': 'rbracket',
        ':': 'colon',
        ',': 'comma',
      } as const;
      advance();
      tokens.push({
        type: typeMap[ch],
        value: ch,
        raw: ch,
        span: { startLine, startColumn: startCol, endLine: line, endColumn: col },
      });
      continue;
    }

    if (ch === '"') {
      const rawStart = i;
      advance(); // opening quote
      let strVal = '';
      while (i < len && src[i] !== '"') {
        const code = src.charCodeAt(i);
        if (code < 0x20) {
          throw new SyntaxError(`Unescaped control character (0x${code.toString(16)}) in JSON string at line ${line}:${col}`);
        }
        if (src[i] === '\\') {
          advance();
          if (i >= len) throw new SyntaxError(`Unterminated string escape at line ${startLine}`);
          const esc = src[i]!;
          switch (esc) {
            case '"':
              strVal += '"';
              advance();
              break;
            case '\\':
              strVal += '\\';
              advance();
              break;
            case '/':
              strVal += '/';
              advance();
              break;
            case 'b':
              strVal += '\b';
              advance();
              break;
            case 'f':
              strVal += '\f';
              advance();
              break;
            case 'n':
              strVal += '\n';
              advance();
              break;
            case 'r':
              strVal += '\r';
              advance();
              break;
            case 't':
              strVal += '\t';
              advance();
              break;
            case 'u': {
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
          strVal += src[i]!;
          advance();
        }
      }
      if (i >= len) throw new SyntaxError(`Unterminated string starting at line ${startLine}`);
      advance(); // closing quote
      tokens.push({
        type: 'string',
        value: strVal,
        raw: src.slice(rawStart, i),
        span: { startLine, startColumn: startCol, endLine: line, endColumn: col },
      });
      continue;
    }

    // Literal (number, boolean, null)
    const rawStart = i;
    while (i < len && !/[\s{}\[\]:,"/]/.test(src[i]!)) {
      advance();
    }
    const raw = src.slice(rawStart, i);
    if (!raw) {
      throw new SyntaxError(`Unexpected character "${ch}" at line ${startLine}:${startCol}`);
    }
    let val: number | boolean | null;
    if (raw === 'true') val = true;
    else if (raw === 'false') val = false;
    else if (raw === 'null') val = null;
    else {
      if (!STRICT_JSON_NUMBER_RE.test(raw)) {
        throw new SyntaxError(`Invalid JSON literal "${raw}" at line ${startLine}:${startCol}`);
      }
      const num = Number(raw);
      val = num;
    }
    tokens.push({
      type: 'literal',
      value: val,
      raw,
      span: { startLine, startColumn: startCol, endLine: line, endColumn: col },
    });
  }

  return tokens;
}
