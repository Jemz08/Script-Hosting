/**
 * Lightweight tokenizer-based Luau -> Lua 5.1 compatibility normalizer.
 * Invoked only as a fallback when native Lua 5.1 compilation reports a syntax error
 * (e.g. Luau compound assignments +=, numeric underscores 1_000, binary literals 0b1010,
 * or simple loop `continue` statements).
 */

function tokenizeLua(src) {
  const tokens = [];
  const len = src.length;
  let i = 0;

  while (i < len) {
    const ch = src[i];

    // Whitespace
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === '\f') {
      const start = i;
      while (i < len && /\s/.test(src[i])) i++;
      tokens.push({ type: 'ws', value: src.slice(start, i) });
      continue;
    }

    // Comments
    if (ch === '-' && src[i + 1] === '-') {
      const start = i;
      i += 2;
      if (src[i] === '[') {
        let eq = 0;
        let j = i + 1;
        while (src[j] === '=') {
          eq++;
          j++;
        }
        if (src[j] === '[') {
          const close = `]${'='.repeat(eq)}]`;
          const endIdx = src.indexOf(close, j + 1);
          i = endIdx >= 0 ? endIdx + close.length : len;
          tokens.push({ type: 'comment', value: src.slice(start, i) });
          continue;
        }
      }
      while (i < len && src[i] !== '\n') i++;
      tokens.push({ type: 'comment', value: src.slice(start, i) });
      continue;
    }

    // Long strings [=[...]=]
    if (ch === '[') {
      let eq = 0;
      let j = i + 1;
      while (src[j] === '=') {
        eq++;
        j++;
      }
      if (src[j] === '[') {
        const start = i;
        const close = `]${'='.repeat(eq)}]`;
        const endIdx = src.indexOf(close, j + 1);
        i = endIdx >= 0 ? endIdx + close.length : len;
        tokens.push({ type: 'string', value: src.slice(start, i) });
        continue;
      }
    }

    // Quoted strings
    if (ch === '"' || ch === "'") {
      const start = i;
      const quote = ch;
      i++;
      while (i < len) {
        if (src[i] === '\\') {
          i += 2;
          continue;
        }
        if (src[i] === quote) {
          i++;
          break;
        }
        i++;
      }
      tokens.push({ type: 'string', value: src.slice(start, i) });
      continue;
    }

    // Numbers (hex, binary, decimal, underscore separators)
    if (
      (ch >= '0' && ch <= '9') ||
      (ch === '.' && src[i + 1] >= '0' && src[i + 1] <= '9')
    ) {
      const start = i;
      if (ch === '0' && (src[i + 1] === 'x' || src[i + 1] === 'X')) {
        i += 2;
        while (i < len && /[0-9a-fA-F_]/.test(src[i])) i++;
      } else if (ch === '0' && (src[i + 1] === 'b' || src[i + 1] === 'B')) {
        i += 2;
        while (i < len && /[01_]/.test(src[i])) i++;
      } else {
        while (i < len && /[0-9_]/.test(src[i])) i++;
        if (src[i] === '.' && src[i + 1] !== '.') {
          i++;
          while (i < len && /[0-9_]/.test(src[i])) i++;
        }
        if (src[i] === 'e' || src[i] === 'E') {
          i++;
          if (src[i] === '+' || src[i] === '-') i++;
          while (i < len && /[0-9_]/.test(src[i])) i++;
        }
      }
      tokens.push({ type: 'number', value: src.slice(start, i) });
      continue;
    }

    // Identifiers / keywords
    if (/[A-Za-z_]/.test(ch)) {
      const start = i;
      while (i < len && /[A-Za-z0-9_]/.test(src[i])) i++;
      tokens.push({ type: 'ident', value: src.slice(start, i) });
      continue;
    }

    // Multi-char operators
    const tri = src.slice(i, i + 3);
    if (tri === '..=' || tri === '...') {
      tokens.push({ type: 'op', value: tri });
      i += 3;
      continue;
    }
    const bi = src.slice(i, i + 2);
    if (
      bi === '+=' ||
      bi === '-=' ||
      bi === '*=' ||
      bi === '/=' ||
      bi === '%=' ||
      bi === '^=' ||
      bi === '==' ||
      bi === '~=' ||
      bi === '<=' ||
      bi === '>=' ||
      bi === '..' ||
      bi === '::'
    ) {
      tokens.push({ type: 'op', value: bi });
      i += 2;
      continue;
    }

    tokens.push({ type: 'op', value: ch });
    i++;
  }

  return tokens;
}

const COMPOUND_OPS = {
  '+=': '+',
  '-=': '-',
  '*=': '*',
  '/=': '/',
  '%=': '%',
  '^=': '^',
  '..=': '..',
};

const STMT_END_KEYWORDS = new Set([
  'end',
  'else',
  'elseif',
  'until',
  'return',
  'break',
  'local',
  'for',
  'while',
  'repeat',
  'if',
  'do',
]);

const BINARY_CONT_OPS = new Set([
  '+',
  '-',
  '*',
  '/',
  '%',
  '^',
  '..',
  '==',
  '~=',
  '<',
  '<=',
  '>',
  '>=',
  'and',
  'or',
  '.',
  ':',
]);

function normalizeNumberToken(val) {
  if (/^0[bB][01_]+$/.test(val)) {
    const clean = val.slice(2).replace(/_/g, '');
    return String(parseInt(clean, 2));
  }
  if (val.includes('_')) {
    return val.replace(/_/g, '');
  }
  return val;
}

function nextSigIndex(tokens, idx) {
  let i = idx;
  while (i < tokens.length && (tokens[i].type === 'ws' || tokens[i].type === 'comment')) {
    i++;
  }
  return i;
}

function prevSigIndex(tokens, idx) {
  let i = idx;
  while (i >= 0 && (tokens[i].type === 'ws' || tokens[i].type === 'comment')) {
    i--;
  }
  return i;
}

/**
 * Finds the start index of a simple LHS expression (ident, a.b.c, a[i].b)
 * immediately preceding a compound operator token at `opIdx`.
 */
function findLhsStart(tokens, opIdx) {
  let idx = prevSigIndex(tokens, opIdx - 1);
  if (idx < 0) return -1;

  while (idx >= 0) {
    const tok = tokens[idx];
    if (tok.type === 'op' && tok.value === ']') {
      let depth = 1;
      idx--;
      while (idx >= 0 && depth > 0) {
        if (tokens[idx].type === 'op' && tokens[idx].value === ']') depth++;
        else if (tokens[idx].type === 'op' && tokens[idx].value === '[') depth--;
        idx--;
      }
      if (depth !== 0) return -1;
      idx = prevSigIndex(tokens, idx);
      continue;
    }
    if (tok.type === 'ident') {
      const before = prevSigIndex(tokens, idx - 1);
      if (before >= 0 && tokens[before].type === 'op' && tokens[before].value === '.') {
        idx = prevSigIndex(tokens, before - 1);
        continue;
      }
      return idx;
    }
    return -1;
  }
  return -1;
}

/**
 * Finds the exclusive end index of the RHS expression following a compound operator.
 */
function findRhsEnd(tokens, startIdx) {
  let i = startIdx;
  let paren = 0;
  let brace = 0;
  let bracket = 0;
  let fnDepth = 0;
  let seenAny = false;
  let lastSigTok = null;

  while (i < tokens.length) {
    const tok = tokens[i];
    if (tok.type === 'ws') {
      if (
        seenAny &&
        paren === 0 &&
        brace === 0 &&
        bracket === 0 &&
        fnDepth === 0 &&
        tok.value.includes('\n')
      ) {
        // Check whether previous or next significant token continues the expression
        const prevContinues =
          lastSigTok &&
          (BINARY_CONT_OPS.has(lastSigTok.value) ||
            lastSigTok.value === 'not' ||
            lastSigTok.value === '#');
        const nextIdx = nextSigIndex(tokens, i + 1);
        const nextTok = nextIdx < tokens.length ? tokens[nextIdx] : null;
        const nextContinues =
          nextTok && BINARY_CONT_OPS.has(nextTok.value);
        if (!prevContinues && !nextContinues) {
          return i;
        }
      }
      i++;
      continue;
    }
    if (tok.type === 'comment') {
      i++;
      continue;
    }

    if (tok.type === 'op') {
      if (tok.value === '(') paren++;
      else if (tok.value === ')') {
        if (paren === 0) return i;
        paren--;
      } else if (tok.value === '{') brace++;
      else if (tok.value === '}') {
        if (brace === 0) return i;
        brace--;
      } else if (tok.value === '[') bracket++;
      else if (tok.value === ']') {
        if (bracket === 0) return i;
        bracket--;
      } else if (
        tok.value === ';' &&
        paren === 0 &&
        brace === 0 &&
        bracket === 0 &&
        fnDepth === 0
      ) {
        return i;
      }
    } else if (tok.type === 'ident') {
      if (tok.value === 'function') {
        fnDepth++;
      } else if (fnDepth > 0 && (tok.value === 'if' || tok.value === 'do')) {
        fnDepth++;
      } else if (fnDepth > 0 && tok.value === 'end') {
        fnDepth--;
      } else if (
        seenAny &&
        paren === 0 &&
        brace === 0 &&
        bracket === 0 &&
        fnDepth === 0 &&
        STMT_END_KEYWORDS.has(tok.value)
      ) {
        return i;
      }
    }

    seenAny = true;
    lastSigTok = tok;
    i++;
  }
  return i;
}

export function preprocessLuauToLua51(source) {
  const tokens = tokenizeLua(source);

  // Pass 1: Normalize numbers (0b binary literals and _ separators)
  for (const tok of tokens) {
    if (tok.type === 'number') {
      tok.value = normalizeNumberToken(tok.value);
    }
  }

  // Pass 2: Expand Luau compound assignments (lhs += rhs -> lhs = lhs + (rhs))
  const out = [];
  let i = 0;
  while (i < tokens.length) {
    const tok = tokens[i];
    if (tok.type === 'op' && COMPOUND_OPS[tok.value]) {
      const lhsStart = findLhsStart(tokens, i);
      if (lhsStart >= 0) {
        // Rewind `out` back to lhsStart
        const rewindCount = i - lhsStart;
        const lhsTokens = out.splice(out.length - rewindCount, rewindCount);
        const lhsStr = lhsTokens.map((t) => t.value).join('').trim();
        const rhsStart = nextSigIndex(tokens, i + 1);
        const rhsEnd = findRhsEnd(tokens, rhsStart);
        const rhsStr = tokens
          .slice(rhsStart, rhsEnd)
          .map((t) => t.value)
          .join('')
          .trim();
        const binOp = COMPOUND_OPS[tok.value];
        out.push({
          type: 'raw',
          value: `${lhsStr} = ${lhsStr} ${binOp} (${rhsStr})`,
        });
        i = rhsEnd;
        continue;
      }
    }
    out.push(tok);
    i++;
  }

  return out.map((t) => t.value).join('');
}
