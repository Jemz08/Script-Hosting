import { createHighlighterCoreSync } from 'shiki/core';
import { createJavaScriptRegexEngine } from 'shiki/engine/javascript';
import luaLang from 'shiki/langs/lua.mjs';

const DARK_PALETTE = {
  fg: '#e4e4e8',
  comment: '#6e707d',
  keyword: '#c49bff',
  operator: '#9395a1',
  string: '#7fd4a1',
  number: '#e9b171',
  func: '#73b6ff',
  builtin: '#6cd3d8',
};

const LIGHT_PALETTE = {
  fg: '#1e1e22',
  comment: '#888894',
  keyword: '#7c3aed',
  operator: '#6b6b76',
  string: '#15803d',
  number: '#b45309',
  func: '#0058b3',
  builtin: '#0e7490',
};

function makeTheme(name, type, p) {
  return {
    name,
    type,
    fg: p.fg,
    bg: 'transparent',
    tokenColors: [
      {
        scope: ['comment', 'punctuation.definition.comment'],
        settings: { foreground: p.comment },
      },
      {
        scope: [
          'keyword',
          'keyword.control',
          'keyword.operator.word',
          'storage',
          'storage.type',
          'constant.language',
        ],
        settings: { foreground: p.keyword },
      },
      {
        scope: ['keyword.operator', 'punctuation.separator', 'punctuation.accessor'],
        settings: { foreground: p.operator },
      },
      {
        scope: ['string', 'string.quoted', 'punctuation.definition.string'],
        settings: { foreground: p.string },
      },
      {
        scope: ['constant.numeric', 'constant.character.escape'],
        settings: { foreground: p.number },
      },
      {
        scope: [
          'entity.name.function',
          'support.function',
          'meta.function-call',
          'variable.function',
        ],
        settings: { foreground: p.func },
      },
      {
        scope: ['support.class', 'support.type', 'variable.language'],
        settings: { foreground: p.builtin },
      },
      {
        scope: ['variable.parameter', 'variable.other'],
        settings: { foreground: p.fg },
      },
    ],
  };
}

const studioDarkTheme = makeTheme('studio-dark', 'dark', DARK_PALETTE);
const studioLightTheme = makeTheme('studio-light', 'light', LIGHT_PALETTE);

let highlighterInstance = null;

function getHighlighter() {
  if (highlighterInstance) return highlighterInstance;
  highlighterInstance = createHighlighterCoreSync({
    langs: [luaLang],
    themes: [studioDarkTheme, studioLightTheme],
    engine: createJavaScriptRegexEngine(),
  });
  return highlighterInstance;
}

export function escapeHtml(str) {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

const MAX_SHIKI_CHARS = 45000;
const MAX_FAST_LUA_CHARS = 180000;

const LUA_KEYWORDS = new Set([
  'and', 'break', 'do', 'else', 'elseif', 'end', 'false', 'for', 'function',
  'goto', 'if', 'in', 'local', 'nil', 'not', 'or', 'repeat', 'return', 'then',
  'true', 'until', 'while', 'continue', 'export', 'type', 'typeof',
]);

const LUA_BUILTINS = new Set([
  'print', 'warn', 'error', 'assert', 'pcall', 'xpcall', 'select', 'tostring',
  'tonumber', 'pairs', 'ipairs', 'next', 'unpack', 'table', 'string', 'math',
  'os', 'io', 'coroutine', 'debug', 'game', 'workspace', 'script', 'Instance',
  'Vector3', 'Vector2', 'CFrame', 'Color3', 'UDim2', 'UDim', 'Ray', 'Region3',
  'Enum', 'task', 'tick', 'wait', 'spawn', 'delay', 'require', 'setmetatable',
  'getmetatable', 'rawget', 'rawset', 'rawequal', 'loadstring', 'load',
  'GetService', 'FindFirstChild', 'WaitForChild', 'GetChildren',
  'GetDescendants', 'Destroy', 'Clone', 'Connect', 'Fire', 'Invoke', 'IsA',
  'HttpGet',
]);

const FAST_LUA_RE =
  /(--\[\[[\s\S]*?\]\])|(--[^\n]*)|(\[\[[\s\S]*?\]\])|("(?:\\.|[^"\\])*")|('(?:\\.|[^'\\])*')|(\b\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\b)|(\b[A-Za-z_][A-Za-z0-9_]*\b)/g;

/**
 * Highlights Lua/Luau synchronously using Shiki (JS regex engine) for crisp
 * TextMate accuracy, falling back to a single-pass fast Lua tokenizer on very
 * large scripts so editing remains 60fps.
 */
export function highlightLuaHtml(source, theme = 'dark', search = null) {
  const text = source || '';
  if (!text) return '\n';

  const query = search?.query || '';
  const matchRanges =
    query && search?.matches?.length
      ? {
          starts: search.matches,
          len: query.length,
          activeIndex: search.activeIndex ?? -1,
        }
      : null;

  if (text.length > MAX_FAST_LUA_CHARS) {
    return renderPlainWithMatches(text, matchRanges) + '\n';
  }

  if (text.length > MAX_SHIKI_CHARS) {
    const palette = theme === 'light' ? LIGHT_PALETTE : DARK_PALETTE;
    return renderFastLua(text, palette, matchRanges) + '\n';
  }

  try {
    const hl = getHighlighter();
    const themeName = theme === 'light' ? 'studio-light' : 'studio-dark';
    const { tokens } = hl.codeToTokens(text, {
      lang: 'lua',
      theme: themeName,
    });

    if (!matchRanges) {
      let html = '';
      for (let lineIdx = 0; lineIdx < tokens.length; lineIdx++) {
        const line = tokens[lineIdx];
        for (let tIdx = 0; tIdx < line.length; tIdx++) {
          const tok = line[tIdx];
          const escaped = escapeHtml(tok.content);
          html += tok.color
            ? `<span style="color:${tok.color}">${escaped}</span>`
            : escaped;
        }
        if (lineIdx < tokens.length - 1) html += '\n';
      }
      return html + '\n';
    }

    let html = '';
    let globalOffset = 0;
    let mPtr = 0;
    const { starts, len, activeIndex } = matchRanges;

    for (let lineIdx = 0; lineIdx < tokens.length; lineIdx++) {
      const line = tokens[lineIdx];
      for (let tIdx = 0; tIdx < line.length; tIdx++) {
        const tok = line[tIdx];
        const content = tok.content;
        const tokStart = globalOffset;
        const tokEnd = tokStart + content.length;

        while (mPtr < starts.length && starts[mPtr] + len <= tokStart) {
          mPtr++;
        }

        if (mPtr >= starts.length || starts[mPtr] >= tokEnd) {
          const escaped = escapeHtml(content);
          html += tok.color
            ? `<span style="color:${tok.color}">${escaped}</span>`
            : escaped;
        } else {
          let cursor = tokStart;
          let scan = mPtr;
          while (cursor < tokEnd) {
            if (scan < starts.length && starts[scan] + len <= cursor) {
              scan++;
              continue;
            }
            if (scan >= starts.length || starts[scan] >= tokEnd) {
              const slice = escapeHtml(content.slice(cursor - tokStart));
              html += tok.color
                ? `<span style="color:${tok.color}">${slice}</span>`
                : slice;
              break;
            }
            const mStart = starts[scan];
            const mEnd = mStart + len;
            if (mStart > cursor) {
              const beforeEnd = Math.min(mStart, tokEnd);
              const slice = escapeHtml(
                content.slice(cursor - tokStart, beforeEnd - tokStart)
              );
              html += tok.color
                ? `<span style="color:${tok.color}">${slice}</span>`
                : slice;
              cursor = beforeEnd;
            } else {
              const hitEnd = Math.min(mEnd, tokEnd);
              const slice = escapeHtml(
                content.slice(cursor - tokStart, hitEnd - tokStart)
              );
              const cls =
                scan === activeIndex
                  ? 'ed-match ed-match-active'
                  : 'ed-match';
              const styleAttr = tok.color ? ` style="color:${tok.color}"` : '';
              html += `<mark class="${cls}"${styleAttr}>${slice}</mark>`;
              cursor = hitEnd;
              if (cursor >= mEnd) scan++;
            }
          }
        }
        globalOffset = tokEnd;
      }
      if (lineIdx < tokens.length - 1) {
        html += '\n';
        globalOffset += 1;
      }
    }

    return html + '\n';
  } catch {
    const palette = theme === 'light' ? LIGHT_PALETTE : DARK_PALETTE;
    return renderFastLua(text, palette, matchRanges) + '\n';
  }
}

function renderFastLua(src, palette, matchRanges) {
  if (matchRanges) {
    return renderPlainWithMatches(src, matchRanges);
  }
  let out = '';
  let last = 0;
  let m;
  FAST_LUA_RE.lastIndex = 0;
  while ((m = FAST_LUA_RE.exec(src)) !== null) {
    if (m.index > last) out += escapeHtml(src.slice(last, m.index));
    const tok = m[0];
    let color = null;
    if (m[1] || m[2]) color = palette.comment;
    else if (m[3] || m[4] || m[5]) color = palette.string;
    else if (m[6]) color = palette.number;
    else if (LUA_KEYWORDS.has(tok)) color = palette.keyword;
    else if (LUA_BUILTINS.has(tok)) color = palette.builtin;
    else if (/^\s*\(/.test(src.slice(FAST_LUA_RE.lastIndex, FAST_LUA_RE.lastIndex + 6))) {
      color = palette.func;
    }
    const escaped = escapeHtml(tok);
    out += color ? `<span style="color:${color}">${escaped}</span>` : escaped;
    last = FAST_LUA_RE.lastIndex;
  }
  if (last < src.length) out += escapeHtml(src.slice(last));
  return out;
}

function renderPlainWithMatches(text, matchRanges) {
  if (!matchRanges) return escapeHtml(text);
  const { starts, len, activeIndex } = matchRanges;
  let out = '';
  let last = 0;
  for (let i = 0; i < starts.length; i++) {
    const s = starts[i];
    if (s < last) continue;
    out += escapeHtml(text.slice(last, s));
    const cls = i === activeIndex ? 'ed-match ed-match-active' : 'ed-match';
    out += `<mark class="${cls}">${escapeHtml(text.slice(s, s + len))}</mark>`;
    last = s + len;
  }
  out += escapeHtml(text.slice(last));
  return out;
}
