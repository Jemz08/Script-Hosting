import { LuauState } from 'luau-web';

const ENTRY_RE =
  /(?:=\(function|local function [A-Za-z_]\w*)\(([A-Za-z_]\w*),([A-Za-z_]\w*)\)\1=([A-Za-z_]\w*)\(\1\)/;
const CHUNK_RE =
  /local\s+[\w,\s]+=\s*(?:type|getmetatable|pairs|bit32\s*\.\s*bxor)(?:\s*,\s*(?:type|getmetatable|pairs|bit32\s*\.\s*bxor)){3}/;
const VERSION_RE = /MoonVeil Obfuscator v([\d.]+)/;

let preludePromise = null;

async function getPrelude() {
  if (preludePromise) return preludePromise;
  preludePromise = fetch(`${self.location.origin}/engines/moonveil/dump_prelude.luau`)
    .then((r) => {
      if (!r.ok) throw new Error(`Failed to load MoonVeil prelude (${r.status})`);
      return r.text();
    })
    .catch((err) => {
      preludePromise = null;
      throw err;
    });
  return preludePromise;
}

function splitSource(src) {
  const m = CHUNK_RE.exec(src);
  if (!m) return { pre: '', chunk: src };
  return { pre: src.slice(0, m.index), chunk: src.slice(m.index) };
}

function patchVmEntry(src, maxLayers = 6) {
  const { chunk } = splitSource(src);
  const m = ENTRY_RE.exec(chunk);
  if (!m) return null;
  const a = m[1];
  const b = m[2];
  const end = m.index + m[0].length;
  const hook = ` __MVHOOK(${a},${b},${maxLayers}) `;
  return chunk.slice(0, end) + hook + chunk.slice(end);
}

function hexToString(hex) {
  const clean = hex.replace(/\s+/g, '');
  const bytes = new Uint8Array(Math.floor(clean.length / 2));
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
}

function parseDumpValue(tok) {
  if (!tok) return null;
  const tag = tok[0];
  const rest = tok.slice(1);
  if (tag === 'z') return null;
  if (tag === 'T') return true;
  if (tag === 'F') return false;
  if (tag === 'n') {
    if (rest === 'nan') return NaN;
    if (rest === 'inf') return Infinity;
    if (rest === '-inf') return -Infinity;
    return Number(rest);
  }
  if (tag === 's') return hexToString(rest);
  if (tag === 't') return { __ref: 't', id: Number(rest) };
  if (tag === 'f') return { __ref: 'f', id: Number(rest) };
  return { __ref: 'u', raw: rest };
}

function parseDumpLayers(outputText) {
  const marker = '@@MVDUMP_BEGIN';
  const parts = outputText.split(marker);
  const layers = [];
  for (let i = 1; i < parts.length; i++) {
    const endIdx = parts[i].indexOf('@@MVDUMP_END');
    if (endIdx < 0) continue;
    const block = parts[i].slice(0, endIdx);
    const lines = block.split(/\r?\n/);
    const rawTables = new Map();
    let root = null;

    for (let li = 1; li < lines.length; li++) {
      const ln = lines[li];
      if (ln.startsWith('R ')) {
        root = parseDumpValue(ln.slice(2));
      } else if (ln.startsWith('T ')) {
        const toks = ln.split(' ');
        const tid = Number(toks[1]);
        const entries = [];
        for (let j = 2; j < toks.length; j++) {
          const eq = toks[j].indexOf('=');
          if (eq < 0) continue;
          entries.push([
            parseDumpValue(toks[j].slice(0, eq)),
            parseDumpValue(toks[j].slice(eq + 1)),
          ]);
        }
        rawTables.set(tid, entries);
      }
    }

    const strings = new Set();
    const numbers = new Set();
    for (const entries of rawTables.values()) {
      for (const [k, v] of entries) {
        if (typeof k === 'string' && k.length > 0) strings.add(k);
        if (typeof v === 'string' && v.length > 0) strings.add(v);
        if (typeof v === 'number' && Number.isFinite(v)) numbers.add(v);
      }
    }

    layers.push({
      tableCount: rawTables.size,
      root,
      strings: Array.from(strings),
      numbersCount: numbers.size,
    });
  }
  return layers;
}

function isReadableString(s) {
  if (!s || s.length > 500) return false;
  let printable = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if ((c >= 32 && c <= 126) || c === 9 || c === 10) printable++;
  }
  return printable / s.length >= 0.85;
}

function decodeLuaStringEscapes(raw) {
  return raw
    .replace(/\\(\d{1,3})/g, (_, d) => String.fromCharCode(Number(d) & 0xff))
    .replace(/\\x([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
    .replace(/\\n/g, '\n')
    .replace(/\\r/g, '\r')
    .replace(/\\t/g, '\t')
    .replace(/\\\\/g, '\\')
    .replace(/\\"/g, '"')
    .replace(/\\'/g, "'");
}

function tryInlineLoadstrings(src) {
  let count = 0;
  const out = src.replace(
    /loadstring\s*\(\s*("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')\s*\)\s*\(\s*\)/g,
    (full, lit) => {
      const inner = decodeLuaStringEscapes(lit.slice(1, -1));
      if (!inner.trim()) return full;
      count++;
      return `(function()\n${inner}\nend)()`;
    }
  );
  return { out, count };
}

self.onmessage = async (event) => {
  const { id, source = '' } = event.data || {};
  const text = String(source).replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const versionMatch = VERSION_RE.exec(text);
  const version = versionMatch ? versionMatch[1] : null;
  const patched = patchVmEntry(text, 6);

  if (!patched) {
    // Non-VM script: perform safe constant loadstring inlining & escape cleanup
    const { out, count } = tryInlineLoadstrings(text);
    if (count > 0) {
      self.postMessage({
        id,
        ok: true,
        mode: 'browser-clean',
        output: `-- MoonVeil browser pass: inlined ${count} constant loadstring call(s)\n-- Tip: connect MOONVEIL_API_URL (services/moonveil) for full .NET AST deobfuscation\n\n${out}`,
      });
      return;
    }
    self.postMessage({
      id,
      ok: false,
      error:
        'No MoonVeil VM entry point detected in browser mode. For full MoonVeil 1.4.5 source & VM decompilation, deploy services/moonveil and set MOONVEIL_API_URL in Vercel.',
    });
    return;
  }

  let state = null;
  try {
    const prelude = await getPrelude();
    const captured = [];
    state = await LuauState.createAsync({
      print: (...args) => {
        captured.push(args.map((a) => String(a)).join('\t'));
      },
    });

    const combined = `${prelude}\n${patched}`;
    const fn = await state.loadstring(combined, 'moonveil_dump', true);
    try {
      await fn();
    } catch (runErr) {
      const msg = String(runErr?.message || runErr || '');
      if (!msg.includes('__MVDUMP_DONE') && captured.length === 0) {
        throw new Error(`Luau VM dump halted: ${msg}`);
      }
    }

    const dumpText = captured.join('\n');
    const layers = parseDumpLayers(dumpText);
    if (layers.length === 0) {
      throw new Error(
        'MoonVeil VM entry ran in Luau WASM but emitted no dump layers. Deploy services/moonveil and configure MOONVEIL_API_URL for full C# decompilation.'
      );
    }

    const programLayer = layers[layers.length - 1];
    const readableStrings = programLayer.strings.filter(isReadableString);
    const urls = readableStrings.filter((s) => /^https?:\/\//i.test(s));
    const embeddedLua = readableStrings.filter(
      (s) =>
        s.length > 24 &&
        (/\blocal\s+[A-Za-z_]/.test(s) || /\bfunction\s*\(/.test(s))
    );

    const lines = [
      `-- ============================================================================`,
      `-- MoonVeil ${version || '1.4.5'} — In-Browser Luau WASM VM Layer Extraction`,
      `-- Layers extracted: ${layers.length} | Program tables: ${programLayer.tableCount} | Strings: ${readableStrings.length}`,
      `-- Note: For full CFG/AST Lua source reconstruction, deploy services/moonveil`,
      `--       and set MOONVEIL_API_URL in your Vercel environment variables.`,
      `-- ============================================================================`,
      '',
    ];

    if (urls.length > 0) {
      lines.push('-- Detected URLs:');
      urls.forEach((u) => lines.push(`--   ${u}`));
      lines.push('');
    }

    if (embeddedLua.length > 0) {
      lines.push('-- Extracted embedded Lua snippets:');
      embeddedLua.forEach((snippet, i) => {
        lines.push(`-- [Snippet ${i + 1}]`);
        lines.push(snippet);
        lines.push('');
      });
    }

    lines.push('-- Decoded VM constant strings (final program layer):');
    readableStrings.slice(0, 400).forEach((s) => {
      lines.push(`--   ${JSON.stringify(s)}`);
    });
    if (readableStrings.length > 400) {
      lines.push(`--   ... (+${readableStrings.length - 400} more strings)`);
    }

    self.postMessage({
      id,
      ok: true,
      mode: 'browser-dump',
      layers: layers.length,
      output: lines.join('\n') + '\n',
    });
  } catch (err) {
    self.postMessage({
      id,
      ok: false,
      error: err?.message || String(err),
    });
  } finally {
    try {
      state?.destroy();
    } catch {}
  }
};
