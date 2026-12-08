import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { LuaFactory } from 'wasmoon';
import { LuauState } from 'luau-web';

const ENGINES_ROOT = path.dirname(fileURLToPath(import.meta.url));

function luaLongString(text) {
  let eq = '';
  while (text.includes(`]${eq}]`) || text.endsWith(`]${eq}`)) {
    eq += '=';
  }
  return `[${eq}[\n${text}]${eq}]`;
}

// ============================================================================
// 1. PROMETHEUS DEOBFUSCATOR V2 (Wasmoon Lua 5.4)
// ============================================================================
const DEOB_REPO = '0x251/Prometheus-DeobfuscatorV2';
let deobSourcesPromise = null;

async function fetchPrometheusDeobSources() {
  if (deobSourcesPromise) return deobSourcesPromise;
  deobSourcesPromise = (async () => {
    const res = await fetch(
      `https://data.jsdelivr.com/v1/packages/gh/${DEOB_REPO}@main?structure=flat`
    );
    if (!res.ok) throw new Error(`Deobfuscator list failed (${res.status})`);
    const data = await res.json();
    const files = (data.files || [])
      .filter((f) => f.name && f.name.startsWith('/src/') && f.name.endsWith('.lua'))
      .map((f) => f.name.replace(/^\//, ''));
    if (!files.length) throw new Error('No Lua sources found for Prometheus Deobfuscator');

    const sources = {};
    const cdn = `https://cdn.jsdelivr.com/gh/${DEOB_REPO}@main/`;
    let idx = 0;
    const pull = async () => {
      while (idx < files.length) {
        const rel = files[idx++];
        const r = await fetch(cdn + rel);
        if (!r.ok) throw new Error(`fetch ${rel} (${r.status})`);
        const mod = rel
          .replace(/^src\//, '')
          .replace(/\.lua$/, '')
          .split('/')
          .join('.');
        sources[mod] = await r.text();
      }
    };
    await Promise.all(Array.from({ length: 8 }, pull));
    return sources;
  })().catch((err) => {
    deobSourcesPromise = null;
    throw err;
  });
  return deobSourcesPromise;
}

async function runPrometheusDeob(source) {
  const sources = await fetchPrometheusDeobSources();
  const preload = Object.entries(sources)
    .map(([name, src]) => {
      const chunk = `@/src/${name.split('.').join('/')}.lua`;
      return `package.preload[${JSON.stringify(name)}] = function(...)
  local c, e = load(${luaLongString(src)}, ${JSON.stringify(chunk)}, "t")
  if not c then error(e) end
  return c(...)
end`;
    })
    .join('\n');

  const lua = await new LuaFactory().createEngine({ openStandardLibs: true });
  try {
    const res = await lua.doString(`
_G.arg = _G.arg or {}
${preload}
if not game then game = { GetService = function() return {} end } end
if not workspace then workspace = {} end
if not Instance then Instance = { new = function() return {} end } end
if not task then
  task = {
    wait = function() end,
    spawn = function(f) if f then pcall(f) end end,
    delay = function(_, f) if f then pcall(f) end end,
  }
end
if not Enum then Enum = {} end
if not math.log10 then math.log10 = function(v) return math.log(v, 10) end end
if not os.getenv then os.getenv = function() return nil end end

local Deob = require("deob.pipeline")
local ok, outOrErr = xpcall(function()
  return Deob.run(${luaLongString(source)})
end, debug.traceback)
return { ok = ok, output = ok and outOrErr or "", error = ok and "" or outOrErr }
`);
    if (!res || res.ok === false) {
      throw new Error(String(res?.error || 'Prometheus deobfuscation failed'));
    }
    return { mode: 'full', output: String(res.output || '') };
  } finally {
    try {
      lua.global.close();
    } catch {}
  }
}

// ============================================================================
// 2. MOONVEIL 1.4.5 (Remote C# + Luau service OR server-side Luau WASM extractor)
// ============================================================================
const ENTRY_RE =
  /(?:=\(function|local function [A-Za-z_]\w*)\(([A-Za-z_]\w*),([A-Za-z_]\w*)\)\1=([A-Za-z_]\w*)\(\1\)/;
const CHUNK_RE =
  /local\s+[\w,\s]+=\s*(?:type|getmetatable|pairs|bit32\s*\.\s*bxor)(?:\s*,\s*(?:type|getmetatable|pairs|bit32\s*\.\s*bxor)){3}/;
const VERSION_RE = /MoonVeil Obfuscator v([\d.]+)/;

let mvPreludePromise = null;
async function getMoonVeilPrelude() {
  if (mvPreludePromise) return mvPreludePromise;
  mvPreludePromise = fs
    .readFile(path.join(ENGINES_ROOT, 'moonveil', 'dump_prelude.luau'), 'utf8')
    .catch((err) => {
      mvPreludePromise = null;
      throw err;
    });
  return mvPreludePromise;
}

function patchMoonVeilVm(src, maxLayers = 6) {
  const cm = CHUNK_RE.exec(src);
  const chunk = cm ? src.slice(cm.index) : src;
  const m = ENTRY_RE.exec(chunk);
  if (!m) return null;
  const end = m.index + m[0].length;
  return `${chunk.slice(0, end)} __MVHOOK(${m[1]},${m[2]},${maxLayers}) ${chunk.slice(end)}`;
}

function hexToUtf8(hex) {
  const clean = hex.replace(/\s+/g, '');
  const bytes = Buffer.from(clean, 'hex');
  return bytes.toString('utf8');
}

function parseDumpLayers(dumpText) {
  const parts = dumpText.split('@@MVDUMP_BEGIN');
  const layers = [];
  for (let i = 1; i < parts.length; i++) {
    const endIdx = parts[i].indexOf('@@MVDUMP_END');
    if (endIdx < 0) continue;
    const lines = parts[i].slice(0, endIdx).split(/\r?\n/);
    const strings = new Set();
    let tableCount = 0;
    for (let li = 1; li < lines.length; li++) {
      const ln = lines[li];
      if (!ln.startsWith('T ')) continue;
      tableCount++;
      const toks = ln.split(' ');
      for (let j = 2; j < toks.length; j++) {
        const eq = toks[j].indexOf('=');
        if (eq < 0) continue;
        const k = toks[j].slice(0, eq);
        const v = toks[j].slice(eq + 1);
        if (k.startsWith('s') && k.length > 1) strings.add(hexToUtf8(k.slice(1)));
        if (v.startsWith('s') && v.length > 1) strings.add(hexToUtf8(v.slice(1)));
      }
    }
    layers.push({ tableCount, strings: Array.from(strings) });
  }
  return layers;
}

function isReadable(s) {
  if (!s || s.length > 500) return false;
  let ok = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if ((c >= 32 && c <= 126) || c === 9 || c === 10) ok++;
  }
  return ok / s.length >= 0.85;
}

function decodeEscapes(raw) {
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

async function runMoonVeilDeob(source) {
  const serviceUrl = (process.env.MOONVEIL_API_URL || '').replace(/\/+$/, '');
  if (serviceUrl) {
    const headers = { 'Content-Type': 'application/json' };
    if (process.env.MOONVEIL_API_SECRET) {
      headers.Authorization = `Bearer ${process.env.MOONVEIL_API_SECRET}`;
    }
    const upstream = await fetch(`${serviceUrl}/deobfuscate`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ source }),
    });
    const data = await upstream.json().catch(() => ({}));
    if (!upstream.ok || !data.ok) {
      throw new Error(data.error || `MoonVeil service failed (${upstream.status})`);
    }
    return { mode: 'full', output: String(data.output || '') };
  }

  // Fallback: server-side Luau WebAssembly VM layer extraction
  const text = String(source).replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const version = VERSION_RE.exec(text)?.[1] || '1.4.5';
  const patched = patchMoonVeilVm(text, 6);

  if (!patched) {
    let count = 0;
    const cleaned = text.replace(
      /loadstring\s*\(\s*("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')\s*\)\s*\(\s*\)/g,
      (full, lit) => {
        const inner = decodeEscapes(lit.slice(1, -1));
        if (!inner.trim()) return full;
        count++;
        return `(function()\n${inner}\nend)()`;
      }
    );
    if (count > 0) {
      return {
        mode: 'wasm-clean',
        output: `-- MoonVeil server pass: inlined ${count} constant loadstring call(s)\n-- Set MOONVEIL_API_URL (services/moonveil) for full .NET AST deobfuscation\n\n${cleaned}`,
      };
    }
    throw new Error(
      'No MoonVeil VM entry found. Deploy services/moonveil and set MOONVEIL_API_URL in Vercel for full MoonVeil 1.4.5 source & VM decompilation.'
    );
  }

  const prelude = await getMoonVeilPrelude();
  const captured = [];
  const state = await LuauState.createAsync({
    print: (...args) => captured.push(args.map((a) => String(a)).join('\t')),
  });
  try {
    const fn = await state.loadstring(`${prelude}\n${patched}`, 'mv_dump', true);
    try {
      await fn();
    } catch (err) {
      const msg = String(err?.message || err || '');
      if (!msg.includes('__MVDUMP_DONE') && captured.length === 0) {
        throw new Error(`MoonVeil Luau VM dump halted: ${msg}`);
      }
    }
  } finally {
    try {
      state.destroy();
    } catch {}
  }

  const layers = parseDumpLayers(captured.join('\n'));
  if (!layers.length) {
    throw new Error(
      'MoonVeil VM ran in Luau WASM but emitted no layers. Configure MOONVEIL_API_URL for full C# decompilation.'
    );
  }

  const last = layers[layers.length - 1];
  const readable = last.strings.filter(isReadable);
  const urls = readable.filter((s) => /^https?:\/\//i.test(s));
  const embedded = readable.filter(
    (s) => s.length > 24 && (/\blocal\s+[A-Za-z_]/.test(s) || /\bfunction\s*\(/.test(s))
  );

  const out = [
    `-- ============================================================================`,
    `-- MoonVeil ${version} — Server Luau WASM VM Layer Extraction`,
    `-- Layers: ${layers.length} | Program tables: ${last.tableCount} | Strings: ${readable.length}`,
    `-- For full C# CFG/AST reconstruction, deploy services/moonveil & set MOONVEIL_API_URL.`,
    `-- ============================================================================`,
    '',
  ];
  if (urls.length) {
    out.push('-- Detected URLs:');
    urls.forEach((u) => out.push(`--   ${u}`));
    out.push('');
  }
  if (embedded.length) {
    out.push('-- Extracted embedded Lua snippets:');
    embedded.forEach((s, idx) => {
      out.push(`-- [Snippet ${idx + 1}]`, s, '');
    });
  }
  out.push('-- Decoded VM constant strings:');
  readable.slice(0, 400).forEach((s) => out.push(`--   ${JSON.stringify(s)}`));
  if (readable.length > 400) {
    out.push(`--   ... (+${readable.length - 400} more strings)`);
  }

  return { mode: 'wasm-dump', layers: layers.length, output: out.join('\n') + '\n' };
}

export async function runServerDeobfuscation(engineId, source) {
  if (engineId === 'moonveil') return runMoonVeilDeob(source);
  return runPrometheusDeob(source);
}
