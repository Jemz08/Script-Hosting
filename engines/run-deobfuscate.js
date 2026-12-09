import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { LuaFactory } from 'wasmoon';
import { LuauState } from 'luau-web';

const ENGINES_ROOT = path.dirname(fileURLToPath(import.meta.url));
const WASMOON_WASM_PATH = path.join(ENGINES_ROOT, 'wasm', 'glue.wasm');

function luaLongString(text) {
  let eq = '';
  while (text.includes(`]${eq}]`) || text.endsWith(`]${eq}`)) {
    eq += '=';
  }
  return `[${eq}[\n${text}]${eq}]`;
}

// ============================================================================
// 1. PROMETHEUS DEOBFUSCATOR V2 (Wasmoon Lua 5.4 + bundled local sources)
// ============================================================================
let deobSourcesPromise = null;

async function fetchPrometheusDeobSources() {
  if (deobSourcesPromise) return deobSourcesPromise;
  deobSourcesPromise = fs
    .readFile(path.join(ENGINES_ROOT, 'prometheus-deob', 'sources.json'), 'utf8')
    .then((raw) => JSON.parse(raw))
    .catch((err) => {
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

  const lua = await new LuaFactory(WASMOON_WASM_PATH).createEngine({ openStandardLibs: true });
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

local Pipeline = require("deob.pipeline")
local Enums = require("prometheus.enums")
local UnwrapFunction = require("deob.steps.UnwrapFunction")
local ConstantArrayDecode = require("deob.steps.ConstantArrayDecode")
local FoldNumbers = require("deob.steps.FoldNumbers")
local EnvNormalize = require("deob.steps.EnvNormalize")
local FoldConcats = require("deob.steps.FoldConcats")
local UndoSplitStrings = require("deob.steps.UndoSplitStrings")
local UndoEncryptStrings = require("deob.steps.UndoEncryptStrings")
local UndoProxifyLocals = require("deob.steps.UndoProxifyLocals")
local Cleanup = require("deob.steps.CleanupObfuscatorScaffold")
local UndoVmify = require("deob.steps.UndoVmify")
local DynamicTrace = require("deob.steps.DynamicTrace")

local src = ${luaLongString(source)}
local ok, outOrErr = xpcall(function()
  local function buildPipeline(luaVer)
    local p = Pipeline:new({ LuaVersion = luaVer, PrettyPrint = true })
      :add(UnwrapFunction:new())
      :add(ConstantArrayDecode:new())
      :add(FoldNumbers:new())
      :add(EnvNormalize:new())
      :add(FoldConcats:new())
      :add(UndoSplitStrings:new())
      :add(UndoEncryptStrings:new())
      :add(UndoProxifyLocals:new())
      :add(Cleanup:new())
      :add(UndoVmify:new())
      :add(DynamicTrace:new({ level = "prints" }))
    p.source = src
    return p:apply(src)
  end
  local okU, res = pcall(buildPipeline, Enums.LuaVersion.LuaU)
  if not okU then
    res = buildPipeline(Enums.LuaVersion.Lua51)
  end
  res = tostring(res or ""):gsub("\\\\(%d%d%d)", function(d)
    local n = tonumber(d)
    if n and n >= 32 and n <= 126 and n ~= 34 and n ~= 39 and n ~= 92 then
      return string.char(n)
    end
    return "\\\\" .. d
  end)
  return res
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

// ============================================================================
// 3. LURAPH v15 / v14.x (Remote Python+Luau devirtualizer OR server Luau WASM sandbox)
// ============================================================================
const LURAPH_HEADER_RE = /This file was protected using Luraph Obfuscator v(\d+)(?:\.(\d+))?/;
const LURAPH_HEADER_LINE_RE =
  /\s*--[ \t]*This file was protected using Luraph Obfuscator v[\d.]+[ \t]*\[https?:\/\/lura\.ph\/?\]/;

let luraphRuntimePromise = null;
async function getLuraphRuntime() {
  if (luraphRuntimePromise) return luraphRuntimePromise;
  const dir = path.join(ENGINES_ROOT, 'luraph');
  luraphRuntimePromise = Promise.all([
    fs.readFile(path.join(dir, 'envlog.luau'), 'utf8'),
    fs.readFile(path.join(dir, 'unicode_data.luau'), 'ascii'),
    fs.readFile(path.join(dir, 'roblox_api.luau'), 'ascii'),
    fs.readFile(path.join(dir, 'datatypes.luau'), 'utf8'),
  ])
    .then(([envlog, unicodeData, robloxApi, datatypes]) => ({
      envlog: envlog.replace('--!nocheck', ''),
      unicodeData: unicodeData.replace('--!nocheck', ''),
      robloxApi: robloxApi.replace('--!nocheck', ''),
      datatypes: datatypes.replace('--!nocheck', ''),
    }))
    .catch((err) => {
      luraphRuntimePromise = null;
      throw err;
    });
  return luraphRuntimePromise;
}

function restoreLuraphHeaderNewline(source) {
  const m = LURAPH_HEADER_LINE_RE.exec(source);
  if (m) {
    const end = m.index + m[0].length;
    const next = source[end];
    if (next && next !== '\n' && next !== '\r') {
      return source.slice(0, end) + '\n' + source.slice(end).replace(/^[ \t]+/, '');
    }
  }
  return source;
}

function detectLuraphLabel(source) {
  const head = source.slice(0, 500);
  const m = LURAPH_HEADER_RE.exec(head);
  if (m) return `Luraph v${m[1]}${m[2] ? `.${m[2]}` : ''}`;
  const trimmed = source.trimStart().slice(0, 4000);
  if (trimmed.startsWith('return setmetatable({') && source.slice(0, 200000).includes('LPH')) {
    return 'Luraph v15';
  }
  if (trimmed.startsWith('return({') || trimmed.startsWith('return(function()')) {
    return 'Luraph v14.x';
  }
  return 'Luau Sandbox Trace';
}

function tidyLuraphOutput(rawBody) {
  let res = rawBody
    .replace(/\x00CHUNK \S+\n[0-9a-f]*\n/g, '')
    .replace(/\x00(?:PROTOS|FORCE|P2D|TRIGGER|P2DMISS)[^\n]*\n?/g, '')
    .replace(/^[^\S\n]*--@\d+[^\n]*\n?/gm, '');

  const lines = res.split('\n');
  const clean = [];
  let inMetaList = false;

  for (const line of lines) {
    const trimmed = line.trim();
    if (
      trimmed.startsWith('-- URLs requested:') ||
      trimmed.startsWith('-- remotes fired/invoked:') ||
      trimmed.startsWith('-- non-standard globals touched:') ||
      trimmed.startsWith('-- anti-tamper trap')
    ) {
      inMetaList = true;
      continue;
    }
    if (inMetaList) {
      if (trimmed.startsWith('--   ') || trimmed === '--') continue;
      inMetaList = false;
    }
    if (
      trimmed.startsWith('-- [envlog]') ||
      trimmed.startsWith('-- isfolder(') ||
      trimmed.startsWith('-- isfile(') ||
      trimmed.startsWith('-- identifyexecutor(') ||
      trimmed.startsWith('-- condition:') ||
      trimmed.startsWith('-- loadstring() of') ||
      trimmed.startsWith('-- run status:') ||
      /^--\s*\d+\s+statements recorded/.test(trimmed)
    ) {
      continue;
    }
    clean.push(line);
  }

  let outLines = clean.join('\n').replace(/^\n+/, '').split('\n');
  let cut = 0;
  for (let i = 0; i < Math.min(outLines.length, 120); i++) {
    if (
      outLines[i].includes('Path2D:GetTangentOnCurveArcLength') ||
      outLines[i].includes('ScreenGui:Destroy()')
    ) {
      cut = i + 1;
    }
  }
  if (cut > 0) {
    outLines = outLines.slice(cut);
  }
  return outLines.join('\n').replace(/^\n+/, '').trimEnd();
}

async function runLuraphDeob(source) {
  const serviceUrl = (process.env.LURAPH_API_URL || '').replace(/\/+$/, '');
  if (serviceUrl) {
    const headers = { 'Content-Type': 'application/json' };
    if (process.env.LURAPH_API_SECRET) {
      headers.Authorization = `Bearer ${process.env.LURAPH_API_SECRET}`;
    }
    const upstream = await fetch(`${serviceUrl}/deobfuscate`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ source }),
    });
    const data = await upstream.json().catch(() => ({}));
    if (!upstream.ok || !data.ok) {
      throw new Error(data.error || `Luraph service failed (${upstream.status})`);
    }
    return { mode: 'full', output: String(data.output || '') };
  }

  const normalized = restoreLuraphHeaderNewline(
    String(source).replace(/\r\n/g, '\n').replace(/\r/g, '\n')
  );
  const detected = detectLuraphLabel(normalized);
  const rt = await getLuraphRuntime();

  const loadstringShim = `
local __host_ls = __HOST_LOADSTRING
function loadstring(src, name)
  local r = __host_ls(tostring(src or ""), tostring(name or "=loadstring"))
  if type(r) == "function" then return r end
  return nil, tostring(r)
end
`;

  const harness = [
    loadstringShim,
    `local __SOURCE = ${luaLongString(normalized)}`,
    'local __CONFIG = { time_budget = 18, max_stmts = 150000, max_block = 20000, executor = "Wave", heartbeat = false }',
    'local __P2D = {}',
    'local __CHUNKS = {}',
    `local __UNICODE = (function()\n${rt.unicodeData}\nend)()`,
    `local __ROBLOX = (function()\n${rt.robloxApi}\nend)()`,
    `__ROBLOX.datatypes = (function()\n${rt.datatypes}\nend)()`,
    rt.envlog,
  ].join('\n');

  const MAX_CAPTURE_BYTES = 12 * 1024 * 1024;
  let capturedBytes = 0;
  const captured = [];

  let state;
  state = await LuauState.createAsync({
    print: (...args) => {
      if (capturedBytes >= MAX_CAPTURE_BYTES) return;
      const line = args.map((a) => String(a)).join('\t');
      if (line.startsWith('\x00HB')) return;
      capturedBytes += line.length + 1;
      captured.push(line);
    },
    __HOST_LOADSTRING: (src, name) => {
      try {
        return state.loadstring(String(src), String(name || '=loadstring'), false);
      } catch (err) {
        return String(err?.message || err || 'loadstring error');
      }
    },
  });

  try {
    const fn = await state.loadstring(harness, 'luraph_harness', true);
    try {
      await fn();
    } catch (err) {
      if (captured.length === 0) {
        throw new Error(`Luraph Luau sandbox halted: ${err?.message || err}`);
      }
    }
  } finally {
    try {
      state.destroy();
    } catch {}
  }

  const fullOut = captured.join('\n').replace(/\r\n/g, '\n');
  const match = /\x00ENVLOG-BEGIN\n([\s\S]*?)\x00ENVLOG-END/.exec(fullOut);
  if (!match) {
    throw new Error(
      'Luraph sandbox finished without producing a trace. For full Python SCCP/CFG devirtualization, deploy services/luraph and set LURAPH_API_URL.'
    );
  }

  const rawBody = match[1];
  const cleaned = tidyLuraphOutput(rawBody);
  if (cleaned) {
    return {
      mode: 'wasm-sandbox',
      detected,
      output: `-- Deobfuscated with ${detected} (Server Luau Sandbox)\n\n${cleaned}\n`,
    };
  }

  const fallback = rawBody
    .replace(/\x00CHUNK \S+\n[0-9a-f]*\n/g, '')
    .replace(/\x00(?:PROTOS|FORCE|P2D|TRIGGER|P2DMISS)[^\n]*\n?/g, '')
    .replace(/^[^\S\n]*--@\d+[^\n]*\n?/gm, '')
    .trim();

  if (!fallback) {
    throw new Error(
      `No observable output was emitted by ${detected} in sandbox mode. Deploy services/luraph & set LURAPH_API_URL for full CFG devirtualization.`
    );
  }

  return {
    mode: 'wasm-sandbox',
    detected,
    output: `-- ${detected} (Server Luau Sandbox Trace)\n\n${fallback}\n`,
  };
}

export async function runServerDeobfuscation(engineId, source) {
  if (engineId === 'moonveil') return runMoonVeilDeob(source);
  if (engineId === 'luraph') return runLuraphDeob(source);
  return runPrometheusDeob(source);
}
