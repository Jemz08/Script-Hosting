import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { LuaFactory } from 'wasmoon';
import { Lua as Lua51 } from 'wasmoon-lua5.1';
import { generateLuaObfV2 } from './luaobfv2/engine.js';
import { minifyLua } from './luaobfv2/minifier.js';

const ENGINES_ROOT = path.dirname(fileURLToPath(import.meta.url));

function luaLongString(text) {
  let eq = '';
  while (text.includes(`]${eq}]`) || text.endsWith(`]${eq}`)) {
    eq += '=';
  }
  return `[${eq}[\n${text}]${eq}]`;
}

// ============================================================================
// 1. PROMETHEUS (Wasmoon Lua 5.4)
// ============================================================================
const PROM_REPOS = ['levno-710/Prometheus', 'prometheus-lua/Prometheus'];
let promSourcesPromise = null;

async function fetchPrometheusSources() {
  if (promSourcesPromise) return promSourcesPromise;
  promSourcesPromise = (async () => {
    for (const repo of PROM_REPOS) {
      try {
        const listRes = await fetch(
          `https://data.jsdelivr.com/v1/packages/gh/${repo}@master?structure=flat`
        );
        if (!listRes.ok) continue;
        const data = await listRes.json();
        const files = (data.files || []).filter(
          (f) => f.name && f.name.startsWith('/src/') && f.name.endsWith('.lua')
        );
        if (!files.length) continue;

        const sources = {};
        const cdn = `https://cdn.jsdelivr.net/gh/${repo}@master/`;
        let idx = 0;
        const pull = async () => {
          while (idx < files.length) {
            const rel = files[idx++].name.replace(/^\//, '');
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
      } catch {
        continue;
      }
    }
    throw new Error('Could not load Prometheus sources');
  })().catch((err) => {
    promSourcesPromise = null;
    throw err;
  });
  return promSourcesPromise;
}

async function runPrometheus(source, options = {}) {
  const sources = await fetchPrometheusSources();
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

  const preset = ['Minify', 'Weak', 'Medium', 'Strong'].includes(options.preset)
    ? options.preset
    : 'Medium';
  const luaVersion = options.luaVersion === 'Lua51' ? 'Lua51' : 'LuaU';
  const prettyPrint = Boolean(options.prettyPrint);
  const seed = crypto.randomInt(1, 2147483646);

  const lua = await new LuaFactory().createEngine({ openStandardLibs: true });
  try {
    const res = await lua.doString(`
_G.arg = _G.arg or {}
${preload}
if not math.log10 then math.log10 = function(v) return math.log(v, 10) end end
if not os.getenv then os.getenv = function() return nil end end
local Prometheus = require("prometheus")
Prometheus.Logger.logLevel = Prometheus.Logger.LogLevel.Warn
Prometheus.colors.enabled = false
Prometheus.Logger.debugCallback = function() end
Prometheus.Logger.logCallback = function() end
Prometheus.Logger.warnCallback = function() end
Prometheus.Logger.errorCallback = function() end
local ok, outOrErr = xpcall(function()
  local config = {}
  for k, v in pairs(Prometheus.Presets[${JSON.stringify(preset)}]) do config[k] = v end
  config.LuaVersion = ${JSON.stringify(luaVersion)}
  config.PrettyPrint = ${prettyPrint ? 'true' : 'false'}
  config.Seed = ${seed}
  return Prometheus.Pipeline:fromConfig(config):apply(${luaLongString(source)}, "script.lua")
end, debug.traceback)
return { ok = ok, output = ok and outOrErr or "", error = ok and "" or outOrErr }
`);
    if (!res || res.ok === false) {
      throw new Error(String(res?.error || 'Prometheus obfuscation failed'));
    }
    return String(res.output || '');
  } finally {
    try {
      lua.global.close();
    } catch {}
  }
}

// ============================================================================
// 2. LuaRN v3.2 (Pure JS VM Compiler)
// ============================================================================
let luarnReadyPromise = null;

async function ensureLuaRN() {
  if (luarnReadyPromise) return luarnReadyPromise;
  luarnReadyPromise = (async () => {
    await import('./luarn/vm-compiler.js');
    await import('./luarn/browser-engine.js');
    const engine = globalThis.LuaRNObfuscator;
    if (!engine) throw new Error('LuaRN engine unavailable');
    await engine.initialize();
    return engine;
  })().catch((err) => {
    luarnReadyPromise = null;
    throw err;
  });
  return luarnReadyPromise;
}

async function runLuaRN(source, options = {}) {
  const engine = await ensureLuaRN();
  const protection = [1, 2, 3].includes(Number(options.protection))
    ? Number(options.protection)
    : 2;
  const uniqueOutput = options.uniqueOutput !== false;
  return await engine.obfuscate(source, { protection, uniqueOutput });
}

// ============================================================================
// 3. CLAX V2 (Wasmoon Lua 5.4 + 26 local Lua modules)
// ============================================================================
let claxAssetsPromise = null;

async function loadClaxAssets() {
  if (claxAssetsPromise) return claxAssetsPromise;
  claxAssetsPromise = (async () => {
    const dir = path.join(ENGINES_ROOT, 'clax');
    const manifest = JSON.parse(
      await fs.readFile(path.join(dir, 'manifest.json'), 'utf8')
    );
    const driver = await fs.readFile(path.join(dir, manifest.driver), 'utf8');
    const modules = {};
    for (const [name, rel] of Object.entries(manifest.modules || {})) {
      modules[name] = await fs.readFile(path.join(dir, rel), 'utf8');
    }
    const prefixLines = [
      '__M = {}',
      '__C = {}',
      'local __real = require',
      'function require(n)',
      '  local v = __C[n]',
      '  if v ~= nil then return v end',
      '  local s = __M[n]',
      '  if not s then return __real(n) end',
      '  local fn, err = load(s, "@" .. n)',
      '  if not fn then error(err, 0) end',
      '  v = fn()',
      '  if v == nil then v = true end',
      '  __C[n] = v',
      '  return v',
      'end',
    ];
    for (const [name, src] of Object.entries(modules)) {
      prefixLines.push(`__M[${JSON.stringify(name)}] = ${luaLongString(src)}`);
    }
    return { driver, prefix: prefixLines.join('\n') };
  })().catch((err) => {
    claxAssetsPromise = null;
    throw err;
  });
  return claxAssetsPromise;
}

function parseClaxFrame(raw) {
  const sep = '\x01';
  const i1 = raw.indexOf(sep);
  if (i1 < 0) return { status: 'ERR', meta: null, code: '' };
  const i2 = raw.indexOf(sep, i1 + 1);
  if (i2 < 0) return { status: raw.slice(0, i1), meta: null, code: '' };
  const status = raw.slice(0, i1);
  const jlen = Number(raw.slice(i1 + 1, i2)) || 0;
  const jsonStart = i2 + 1;
  let meta = null;
  try {
    meta = JSON.parse(raw.slice(jsonStart, jsonStart + jlen));
  } catch {}
  return { status, meta, code: raw.slice(jsonStart + jlen + 1) };
}

async function runClax(source, options = {}) {
  const { driver, prefix } = await loadClaxAssets();
  const preset = ['fast', 'normal', 'strong'].includes(options.preset)
    ? options.preset
    : 'strong';
  const seed = crypto.randomInt(1, 2147483646);
  const parts = [];

  const lua = await new LuaFactory().createEngine({ openStandardLibs: true });
  try {
    lua.global.set('__PUSH', (part) => {
      parts.push(String(part));
      return 0;
    });
    lua.global.set('__STEP', () => 0);
    await lua.doString(prefix);

    const raw = await lua.doString(
      [
        '__ACTION = "build"',
        '__ENGINE = "auto"',
        `__SRC = ${luaLongString(source)}`,
        '__CODE = ""',
        `__PRESET = ${JSON.stringify(preset)}`,
        `__SEED = ${seed}`,
        '__MAXSTEPS = 400000000',
        '__SECONDS = 12',
        '__STEPCHUNK = 250000',
        `__FLATTEN = ${options.flatten === undefined ? 'nil' : options.flatten ? 1 : 0}`,
        `__OPAQUE = ${options.opaque === undefined ? 'nil' : options.opaque ? 1 : 0}`,
        `__SELFMOD = ${options.selfmod === undefined ? 'nil' : options.selfmod ? 1 : 0}`,
        `__ANTIDEBUG = ${options.antidebug === undefined ? 'nil' : options.antidebug ? 1 : 0}`,
        `__INTEGRITY = ${options.integrity === undefined ? 'nil' : options.integrity ? 1 : 0}`,
        '__EXECUTOR = nil',
        '__GETHUI = nil',
        '__ANTIWEBHOOK = nil',
        driver,
      ].join('\n')
    );

    const { status, meta, code } = parseClaxFrame(String(raw || ''));
    if (status !== 'OK' || !meta?.ok) {
      const firstErr = meta?.errors?.[0];
      const msg = firstErr
        ? `Line ${firstErr.line}: ${decodeURIComponent(firstErr.msg || '')}`
        : decodeURIComponent(meta?.msg || `CLAX V2 failed (${status})`);
      throw new Error(msg);
    }
    return meta.streamed ? parts.join('') : code;
  } finally {
    try {
      lua.global.close();
    } catch {}
  }
}

// ============================================================================
// 4. ZeroLua v10.1 (Wasmoon Lua 5.4 + 110 local Lua modules)
// ============================================================================
const ZEROLUA_BANNER = `--[[\n  Protected with ZeroLua v10.1\n--]]\n\n`;
let zeroluaPreloadPromise = null;

async function loadZeroLuaPreload() {
  if (zeroluaPreloadPromise) return zeroluaPreloadPromise;
  zeroluaPreloadPromise = (async () => {
    const dir = path.join(ENGINES_ROOT, 'zerolua');
    const manifest = JSON.parse(
      await fs.readFile(path.join(dir, 'manifest.json'), 'utf8')
    );
    const chunks = [];
    for (const [name, rel] of Object.entries(manifest.modules || {})) {
      const src = await fs.readFile(path.join(dir, rel), 'utf8');
      chunks.push(
        `package.preload[${JSON.stringify(name)}] = function(...)
  local fn, err = load(${luaLongString(src)}, ${JSON.stringify('@/src/' + rel)}, "t")
  if not fn then error(err) end
  return fn(...)
end`
      );
    }
    return chunks.join('\n');
  })().catch((err) => {
    zeroluaPreloadPromise = null;
    throw err;
  });
  return zeroluaPreloadPromise;
}

async function runZeroLua(source, options = {}) {
  const preload = await loadZeroLuaPreload();
  const profileLevel = ['SAFE', 'PERFORMANCE', 'BALANCED', 'EXTREME'].includes(
    options.profileLevel
  )
    ? options.profileLevel
    : 'EXTREME';
  const luaVersion = options.luaVersion === 'Lua51' ? 'Lua51' : 'LuaU';
  const prettyPrint = Boolean(options.prettyPrint);
  const seed = crypto.randomInt(1, 2147483645);

  const lua = await new LuaFactory().createEngine({ openStandardLibs: true });
  try {
    const res = await lua.doString(`
_G.arg = _G.arg or {}
${preload}
if not math.log10 then math.log10 = function(v) return math.log(v, 10) end end
local ZeroLua = require("zerolua")
ZeroLua.Logger.logLevel = ZeroLua.Logger.LogLevel.Warn
ZeroLua.colors.enabled = false
ZeroLua.Logger.debugCallback = function() end
ZeroLua.Logger.logCallback = function() end
ZeroLua.Logger.warnCallback = function() end
ZeroLua.Logger.errorCallback = function(...)
  local parts = {}
  for i = 1, select("#", ...) do parts[#parts + 1] = tostring(select(i, ...)) end
  error(table.concat(parts, " "))
end
local ok, outOrErr = xpcall(function()
  local presetTbl = ZeroLua.Presets["Zero Lua"]
  local config = {}
  for k, v in pairs(presetTbl) do config[k] = v end
  local steps = {}
  for i, s in ipairs(presetTbl.Steps or {}) do
    local settings = {}
    for k, v in pairs(s.Settings or {}) do settings[k] = v end
    if s.Name == "Vmify" then
      settings.profileLevel = ${JSON.stringify(profileLevel)}
      settings.rawSeed = ${seed}
      settings.seed = ${seed}
    end
    steps[i] = { Name = s.Name, Settings = settings }
  end
  config.Steps = steps
  config.LuaVersion = ${JSON.stringify(luaVersion)}
  config.PrettyPrint = ${prettyPrint ? 'true' : 'false'}
  config.Seed = tostring(${seed})
  config.rawSeed = ${seed}
  return ZeroLua.Pipeline:fromConfig(config):apply(${luaLongString(source)}, "script.lua")
end, debug.traceback)
return { ok = ok, output = ok and outOrErr or "", error = ok and "" or outOrErr }
`);
    if (!res || res.ok === false) {
      throw new Error(String(res?.error || 'ZeroLua obfuscation failed'));
    }
    const body = String(res.output || '');
    return body ? ZEROLUA_BANNER + body : '';
  } finally {
    try {
      lua.global.close();
    } catch {}
  }
}

// ============================================================================
// 5. LuaObfuscatorV2 (Real Lua 5.1 WASM + FiOne VM + luamin)
// ============================================================================
async function runLuaObfV2(source, options = {}) {
  const lua51 = await Lua51.create({ openStandardLibs: true });
  let bytecode;
  try {
    const hex = await lua51.doString(`
      local fn, err = loadstring(${luaLongString(source)}, "=script.lua")
      if not fn then error(err, 0) end
      local bc = string.dump(fn)
      local out = {}
      for i = 1, #bc do
        out[i] = string.format("%02x", string.byte(bc, i))
      end
      return table.concat(out)
    `);
    bytecode = new Uint8Array(hex.length / 2);
    for (let i = 0; i < bytecode.length; i++) {
      bytecode[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
  } finally {
    try {
      lua51.global.close();
    } catch {}
  }

  let output = generateLuaObfV2(bytecode, {
    compressBytecode: options.compressBytecode !== false,
    includeDebugLineInfo: Boolean(options.includeDebugLineInfo),
  });
  if (options.minify !== false) {
    output = minifyLua(output);
  }
  return output;
}

export async function runServerObfuscation(engineId, source, options = {}) {
  if (engineId === 'prometheus') return runPrometheus(source, options);
  if (engineId === 'luarn') return runLuaRN(source, options);
  if (engineId === 'clax') return runClax(source, options);
  if (engineId === 'zerolua') return runZeroLua(source, options);
  if (engineId === 'luaobfv2') return runLuaObfV2(source, options);
  throw new Error(`Unknown obfuscator engine: ${engineId}`);
}
