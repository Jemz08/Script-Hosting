import { LuaFactory } from 'wasmoon';
import glueWasmUrl from 'wasmoon/dist/glue.wasm?url';

const BANNER = `--[[
  Protected with ZeroLua v10.1
--]]\n\n`;

let bootstrapPromise = null;

function luaLongString(text) {
  let eq = '';
  while (text.includes(`]${eq}]`) || text.endsWith(`]${eq}`)) {
    eq += '=';
  }
  return `[${eq}[\n${text}]${eq}]`;
}

function makeRandomSeed() {
  const buf = new Uint32Array(1);
  self.crypto.getRandomValues(buf);
  return (buf[0] % 2147483645) + 1;
}

async function getBootstrap() {
  if (bootstrapPromise) return bootstrapPromise;
  bootstrapPromise = (async () => {
    const base = `${self.location.origin}/engines/zerolua/`;
    const manifestRes = await fetch(`${base}manifest.json`);
    if (!manifestRes.ok) {
      throw new Error(`ZeroLua manifest load failed (${manifestRes.status})`);
    }
    const manifest = await manifestRes.json();
    const entries = Object.entries(manifest.modules || {});
    const sources = {};
    const CONCURRENCY = 12;
    let cursor = 0;

    async function pull() {
      while (cursor < entries.length) {
        const [name, relPath] = entries[cursor++];
        const r = await fetch(`${base}${relPath}`);
        if (!r.ok) throw new Error(`ZeroLua module load failed: ${name}`);
        sources[name] = await r.text();
      }
    }

    await Promise.all(Array.from({ length: CONCURRENCY }, pull));

    return Object.entries(sources)
      .map(([name, src]) => {
        const chunk = `@/src/${name.split('.').join('/')}.lua`;
        return `package.preload[${JSON.stringify(name)}] = function(...)
  local fn, err = load(${luaLongString(src)}, ${JSON.stringify(chunk)}, "t")
  if not fn then error(err) end
  return fn(...)
end`;
      })
      .join('\n');
  })().catch((err) => {
    bootstrapPromise = null;
    throw err;
  });
  return bootstrapPromise;
}

self.onmessage = async (event) => {
  const {
    id,
    source = '',
    profileLevel = 'EXTREME',
    luaVersion = 'LuaU',
    prettyPrint = false,
  } = event.data || {};

  let lua = null;
  try {
    const preload = await getBootstrap();
    const factory = new LuaFactory(glueWasmUrl);
    lua = await factory.createEngine({ openStandardLibs: true });
    const seed = makeRandomSeed();

    const script = `
_G.arg = _G.arg or {}
${preload}

local logs = {}
local function pushLog(level, ...)
  local parts = {}
  for i = 1, select("#", ...) do
    parts[#parts + 1] = tostring(select(i, ...))
  end
  logs[#logs + 1] = { level = level, message = table.concat(parts, " ") }
end

if not math.log10 then
  math.log10 = function(v) return math.log(v, 10) end
end

local ZeroLua = require("zerolua")
ZeroLua.Logger.logLevel = ZeroLua.Logger.LogLevel.Info
ZeroLua.colors.enabled = false
ZeroLua.Logger.debugCallback = function(...) pushLog("debug", ...) end
ZeroLua.Logger.logCallback = function(...) pushLog("info", ...) end
ZeroLua.Logger.warnCallback = function(...) pushLog("warn", ...) end
ZeroLua.Logger.errorCallback = function(...)
  pushLog("error", ...)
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

return {
  ok = ok,
  output = ok and outOrErr or "",
  error = ok and "" or outOrErr,
  logs = logs,
}
`;

    const result = await lua.doString(script);
    if (!result || result.ok === false) {
      throw new Error(String(result?.error || 'ZeroLua obfuscation failed'));
    }
    const body = String(result.output || '');
    self.postMessage({
      id,
      ok: true,
      output: body ? BANNER + body : '',
      logs: result.logs || [],
    });
  } catch (err) {
    self.postMessage({
      id,
      ok: false,
      error: err?.message || String(err),
    });
  } finally {
    try {
      lua?.global?.close();
    } catch {}
  }
};
