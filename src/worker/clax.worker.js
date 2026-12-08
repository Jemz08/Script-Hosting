import { LuaFactory } from 'wasmoon';
import glueWasmUrl from 'wasmoon/dist/glue.wasm?url';

let assetsPromise = null;
let enginePromise = null;
let streamedParts = [];

function luaLongString(text) {
  let level = 0;
  for (;;) {
    const eq = '='.repeat(level);
    const close = `]${eq}]`;
    const tail = `]${eq}`;
    if (!text.includes(close) && !text.endsWith(tail)) {
      return `[${eq}[\n${text}${close}`;
    }
    level++;
  }
}

async function loadAssets() {
  if (assetsPromise) return assetsPromise;
  assetsPromise = (async () => {
    const base = `${self.location.origin}/engines/clax/`;
    const manifestRes = await fetch(`${base}manifest.json`);
    if (!manifestRes.ok) {
      throw new Error(`CLAX V2 manifest load failed (${manifestRes.status})`);
    }
    const manifest = await manifestRes.json();
    const entries = Object.entries(manifest.modules || {});
    const [driverText, ...modTexts] = await Promise.all([
      fetch(`${base}${manifest.driver}`).then((r) => {
        if (!r.ok) throw new Error(`CLAX V2 driver load failed (${r.status})`);
        return r.text();
      }),
      ...entries.map(([, path]) =>
        fetch(`${base}${path}`).then((r) => {
          if (!r.ok) throw new Error(`CLAX V2 module load failed: ${path}`);
          return r.text();
        })
      ),
    ]);
    const modules = {};
    entries.forEach(([name], idx) => {
      modules[name] = modTexts[idx];
    });
    return { driver: driverText, modules };
  })().catch((err) => {
    assetsPromise = null;
    throw err;
  });
  return assetsPromise;
}

function buildModulePrefix(modules) {
  const lines = [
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
    lines.push(`__M[${JSON.stringify(name)}] = ${luaLongString(src)}`);
  }
  return lines.join('\n');
}

async function getEngine() {
  if (enginePromise) return enginePromise;
  enginePromise = (async () => {
    const { driver, modules } = await loadAssets();
    const factory = new LuaFactory(glueWasmUrl);
    const lua = await factory.createEngine({ openStandardLibs: true });
    lua.global.set('__PUSH', (part) => {
      streamedParts.push(String(part));
      return 0;
    });
    lua.global.set('__STEP', () => 0);
    await lua.doString(buildModulePrefix(modules));
    return { lua, driver };
  })().catch((err) => {
    enginePromise = null;
    throw err;
  });
  return enginePromise;
}

function parseFrame(raw) {
  const sep = '\x01';
  const i1 = raw.indexOf(sep);
  if (i1 < 0) return { status: 'ERR', json: null, code: '' };
  const i2 = raw.indexOf(sep, i1 + 1);
  if (i2 < 0) return { status: raw.slice(0, i1), json: null, code: '' };
  const status = raw.slice(0, i1);
  const jsonLen = Number(raw.slice(i1 + 1, i2)) || 0;
  const jsonStart = i2 + 1;
  const jsonStr = raw.slice(jsonStart, jsonStart + jsonLen);
  const code = raw.slice(jsonStart + jsonLen + 1);
  let meta = null;
  try {
    meta = JSON.parse(jsonStr);
  } catch {
    meta = null;
  }
  return { status, meta, code };
}

function decodePct(str) {
  try {
    return decodeURIComponent(String(str || ''));
  } catch {
    return String(str || '');
  }
}

self.onmessage = async (event) => {
  const {
    id,
    source = '',
    preset = 'strong',
    flatten,
    opaque,
    selfmod,
    antidebug,
    integrity,
    seed,
  } = event.data || {};

  try {
    const { lua, driver } = await getEngine();
    streamedParts = [];

    const setup = [
      '__ACTION = "build"',
      '__ENGINE = "auto"',
      `__SRC = ${luaLongString(source)}`,
      '__CODE = ""',
      `__PRESET = ${JSON.stringify(preset)}`,
      `__SEED = ${typeof seed === 'number' ? Math.floor(seed) : -1}`,
      '__MAXSTEPS = 400000000',
      '__SECONDS = 12',
      '__STEPCHUNK = 250000',
      `__FLATTEN = ${flatten === undefined ? 'nil' : flatten ? 1 : 0}`,
      `__OPAQUE = ${opaque === undefined ? 'nil' : opaque ? 1 : 0}`,
      `__SELFMOD = ${selfmod === undefined ? 'nil' : selfmod ? 1 : 0}`,
      `__ANTIDEBUG = ${antidebug === undefined ? 'nil' : antidebug ? 1 : 0}`,
      `__INTEGRITY = ${integrity === undefined ? 'nil' : integrity ? 1 : 0}`,
      '__EXECUTOR = nil',
      '__GETHUI = nil',
      '__ANTIWEBHOOK = nil',
      driver,
    ].join('\n');

    const raw = await lua.doString(setup);
    try {
      await lua.doString('collectgarbage("collect")');
    } catch {}

    const { status, meta, code } = parseFrame(String(raw || ''));
    if (status !== 'OK' || !meta?.ok) {
      const firstErr = meta?.errors?.[0];
      const msg = firstErr
        ? `Line ${firstErr.line}: ${decodePct(firstErr.msg)}`
        : decodePct(meta?.msg || `CLAX V2 failed (${status})`);
      throw new Error(msg);
    }

    const output = meta.streamed ? streamedParts.join('') : code;
    streamedParts = [];
    self.postMessage({ id, ok: true, output });
  } catch (err) {
    streamedParts = [];
    enginePromise = null;
    self.postMessage({
      id,
      ok: false,
      error: err?.message || String(err),
    });
  }
};
