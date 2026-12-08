import { Lua } from 'wasmoon-lua5.1';
import lua51WasmUrl from 'wasmoon-lua5.1/dist/liblua5.1.wasm?url';
import { generateLuaObfV2 } from './vendor/luaobfv2/engine.js';
import { minifyLua } from './vendor/luaobfv2/minifier.js';

let lua51Promise = null;

function luaLongString(text) {
  let eq = '';
  while (text.includes(`]${eq}]`) || text.endsWith(`]${eq}`)) {
    eq += '=';
  }
  return `[${eq}[\n${text}]${eq}]`;
}

async function getLua51() {
  if (lua51Promise) return lua51Promise;
  lua51Promise = Lua.create({
    customWasmUri: lua51WasmUrl,
    openStandardLibs: true,
  }).catch((err) => {
    lua51Promise = null;
    throw err;
  });
  return lua51Promise;
}

async function compileToLua51Bytecode(source) {
  const lua = await getLua51();
  const hex = await lua.doString(`
    local fn, err = loadstring(${luaLongString(source)}, "=script.lua")
    if not fn then error(err, 0) end
    local bc = string.dump(fn)
    local out = {}
    for i = 1, #bc do
      out[i] = string.format("%02x", string.byte(bc, i))
    end
    return table.concat(out)
  `);
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

self.onmessage = async (event) => {
  const {
    id,
    source = '',
    compressBytecode = true,
    includeDebugLineInfo = false,
    minify = true,
  } = event.data || {};

  try {
    const bytecode = await compileToLua51Bytecode(source);
    let output = generateLuaObfV2(bytecode, {
      compressBytecode,
      includeDebugLineInfo,
    });
    if (minify) {
      output = minifyLua(output);
    }
    self.postMessage({ id, ok: true, output });
  } catch (err) {
    self.postMessage({
      id,
      ok: false,
      error: err?.message || String(err),
    });
  }
};
