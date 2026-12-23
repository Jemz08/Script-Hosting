/**
 * AegisVM Entry Point.
 *
 * Compiles Lua 5.1 / Roblox Luau source via wasmoon-lua5.1 (with automatic Luau
 * syntax fallback preprocessing) into AegisVM's proprietary rolling-key polymorphic
 * register virtual machine.
 */

import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Lua as Lua51 } from 'wasmoon-lua5.1';
import { preprocessLuauToLua51 } from './luau-prep.js';
import { readLua51Chunk } from './lua51-reader.js';
import { compileToAegisPayload } from './compiler.js';
import { emitAegisLua } from './emitter.js';

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const WASMOON51_WASM_PATH = path.join(THIS_DIR, '..', 'wasm', 'liblua5.1.wasm');

function luaLongString(text) {
  let eq = '';
  while (text.includes(`]${eq}]`) || text.endsWith(`]${eq}`)) {
    eq += '=';
  }
  return `[${eq}[\n${text}]${eq}]`;
}

async function compileSourceToLua51Bytes(source) {
  const lua51 = await Lua51.create({
    openStandardLibs: true,
    customWasmUri: WASMOON51_WASM_PATH,
  });

  const tryDump = async (code) => {
    const res = await lua51.doString(`
      local fn, err = loadstring(${luaLongString(code)}, "=aegis")
      if not fn then return { ok = false, err = tostring(err) } end
      local bc = string.dump(fn)
      local out = {}
      for i = 1, #bc do
        out[i] = string.format("%02x", string.byte(bc, i))
      end
      return { ok = true, hex = table.concat(out) }
    `);
    return res;
  };

  try {
    // Fast path: compile directly as Lua 5.1 (exact semantics, zero preprocessing risk)
    let res = await tryDump(source);

    // Fallback: if Lua 5.1 syntax error (e.g. Luau +=, 1_000, 0b1010), normalize & retry
    if (!res || !res.ok) {
      const normalized = preprocessLuauToLua51(source);
      if (normalized !== source) {
        const retry = await tryDump(normalized);
        if (retry && retry.ok) {
          res = retry;
        }
      }
    }

    if (!res || !res.ok) {
      throw new Error(res?.err || 'Lua syntax error');
    }

    const hex = String(res.hex || '');
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return bytes;
  } finally {
    try {
      lua51.global.close();
    } catch {}
  }
}

export async function runAegisVM(source, options = {}) {
  if (typeof source !== 'string' || !source.trim()) {
    throw new Error('Lua source is required');
  }
  const lua51Bytes = await compileSourceToLua51Bytes(source);
  const rootProto = readLua51Chunk(lua51Bytes);
  const compiled = compileToAegisPayload(rootProto, options);
  return emitAegisLua(compiled);
}
