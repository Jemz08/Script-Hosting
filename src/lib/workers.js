import PrometheusWorker from '../worker/prometheus.worker.js?worker';
import LuaRNWorker from '../worker/luarn.worker.js?worker';
import ClaxWorker from '../worker/clax.worker.js?worker';
import ZeroLuaWorker from '../worker/zerolua.worker.js?worker';
import LuaObfV2Worker from '../worker/luaobfv2.worker.js?worker';
import PrometheusDeobWorker from '../worker/deobfuscator.worker.js?worker';
import MoonVeilWorker from '../worker/moonveil.worker.js?worker';

const WORKER_FACTORIES = {
  'obf:prometheus': () => new PrometheusWorker(),
  'obf:luarn': () => new LuaRNWorker(),
  'obf:clax': () => new ClaxWorker(),
  'obf:zerolua': () => new ZeroLuaWorker(),
  'obf:luaobfv2': () => new LuaObfV2Worker(),
  'deob:prometheus': () => new PrometheusDeobWorker(),
  'deob:moonveil': () => new MoonVeilWorker(),
};

const pool = new Map();

function getChannel(key) {
  if (pool.has(key)) return pool.get(key);
  const factory = WORKER_FACTORIES[key];
  if (!factory) throw new Error(`Unknown worker engine: ${key}`);

  const worker = factory();
  const pending = new Map();
  let reqId = 0;

  worker.addEventListener('message', (e) => {
    const { id } = e.data || {};
    const entry = pending.get(id);
    if (!entry) return;
    pending.delete(id);
    if (e.data.ok) entry.resolve(e.data);
    else entry.reject(new Error(e.data.error || 'Worker task failed'));
  });

  worker.addEventListener('error', (e) => {
    for (const entry of pending.values()) {
      entry.reject(new Error(e.message || 'Worker runtime error'));
    }
    pending.clear();
    pool.delete(key);
  });

  const channel = {
    call(payload) {
      return new Promise((resolve, reject) => {
        const id = ++reqId;
        pending.set(id, { resolve, reject });
        worker.postMessage({ id, ...payload });
      });
    },
  };

  pool.set(key, channel);
  return channel;
}

export function runObfuscation(engineId, source, options = {}) {
  if (engineId === 'prometheus') {
    return getChannel('obf:prometheus').call({
      source,
      filename: 'script.lua',
      preset: options.preset || 'Medium',
      luaVersion: options.luaVersion || 'LuaU',
      prettyPrint: Boolean(options.prettyPrint),
      seed: Math.floor(Math.random() * 2147483646) + 1,
    });
  }

  if (engineId === 'luarn') {
    return getChannel('obf:luarn').call({
      source,
      protection: options.protection ?? 2,
      uniqueOutput: options.uniqueOutput !== false,
    });
  }

  if (engineId === 'clax') {
    return getChannel('obf:clax').call({
      source,
      preset: options.preset || 'strong',
      flatten: options.flatten,
      opaque: options.opaque,
      selfmod: options.selfmod,
      antidebug: options.antidebug,
      integrity: options.integrity,
      seed: Math.floor(Math.random() * 2147483646) + 1,
    });
  }

  if (engineId === 'zerolua') {
    return getChannel('obf:zerolua').call({
      source,
      profileLevel: options.profileLevel || 'EXTREME',
      luaVersion: options.luaVersion || 'LuaU',
      prettyPrint: Boolean(options.prettyPrint),
    });
  }

  if (engineId === 'luaobfv2') {
    return getChannel('obf:luaobfv2').call({
      source,
      compressBytecode: options.compressBytecode !== false,
      includeDebugLineInfo: Boolean(options.includeDebugLineInfo),
      minify: options.minify !== false,
    });
  }

  throw new Error(`Unsupported obfuscator engine: ${engineId}`);
}

export async function runDeobfuscation(engineId, source, password = '') {
  if (engineId === 'moonveil') {
    // 1. Try full .NET 10 + Luau MoonVeil service via Vercel API if configured
    try {
      const res = await fetch('/api/deobfuscate/moonveil', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-edit-password': password || '',
        },
        body: JSON.stringify({ source }),
      });
      if (res.ok) {
        const ct = res.headers.get('content-type') || '';
        if (ct.includes('application/json')) {
          const data = await res.json();
          if (data.ok && typeof data.output === 'string') {
            return { ok: true, mode: 'full', output: data.output };
          }
          if (!data.unconfigured && data.error) {
            throw new Error(data.error);
          }
        }
      }
    } catch (err) {
      // Only rethrow real service errors; fall back to in-browser Luau WASM if unconfigured/offline
      if (
        err instanceof Error &&
        !/failed to fetch|network|json|unexpected token/i.test(err.message)
      ) {
        throw err;
      }
    }

    // 2. Fallback: in-browser Luau WebAssembly VM layer dumper & extractor
    return getChannel('deob:moonveil').call({ source });
  }

  return getChannel('deob:prometheus').call({ source });
}
