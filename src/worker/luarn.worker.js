import './vendor/luarn/vm-compiler.js';
import './vendor/luarn/browser-engine.js';

let initPromise = null;

async function ensureReady() {
  if (initPromise) return initPromise;
  initPromise = (async () => {
    const engine = globalThis.LuaRNObfuscator;
    if (!engine) throw new Error('LuaRN engine failed to attach');
    await engine.initialize();
    return engine;
  })().catch((err) => {
    initPromise = null;
    throw err;
  });
  return initPromise;
}

self.onmessage = async (event) => {
  const { id, source, protection = 2, uniqueOutput = true } = event.data || {};
  try {
    const engine = await ensureReady();
    const output = await engine.obfuscate(source, {
      protection,
      uniqueOutput: uniqueOutput !== false,
    });
    self.postMessage({ id, ok: true, output });
  } catch (err) {
    self.postMessage({
      id,
      ok: false,
      error: err?.message || String(err),
    });
  }
};
