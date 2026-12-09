import { enforceRateLimit, requireOwner } from '../_auth.js';
import { LIMITS } from '../_redis.js';
import { runServerDeobfuscation } from '../../engines/run-deobfuscate.js';

const ALLOWED_ENGINES = new Set(['prometheus', 'moonveil', 'luraph']);

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const owner = await requireOwner(req, res);
  if (!owner) return;

  const allowed = await enforceRateLimit(res, 'engine_deob', owner.uid, 25, 60);
  if (!allowed) return;

  const { engine = 'prometheus', source } = req.body || {};
  if (!ALLOWED_ENGINES.has(engine)) {
    return res.status(400).json({ error: 'Unsupported deobfuscator engine' });
  }
  if (typeof source !== 'string' || !source.trim()) {
    return res.status(400).json({ error: 'Lua source is required' });
  }
  if (Buffer.byteLength(source, 'utf8') > LIMITS.OWNER_MAX_CODE_BYTES) {
    return res.status(413).json({ error: 'Source exceeds maximum size limit' });
  }

  try {
    const result = await runServerDeobfuscation(engine, source);
    return res.status(200).json({
      ok: true,
      engine,
      mode: result.mode || 'full',
      layers: result.layers,
      detected: result.detected,
      output: result.output,
    });
  } catch (err) {
    return res.status(422).json({
      ok: false,
      error: err?.message || 'Deobfuscation failed',
    });
  }
}

export const config = {
  api: {
    bodyParser: {
      sizeLimit: '10mb',
    },
  },
};
