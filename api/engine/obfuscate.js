import { enforceRateLimit, requireOwner } from '../_auth.js';
import { LIMITS } from '../_redis.js';
import { runServerObfuscation } from '../../engines/run-obfuscate.js';

const ALLOWED_ENGINES = new Set([
  'aegisvm',
  'prometheus',
  'luarn',
  'clax',
  'zerolua',
  'luaobfv2',
]);

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const owner = await requireOwner(req, res);
  if (!owner) return;

  const allowed = await enforceRateLimit(res, 'engine_obf', owner.uid, 25, 60);
  if (!allowed) return;

  const { engine = 'prometheus', source, options = {} } = req.body || {};
  if (!ALLOWED_ENGINES.has(engine)) {
    return res.status(400).json({ error: 'Unsupported obfuscator engine' });
  }
  if (typeof source !== 'string' || !source.trim()) {
    return res.status(400).json({ error: 'Lua source is required' });
  }
  if (Buffer.byteLength(source, 'utf8') > LIMITS.OWNER_MAX_CODE_BYTES) {
    return res.status(413).json({ error: 'Source exceeds maximum size limit' });
  }

  try {
    const output = await runServerObfuscation(engine, source, options || {});
    return res.status(200).json({ ok: true, engine, output });
  } catch (err) {
    return res.status(422).json({
      ok: false,
      error: err?.message || 'Obfuscation failed',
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
