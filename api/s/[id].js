import { enforceRateLimit, getClientIp, verifyFirebaseIdToken } from '../_auth.js';
import { isValidScriptId, redis } from '../_redis.js';
import {
  getMasterConfig,
  isScriptKeyLocked,
  resolveRequestOrigin,
  verifyKeyRecord,
} from '../_keys.js';

export default async function handler(req, res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Cache-Control', 'public, max-age=0, must-revalidate');

  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    return res.status(405).send('-- method not allowed');
  }

  const allowed = await enforceRateLimit(
    res,
    'public_raw',
    getClientIp(req),
    180,
    60
  );
  if (!allowed) return;

  res.setHeader('Content-Type', 'text/plain; charset=utf-8');

  const { id } = req.query;
  if (!isValidScriptId(id)) {
    return res.status(400).send('-- invalid id');
  }

  const [script, masterCfg] = await Promise.all([
    redis.get(`script:${id}`),
    getMasterConfig(),
  ]);
  if (!script) {
    return res.status(404).send('-- script not found');
  }

  // Anti-crack protection: scripts assigned exclusively to the Key-Gated Loader
  // cannot be dumped via direct /api/s/:id without a valid server-verified key
  // (or an authenticated Owner preview request).
  if (isScriptKeyLocked(id, masterCfg)) {
    res.setHeader('Cache-Control', 'no-store, max-age=0');
    let ownerAllowed = false;
    const authHeader = req.headers.authorization || '';
    if (authHeader.startsWith('Bearer ')) {
      try {
        const user = await verifyFirebaseIdToken(authHeader.slice(7).trim());
        ownerAllowed = Boolean(user?.isOwner);
      } catch {}
    }

    if (!ownerAllowed) {
      const rawKey = String(req.query.key || '').trim();
      const rawHwid = String(req.query.hwid || '').trim();
      if (!rawKey) {
        const origin = resolveRequestOrigin(req);
        return res
          .status(403)
          .send(`-- ACCESS_DENIED: Key required. Get a key at ${origin}/key`);
      }
      const check = await verifyKeyRecord(rawKey, rawHwid, {
        hwidLock: masterCfg.keySystem?.hwidLock !== false,
        incrementUsage: false,
      });
      if (!check.valid) {
        return res
          .status(403)
          .send(`-- ACCESS_DENIED: ${check.error || 'Invalid or expired key'}`);
      }
    }
  }

  return res.status(200).send(script.code);
}
