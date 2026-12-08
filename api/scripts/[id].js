import { enforceRateLimit, requireUser } from '../_auth.js';
import { isValidScriptId, redis } from '../_redis.js';
import { isScriptOwnedBy } from './index.js';

export default async function handler(req, res) {
  const user = await requireUser(req, res);
  if (!user) return;

  const { id } = req.query;
  if (!isValidScriptId(id)) {
    return res.status(400).json({ error: 'Invalid script id' });
  }

  const allowed = await enforceRateLimit(res, 'script_item', user.uid, 90, 60);
  if (!allowed) return;

  const existing = await redis.get(`script:${id}`);
  if (!existing || !isScriptOwnedBy(existing, user)) {
    // Always return 404 so crackers cannot probe valid script IDs owned by others
    return res.status(404).json({ error: 'Script not found' });
  }

  if (req.method === 'GET') {
    const { ownerUid, ...safeScript } = existing;
    return res.status(200).json({ script: safeScript });
  }

  if (req.method === 'DELETE') {
    await redis.del(`script:${id}`);
    await redis.zrem(`scripts:user:${user.uid}`, id);
    if (user.isOwner) {
      await redis.zrem('scripts:index', id);
    }
    return res.status(200).json({ ok: true });
  }

  return res.status(405).json({ error: 'Method not allowed' });
}
