import {
  enforceRateLimit,
  getClientIp,
  requireOwner,
  setNoStoreHeaders,
} from '../_auth.js';
import { redis } from '../_redis.js';
import {
  KEYS_INDEX_KEY,
  KEY_PREFIX_REDIS,
  createKeyRecord,
  getMasterConfig,
  isValidKeyFormat,
  normalizeKeyInput,
  verifyKeyRecord,
} from '../_keys.js';

export default async function handler(req, res) {
  setNoStoreHeaders(res);

  // ---- PUBLIC: Roblox Executor Key Verification ----
  const isVerifyAction =
    req.query?.action === 'verify' || req.body?.action === 'verify';
  if (isVerifyAction && (req.method === 'GET' || req.method === 'POST')) {
    res.setHeader('Access-Control-Allow-Origin', '*');
    const ip = getClientIp(req);
    const allowed = await enforceRateLimit(res, 'key_verify', ip, 45, 60);
    if (!allowed) return;

    const rawKey = req.query?.key ?? req.body?.key ?? '';
    const rawHwid = req.query?.hwid ?? req.body?.hwid ?? '';
    const cfg = await getMasterConfig();
    if (cfg.keySystem?.enabled === false) {
      return res.status(403).json({
        valid: false,
        error: 'Key system is temporarily disabled by the owner',
      });
    }

    const result = await verifyKeyRecord(String(rawKey), String(rawHwid), {
      hwidLock: cfg.keySystem?.hwidLock !== false,
      incrementUsage: true,
    });
    return res.status(result.valid ? 200 : 200).json(result);
  }

  // ---- OWNER-ONLY KEY VAULT MANAGEMENT ----
  const owner = await requireOwner(req, res);
  if (!owner) return;

  if (req.method === 'GET') {
    const allowed = await enforceRateLimit(res, 'keys_list', owner.uid, 60, 60);
    if (!allowed) return;

    const ids = (await redis.zrange(KEYS_INDEX_KEY, 0, 299, { rev: true })) || [];
    if (!ids.length) {
      return res.status(200).json({
        keys: [],
        stats: { total: 0, active: 0, expired: 0, revoked: 0, totalUses: 0 },
      });
    }

    const pipeline = redis.pipeline();
    ids.forEach((k) => pipeline.get(`${KEY_PREFIX_REDIS}${k}`));
    const records = await pipeline.exec();

    const now = Date.now();
    const keys = [];
    let active = 0;
    let expired = 0;
    let revoked = 0;
    let totalUses = 0;

    for (const rec of records) {
      if (!rec || typeof rec !== 'object') continue;
      const isExpired = !rec.lifetime && rec.expiresAt && rec.expiresAt <= now;
      if (rec.revoked) revoked++;
      else if (isExpired) expired++;
      else active++;
      totalUses += Number(rec.uses || 0);
      keys.push({
        key: rec.key,
        tier: rec.tier || 'standard',
        note: rec.note || '',
        createdAt: rec.createdAt || 0,
        expiresAt: rec.expiresAt || null,
        lifetime: Boolean(rec.lifetime),
        revoked: Boolean(rec.revoked),
        expired: Boolean(isExpired),
        hwidBound: Boolean(rec.hwid),
        hwidHint: rec.hwid ? rec.hwid.slice(0, 8) : '',
        uses: Number(rec.uses || 0),
        lastUsedAt: rec.lastUsedAt || null,
      });
    }

    return res.status(200).json({
      keys,
      stats: {
        total: keys.length,
        active,
        expired,
        revoked,
        totalUses,
      },
    });
  }

  if (req.method === 'POST') {
    const allowed = await enforceRateLimit(res, 'keys_create', owner.uid, 40, 60);
    if (!allowed) return;

    const body = req.body || {};
    const cfg = await getMasterConfig();
    const count = Math.max(1, Math.min(25, Math.round(Number(body.count) || 1)));
    const tier = ['standard', 'vip', 'lifetime', 'linkvertise'].includes(body.tier)
      ? body.tier
      : 'standard';
    const lifetime = Boolean(body.lifetime) || tier === 'lifetime';
    const durationHours = Number(body.durationHours) || cfg.keySystem?.durationHours || 24;
    const note = typeof body.note === 'string' ? body.note.slice(0, 120) : '';
    const prefix =
      typeof body.prefix === 'string' && body.prefix.trim()
        ? body.prefix
        : cfg.keySystem?.keyPrefix || 'HUB';

    const created = [];
    for (let i = 0; i < count; i++) {
      const rec = await createKeyRecord({
        prefix,
        tier,
        durationHours,
        lifetime,
        note,
      });
      created.push(rec);
    }

    return res.status(200).json({ ok: true, keys: created });
  }

  if (req.method === 'PATCH') {
    const allowed = await enforceRateLimit(res, 'keys_patch', owner.uid, 60, 60);
    if (!allowed) return;

    const body = req.body || {};
    const key = normalizeKeyInput(body.key);
    if (!isValidKeyFormat(key)) {
      return res.status(400).json({ error: 'Invalid key' });
    }
    const existing = await redis.get(`${KEY_PREFIX_REDIS}${key}`);
    if (!existing || typeof existing !== 'object') {
      return res.status(404).json({ error: 'Key not found' });
    }

    const updated = { ...existing };
    if (body.action === 'revoke') {
      updated.revoked = true;
    } else if (body.action === 'restore') {
      updated.revoked = false;
    } else if (body.action === 'reset_hwid') {
      updated.hwid = null;
    } else if (body.action === 'extend') {
      const hours = Math.max(1, Math.min(8760, Math.round(Number(body.hours) || 24)));
      const base = Math.max(Date.now(), Number(updated.expiresAt || 0));
      updated.lifetime = false;
      updated.expiresAt = base + hours * 3600 * 1000;
    } else {
      return res.status(400).json({ error: 'Unsupported key action' });
    }

    await redis.set(`${KEY_PREFIX_REDIS}${key}`, updated);
    return res.status(200).json({ ok: true, key: updated });
  }

  if (req.method === 'DELETE') {
    const allowed = await enforceRateLimit(res, 'keys_delete', owner.uid, 40, 60);
    if (!allowed) return;

    if (req.query?.purge === 'expired') {
      const ids = (await redis.zrange(KEYS_INDEX_KEY, 0, -1)) || [];
      if (!ids.length) return res.status(200).json({ ok: true, purged: 0 });

      const pipeline = redis.pipeline();
      ids.forEach((k) => pipeline.get(`${KEY_PREFIX_REDIS}${k}`));
      const records = await pipeline.exec();
      const now = Date.now();
      let purged = 0;

      for (let i = 0; i < ids.length; i++) {
        const rec = records[i];
        const shouldRemove =
          !rec ||
          rec.revoked ||
          (!rec.lifetime && rec.expiresAt && rec.expiresAt <= now);
        if (shouldRemove) {
          await redis.del(`${KEY_PREFIX_REDIS}${ids[i]}`);
          await redis.zrem(KEYS_INDEX_KEY, ids[i]);
          purged++;
        }
      }
      return res.status(200).json({ ok: true, purged });
    }

    const key = normalizeKeyInput(req.query?.key || req.body?.key);
    if (!isValidKeyFormat(key)) {
      return res.status(400).json({ error: 'Invalid key' });
    }
    await redis.del(`${KEY_PREFIX_REDIS}${key}`);
    await redis.zrem(KEYS_INDEX_KEY, key);
    return res.status(200).json({ ok: true });
  }

  return res.status(405).json({ error: 'Method not allowed' });
}
