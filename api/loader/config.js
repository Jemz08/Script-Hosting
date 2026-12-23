import { enforceRateLimit, requireOwner } from '../_auth.js';
import { redis } from '../_redis.js';
import {
  MASTER_CONFIG_KEY,
  computeVariantConfigHash,
  getMasterConfig,
  normalizeMasterConfig,
  redactMasterConfigForOwner,
  resolveRequestOrigin,
} from '../_keys.js';
import { buildNucleusLoaderLua } from '../_loader-template.js';

export default async function handler(req, res) {
  const owner = await requireOwner(req, res);
  if (!owner) return;

  if (req.method === 'GET') {
    const allowed = await enforceRateLimit(res, 'loader_cfg_get', owner.uid, 60, 60);
    if (!allowed) return;

    const cfg = await getMasterConfig();
    const origin = resolveRequestOrigin(req);

    const freeHash = computeVariantConfigHash(cfg, 'free');
    const keyedHash = computeVariantConfigHash(cfg, 'keyed');

    const preview = req.query.preview;
    if (preview === 'free' || preview === 'keyed') {
      const lua = buildNucleusLoaderLua(cfg, preview, origin);
      return res.status(200).json({
        variant: preview,
        lua,
        configHash: preview === 'keyed' ? keyedHash : freeHash,
      });
    }

    return res.status(200).json({
      config: redactMasterConfigForOwner(cfg),
      origin,
      hashes: {
        free: freeHash,
        keyed: keyedHash,
      },
      staleObfuscation: {
        free: Boolean(
          cfg.free.obfuscatedCode &&
            cfg.free.obfuscatedHash &&
            cfg.free.obfuscatedHash !== freeHash
        ),
        keyed: Boolean(
          cfg.keyed.obfuscatedCode &&
            cfg.keyed.obfuscatedHash &&
            cfg.keyed.obfuscatedHash !== keyedHash
        ),
      },
    });
  }

  if (req.method === 'POST') {
    const allowed = await enforceRateLimit(res, 'loader_cfg_save', owner.uid, 40, 60);
    if (!allowed) return;

    const existing = await getMasterConfig();
    const body = req.body || {};

    // Allow publishing or clearing an obfuscated loader build without re-sending entire config
    if (body.action === 'publish_obfuscated') {
      const variant = body.variant === 'keyed' ? 'keyed' : 'free';
      const code = typeof body.code === 'string' ? body.code : '';
      if (!code.trim()) {
        return res.status(400).json({ error: 'Protected Lua payload is required' });
      }
      if (Buffer.byteLength(code, 'utf8') > 6 * 1024 * 1024) {
        return res.status(413).json({ error: 'Protected loader payload is too large' });
      }
      const next = {
        ...existing,
        [variant]: {
          ...existing[variant],
          obfuscatedCode: code,
          obfuscatedEngine: String(body.engine || 'protected').slice(0, 32),
          obfuscatedAt: Date.now(),
          obfuscatedHash: computeVariantConfigHash(existing, variant),
        },
        updatedAt: Date.now(),
      };
      await redis.set(MASTER_CONFIG_KEY, next);
      return res.status(200).json({
        ok: true,
        config: redactMasterConfigForOwner(next),
        staleObfuscation: {
          free: Boolean(
            next.free.obfuscatedCode &&
              next.free.obfuscatedHash !== computeVariantConfigHash(next, 'free')
          ),
          keyed: Boolean(
            next.keyed.obfuscatedCode &&
              next.keyed.obfuscatedHash !== computeVariantConfigHash(next, 'keyed')
          ),
        },
      });
    }

    if (body.action === 'clear_obfuscated') {
      const variant = body.variant === 'keyed' ? 'keyed' : 'free';
      const next = {
        ...existing,
        [variant]: {
          ...existing[variant],
          obfuscatedCode: null,
          obfuscatedEngine: null,
          obfuscatedAt: null,
          obfuscatedHash: null,
        },
        updatedAt: Date.now(),
      };
      await redis.set(MASTER_CONFIG_KEY, next);
      return res.status(200).json({
        ok: true,
        config: redactMasterConfigForOwner(next),
        staleObfuscation: { free: false, keyed: false },
      });
    }

    const next = normalizeMasterConfig({ ...body, updatedAt: Date.now() }, existing);
    const freeHash = computeVariantConfigHash(next, 'free');
    const keyedHash = computeVariantConfigHash(next, 'keyed');

    await redis.set(MASTER_CONFIG_KEY, next);

    return res.status(200).json({
      ok: true,
      config: redactMasterConfigForOwner(next),
      hashes: { free: freeHash, keyed: keyedHash },
      staleObfuscation: {
        free: Boolean(
          next.free.obfuscatedCode &&
            next.free.obfuscatedHash &&
            next.free.obfuscatedHash !== freeHash
        ),
        keyed: Boolean(
          next.keyed.obfuscatedCode &&
            next.keyed.obfuscatedHash &&
            next.keyed.obfuscatedHash !== keyedHash
        ),
      },
    });
  }

  return res.status(405).json({ error: 'Method not allowed' });
}

export const config = {
  api: {
    bodyParser: {
      sizeLimit: '8mb',
    },
  },
};
