import { enforceRateLimit, getClientIp } from '../_auth.js';
import { isValidScriptId, redis } from '../_redis.js';
import {
  getMasterConfig,
  resolveRequestOrigin,
  verifyKeyRecord,
} from '../_keys.js';
import { buildNucleusLoaderLua } from '../_loader-template.js';

export default async function handler(req, res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Cache-Control', 'no-store, max-age=0');

  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    return res.status(405).send('-- method not allowed');
  }

  const ip = getClientIp(req);
  const allowed = await enforceRateLimit(res, 'loader_serve', ip, 120, 60);
  if (!allowed) return;

  res.setHeader('Content-Type', 'text/plain; charset=utf-8');

  const variant = String(req.query.variant || '').toLowerCase();
  const cfg = await getMasterConfig();
  const origin = resolveRequestOrigin(req);

  if (variant === 'free') {
    if (cfg.free?.enabled === false) {
      return res
        .status(403)
        .send('-- Free Master Loader is currently disabled by the owner.');
    }
    const lua =
      cfg.free?.obfuscatedCode && cfg.free.obfuscatedCode.trim()
        ? cfg.free.obfuscatedCode
        : buildNucleusLoaderLua(cfg, 'free', origin);
    return res.status(200).send(lua);
  }

  if (variant === 'keyed') {
    if (cfg.keyed?.enabled === false) {
      return res
        .status(403)
        .send('-- Key-Gated Master Loader is currently disabled by the owner.');
    }
    const lua =
      cfg.keyed?.obfuscatedCode && cfg.keyed.obfuscatedCode.trim()
        ? cfg.keyed.obfuscatedCode
        : buildNucleusLoaderLua(cfg, 'keyed', origin);
    return res.status(200).send(lua);
  }

  if (variant === 'run') {
    const scriptId = String(req.query.id || '').trim();
    const rawKey = String(req.query.key || '').trim();
    const rawHwid = String(req.query.hwid || '').trim();

    if (!scriptId) {
      return res.status(200).send('-- ACCESS_DENIED: Missing script id');
    }

    const verify = await verifyKeyRecord(rawKey, rawHwid, {
      hwidLock: cfg.keySystem?.hwidLock !== false,
      incrementUsage: false,
    });
    if (!verify.valid) {
      return res
        .status(200)
        .send(`-- ACCESS_DENIED: ${verify.error || 'Valid key required'}`);
    }

    const entry = (cfg.keyed?.scripts || []).find((s) => s.id === scriptId);
    if (!entry) {
      return res
        .status(200)
        .send('-- ACCESS_DENIED: Script is not enabled in the Key-Gated Loader');
    }

    // External URL entry: return launcher stub only AFTER server verified key
    if (entry.externalUrl) {
      return res
        .status(200)
        .send(
          `return loadstring(game:HttpGet(${JSON.stringify(entry.externalUrl)}))()\n`
        );
    }

    if (!isValidScriptId(scriptId)) {
      return res.status(200).send('-- ACCESS_DENIED: Invalid script id');
    }

    const script = await redis.get(`script:${scriptId}`);
    if (!script || typeof script.code !== 'string') {
      return res.status(200).send('-- ACCESS_DENIED: Hosted script not found');
    }

    return res.status(200).send(script.code);
  }

  return res.status(404).send('-- unknown loader variant');
}
