import crypto from 'node:crypto';
import { redis, isValidScriptId } from './_redis.js';

export const MASTER_CONFIG_KEY = 'master:config';
export const KEYS_INDEX_KEY = 'keys:index';
export const KEY_PREFIX_REDIS = 'key:';
export const SESSION_PREFIX_REDIS = 'keysession:';
export const SESSION_COOKIE_NAME = 'sh_key_session';

export const NUCLEUS_THEMES = [
  'Violet',
  'Default',
  'Midnight',
  'Lavender',
  'Moss',
  'Ember',
  'Rose',
  'Ocean',
  'Crimson',
  'Amber',
  'Slate',
  'Obsidian',
  'Mint',
  'Light',
];

const KEY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

export function getDefaultMasterConfig() {
  return {
    hubAuthor: 'Script Manager',
    discordUrl: '',
    lockKeyedScripts: true,
    free: {
      enabled: true,
      autoUnload: true,
      title: 'Free Hub',
      subtitle: 'Free Edition',
      theme: 'Violet',
      scripts: [],
      obfuscatedCode: null,
      obfuscatedEngine: null,
      obfuscatedAt: null,
      obfuscatedHash: null,
    },
    keyed: {
      enabled: true,
      autoUnload: true,
      title: 'Premium Hub',
      subtitle: 'Key Edition',
      theme: 'Midnight',
      keyNote: 'Complete a quick Linkvertise step on our site to unlock your key.',
      scripts: [],
      obfuscatedCode: null,
      obfuscatedEngine: null,
      obfuscatedAt: null,
      obfuscatedHash: null,
    },
    keySystem: {
      enabled: true,
      keyPrefix: 'HUB',
      durationHours: 24,
      hwidLock: true,
      minWaitSeconds: 8,
      requireReferrer: false,
      linkvertiseAntiBypassToken: '',
      checkpoints: [],
    },
    updatedAt: 0,
  };
}

function clampInt(val, min, max, fallback) {
  const n = Number(val);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.round(n)));
}

function cleanText(val, maxLen, fallback = '') {
  if (typeof val !== 'string') return fallback;
  return val.replace(/[\r\n\t\0]/g, ' ').trim().slice(0, maxLen);
}

function cleanSafeUrl(val, maxLen = 500) {
  const s = cleanText(val, maxLen, '');
  if (!s) return '';
  try {
    const u = new URL(s);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return '';
    return u.href;
  } catch {
    return '';
  }
}

function sanitizeLoaderScripts(list) {
  if (!Array.isArray(list)) return [];
  const out = [];
  const seen = new Set();
  for (const raw of list) {
    if (!raw || typeof raw !== 'object') continue;
    const isExternal = Boolean(raw.externalUrl);
    const id = isExternal
      ? cleanText(raw.id, 48, '') || `ext_${crypto.randomBytes(5).toString('hex')}`
      : cleanText(raw.id, 64, '');
    if (!id || seen.has(id)) continue;
    if (!isExternal && !isValidScriptId(id)) continue;

    const externalUrl = isExternal ? cleanSafeUrl(raw.externalUrl, 600) : '';
    if (isExternal && !externalUrl) continue;

    seen.add(id);
    out.push({
      id,
      title: cleanText(raw.title, 80, 'Untitled Script') || 'Untitled Script',
      desc: cleanText(raw.desc, 160, ''),
      category: cleanText(raw.category, 40, 'Scripts') || 'Scripts',
      icon: cleanText(raw.icon, 40, 'play').replace(/[^a-z0-9-]/gi, '') || 'play',
      ...(externalUrl ? { externalUrl } : {}),
    });
    if (out.length >= 60) break;
  }
  return out;
}

function sanitizeCheckpoints(list) {
  if (!Array.isArray(list)) return [];
  const out = [];
  for (const item of list) {
    if (!item || typeof item !== 'object') continue;
    const url = cleanSafeUrl(item.url, 600);
    if (!url) continue;
    out.push({
      url,
      label: cleanText(item.label, 60, `Checkpoint ${out.length + 1}`),
    });
    if (out.length >= 5) break;
  }
  return out;
}

export function normalizeMasterConfig(raw, existing = null) {
  const base = getDefaultMasterConfig();
  const prev = existing || base;
  const src = raw && typeof raw === 'object' ? raw : {};

  const freeIn = src.free && typeof src.free === 'object' ? src.free : prev.free || base.free;
  const keyedIn = src.keyed && typeof src.keyed === 'object' ? src.keyed : prev.keyed || base.keyed;
  const ksIn =
    src.keySystem && typeof src.keySystem === 'object'
      ? src.keySystem
      : prev.keySystem || base.keySystem;

  // Preserve server-only Anti-Bypass token unless explicitly updated or cleared
  let antiBypassToken = prev.keySystem?.linkvertiseAntiBypassToken || '';
  if (ksIn.clearAntiBypassToken === true) {
    antiBypassToken = '';
  } else if (
    typeof ksIn.linkvertiseAntiBypassToken === 'string' &&
    ksIn.linkvertiseAntiBypassToken.trim().length > 0
  ) {
    antiBypassToken = ksIn.linkvertiseAntiBypassToken.trim().slice(0, 128);
  }

  const normalizeVariant = (vIn, vPrev, vBase, isKeyed) => {
    const theme = NUCLEUS_THEMES.includes(vIn.theme) ? vIn.theme : vBase.theme;
    const next = {
      enabled: vIn.enabled !== false,
      autoUnload:
        vIn.autoUnload !== undefined
          ? Boolean(vIn.autoUnload)
          : vPrev?.autoUnload !== false,
      title: cleanText(vIn.title, 64, vBase.title) || vBase.title,
      subtitle: cleanText(vIn.subtitle, 80, vBase.subtitle),
      theme,
      scripts: sanitizeLoaderScripts(vIn.scripts ?? vPrev?.scripts ?? []),
      obfuscatedCode:
        vIn.clearObfuscated === true
          ? null
          : typeof vIn.obfuscatedCode === 'string' && vIn.obfuscatedCode.trim()
            ? vIn.obfuscatedCode
            : vPrev?.obfuscatedCode || null,
      obfuscatedEngine:
        vIn.clearObfuscated === true
          ? null
          : typeof vIn.obfuscatedCode === 'string' && vIn.obfuscatedCode.trim()
            ? cleanText(vIn.obfuscatedEngine, 32, 'protected')
            : vPrev?.obfuscatedEngine || null,
      obfuscatedAt:
        vIn.clearObfuscated === true
          ? null
          : typeof vIn.obfuscatedCode === 'string' && vIn.obfuscatedCode.trim()
            ? Date.now()
            : vPrev?.obfuscatedAt || null,
      obfuscatedHash:
        vIn.clearObfuscated === true
          ? null
          : typeof vIn.obfuscatedHash === 'string'
            ? cleanText(vIn.obfuscatedHash, 64, '')
            : vPrev?.obfuscatedHash || null,
    };
    if (isKeyed) {
      next.keyNote =
        cleanText(vIn.keyNote, 180, vBase.keyNote) || vBase.keyNote;
    }
    return next;
  };

  const prefixClean = cleanText(ksIn.keyPrefix, 10, base.keySystem.keyPrefix)
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, '');

  return {
    hubAuthor: cleanText(src.hubAuthor ?? prev.hubAuthor, 60, base.hubAuthor) || base.hubAuthor,
    discordUrl: cleanSafeUrl(src.discordUrl ?? prev.discordUrl, 300),
    lockKeyedScripts:
      src.lockKeyedScripts !== undefined
        ? Boolean(src.lockKeyedScripts)
        : prev.lockKeyedScripts !== false,
    free: normalizeVariant(freeIn, prev.free, base.free, false),
    keyed: normalizeVariant(keyedIn, prev.keyed, base.keyed, true),
    keySystem: {
      enabled: ksIn.enabled !== false,
      keyPrefix: prefixClean || 'HUB',
      durationHours: clampInt(ksIn.durationHours, 1, 720, 24),
      hwidLock: ksIn.hwidLock !== false,
      minWaitSeconds: clampInt(ksIn.minWaitSeconds, 3, 60, 8),
      requireReferrer: Boolean(ksIn.requireReferrer),
      linkvertiseAntiBypassToken: antiBypassToken,
      checkpoints: sanitizeCheckpoints(ksIn.checkpoints ?? prev.keySystem?.checkpoints ?? []),
    },
    updatedAt: Number(src.updatedAt || prev.updatedAt || 0),
  };
}

export async function getMasterConfig() {
  const stored = await redis.get(MASTER_CONFIG_KEY);
  return normalizeMasterConfig(stored || {});
}

export function redactMasterConfigForOwner(cfg) {
  const token = cfg.keySystem?.linkvertiseAntiBypassToken || '';
  return {
    ...cfg,
    free: {
      ...cfg.free,
      hasObfuscatedBuild: Boolean(cfg.free?.obfuscatedCode),
      obfuscatedCode: undefined,
    },
    keyed: {
      ...cfg.keyed,
      hasObfuscatedBuild: Boolean(cfg.keyed?.obfuscatedCode),
      obfuscatedCode: undefined,
    },
    keySystem: {
      ...cfg.keySystem,
      linkvertiseAntiBypassToken: '',
      hasAntiBypassToken: Boolean(token),
      antiBypassTokenHint: token ? `••••${token.slice(-6)}` : '',
    },
  };
}

export function computeVariantConfigHash(cfg, variant) {
  const v = variant === 'keyed' ? cfg.keyed : cfg.free;
  const material = JSON.stringify({
    templateVer: 2,
    hubAuthor: cfg.hubAuthor,
    discordUrl: cfg.discordUrl,
    autoUnload: v?.autoUnload !== false,
    title: v?.title,
    subtitle: v?.subtitle,
    theme: v?.theme,
    keyNote: v?.keyNote,
    scripts: v?.scripts || [],
  });
  return crypto.createHash('sha256').update(material).digest('hex').slice(0, 16);
}

export function isScriptKeyLocked(scriptId, cfg) {
  if (!cfg || cfg.lockKeyedScripts === false) return false;
  const inKeyed = (cfg.keyed?.scripts || []).some(
    (s) => !s.externalUrl && s.id === scriptId
  );
  if (!inKeyed) return false;
  const inFree = (cfg.free?.scripts || []).some(
    (s) => !s.externalUrl && s.id === scriptId
  );
  return !inFree;
}

export function generateKeyCode(prefix = 'HUB') {
  const cleanPrefix =
    String(prefix || 'HUB')
      .toUpperCase()
      .replace(/[^A-Z0-9]/g, '')
      .slice(0, 8) || 'HUB';
  const bytes = crypto.randomBytes(12);
  const chars = [];
  for (let i = 0; i < 12; i++) {
    chars.push(KEY_ALPHABET[bytes[i] % KEY_ALPHABET.length]);
  }
  return `${cleanPrefix}-${chars.slice(0, 4).join('')}-${chars
    .slice(4, 8)
    .join('')}-${chars.slice(8, 12).join('')}`;
}

export function normalizeKeyInput(raw) {
  if (typeof raw !== 'string') return '';
  return raw.trim().toUpperCase().replace(/\s+/g, '');
}

export function isValidKeyFormat(key) {
  return (
    typeof key === 'string' &&
    key.length >= 8 &&
    key.length <= 64 &&
    /^[A-Z0-9-]+$/.test(key)
  );
}

export function hashIdentifier(raw) {
  return crypto
    .createHash('sha256')
    .update(String(raw || ''))
    .digest('hex')
    .slice(0, 24);
}

export function normalizeHwid(raw) {
  if (typeof raw !== 'string') return '';
  const cleaned = raw.trim().slice(0, 128);
  if (!cleaned || cleaned.toLowerCase() === 'unknown') return '';
  return hashIdentifier(cleaned);
}

export async function createKeyRecord({
  prefix = 'HUB',
  tier = 'linkvertise',
  durationHours = 24,
  lifetime = false,
  note = '',
  issuedIpHash = '',
}) {
  const now = Date.now();
  const isLifetime = Boolean(lifetime) || tier === 'lifetime';
  const hours = isLifetime ? null : clampInt(durationHours, 1, 8760, 24);
  const expiresAt = isLifetime ? null : now + hours * 3600 * 1000;

  let key = generateKeyCode(prefix);
  for (let i = 0; i < 4; i++) {
    const exists = await redis.exists(`${KEY_PREFIX_REDIS}${key}`);
    if (!exists) break;
    key = generateKeyCode(prefix);
  }

  const record = {
    key,
    tier: ['linkvertise', 'standard', 'vip', 'lifetime'].includes(tier)
      ? tier
      : 'standard',
    note: cleanText(note, 120, ''),
    createdAt: now,
    expiresAt,
    lifetime: isLifetime,
    revoked: false,
    hwid: null,
    uses: 0,
    lastUsedAt: null,
    issuedIpHash: issuedIpHash || '',
  };

  await redis.set(`${KEY_PREFIX_REDIS}${key}`, record);
  await redis.zadd(KEYS_INDEX_KEY, { score: now, member: key });
  return record;
}

export async function verifyKeyRecord(rawKey, rawHwid = '', options = {}) {
  const { hwidLock = true, incrementUsage = true } = options;
  const key = normalizeKeyInput(rawKey);
  if (!isValidKeyFormat(key)) {
    return { valid: false, status: 400, error: 'Invalid key format' };
  }

  const record = await redis.get(`${KEY_PREFIX_REDIS}${key}`);
  if (!record || typeof record !== 'object') {
    return { valid: false, status: 403, error: 'Key not found — please get a valid key' };
  }

  if (record.revoked) {
    return { valid: false, status: 403, error: 'This key has been revoked by the owner' };
  }

  const now = Date.now();
  if (!record.lifetime && record.expiresAt && record.expiresAt <= now) {
    return {
      valid: false,
      status: 403,
      error: 'This key has expired — get a fresh key from the website',
    };
  }

  const hwidHash = normalizeHwid(rawHwid);
  let mutated = false;
  if (hwidLock && hwidHash) {
    if (!record.hwid) {
      record.hwid = hwidHash;
      mutated = true;
    } else if (record.hwid !== hwidHash) {
      return {
        valid: false,
        status: 403,
        error: 'Key is locked to another device (HWID mismatch)',
      };
    }
  }

  if (incrementUsage) {
    record.uses = Number(record.uses || 0) + 1;
    record.lastUsedAt = now;
    mutated = true;
  }

  if (mutated) {
    await redis.set(`${KEY_PREFIX_REDIS}${key}`, record);
  }

  const remainingSec = record.lifetime
    ? null
    : Math.max(0, Math.floor((record.expiresAt - now) / 1000));

  return {
    valid: true,
    status: 200,
    key: record.key,
    tier: record.tier || 'standard',
    lifetime: Boolean(record.lifetime),
    expiresAt: record.expiresAt ? Math.floor(record.expiresAt / 1000) : null,
    expiresAtMs: record.expiresAt || null,
    remainingSec,
    uses: record.uses || 1,
    serverTime: Math.floor(now / 1000),
  };
}

// ---- Signed Checkpoint Session Helpers ----
function getSessionSigningSecret() {
  const material = [
    process.env.KEY_SESSION_SECRET || '',
    process.env.UPSTASH_REDIS_REST_TOKEN || process.env.KV_REST_API_TOKEN || '',
    process.env.FIREBASE_PROJECT_ID || process.env.VITE_FIREBASE_PROJECT_ID || '',
    'script-hosting-key-session-v1',
  ].join('|');
  return crypto.createHash('sha256').update(material).digest();
}

export function signSessionId(sid) {
  const sig = crypto
    .createHmac('sha256', getSessionSigningSecret())
    .update(String(sid))
    .digest('base64url');
  return `${sid}.${sig}`;
}

export function verifySessionToken(token) {
  if (typeof token !== 'string' || !token.includes('.')) return null;
  const idx = token.indexOf('.');
  const sid = token.slice(0, idx);
  const sig = token.slice(idx + 1);
  if (!sid || !sig || !/^[A-Za-z0-9_-]{12,64}$/.test(sid)) return null;
  const expected = crypto
    .createHmac('sha256', getSessionSigningSecret())
    .update(sid)
    .digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  return sid;
}

export function parseCookie(req, name) {
  const header = req.headers?.cookie || '';
  if (!header) return '';
  for (const part of header.split(';')) {
    const [k, ...rest] = part.trim().split('=');
    if (k === name) return decodeURIComponent(rest.join('='));
  }
  return '';
}

export function setSessionCookie(res, signedToken, maxAgeSec = 900) {
  const parts = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(signedToken)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${maxAgeSec}`,
  ];
  if (process.env.NODE_ENV !== 'development') {
    parts.push('Secure');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

export function clearSessionCookie(res) {
  const parts = [
    `${SESSION_COOKIE_NAME}=`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    'Max-Age=0',
  ];
  if (process.env.NODE_ENV !== 'development') {
    parts.push('Secure');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

/**
 * Verifies a Linkvertise Anti-Bypassing hash against Linkvertise's official
 * Publisher API: POST https://publisher.linkvertise.com/api/v1/anti_bypassing
 */
export async function verifyLinkvertiseHash(token, hash) {
  const cleanToken = String(token || '').trim();
  const cleanHash = String(hash || '').trim();
  if (!cleanToken) return { ok: true, skipped: true };
  if (!/^[a-fA-F0-9]{64}$/.test(cleanHash)) {
    return {
      ok: false,
      error: 'Missing or invalid Linkvertise verification hash — complete the Linkvertise page without a bypasser',
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const url = `https://publisher.linkvertise.com/api/v1/anti_bypassing?token=${encodeURIComponent(
      cleanToken
    )}&hash=${encodeURIComponent(cleanHash)}`;
    const res = await fetch(url, { method: 'POST', signal: controller.signal });
    const body = (await res.text()).trim();

    if (body === 'TRUE' || body.toUpperCase() === '"TRUE"') {
      return { ok: true, verified: true };
    }
    if (body.toLowerCase().includes('invalid token')) {
      return {
        ok: false,
        error: 'Linkvertise Anti-Bypass token is invalid (check Owner settings)',
      };
    }
    return {
      ok: false,
      error: 'Linkvertise verification expired or bypass detected — please retry the checkpoint',
    };
  } catch {
    return {
      ok: false,
      error: 'Could not reach Linkvertise verification server — please try again',
    };
  } finally {
    clearTimeout(timer);
  }
}

export function isLinkvertiseReferrer(refererHeader) {
  if (!refererHeader || typeof refererHeader !== 'string') return false;
  try {
    const host = new URL(refererHeader).hostname.toLowerCase();
    return (
      host === 'linkvertise.com' ||
      host.endsWith('.linkvertise.com') ||
      host === 'link-to.net' ||
      host === 'link-target.net' ||
      host === 'link-center.net' ||
      host === 'link-hub.net' ||
      host === 'direct-link.net' ||
      host === 'file-link.net'
    );
  } catch {
    return false;
  }
}

export function resolveRequestOrigin(req) {
  const proto =
    (req.headers['x-forwarded-proto'] || 'https').split(',')[0].trim() || 'https';
  const host =
    (req.headers['x-forwarded-host'] || req.headers.host || 'script-hosting-three.vercel.app')
      .split(',')[0]
      .trim();
  return `${proto}://${host}`;
}
