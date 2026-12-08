import crypto from 'node:crypto';
import { redis } from './_redis.js';

const JWKS_URL =
  'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';

let jwksCache = {
  keys: new Map(), // kid -> KeyObject
  expiresAt: 0,
};

function getProjectId() {
  return (
    process.env.FIREBASE_PROJECT_ID ||
    process.env.VITE_FIREBASE_PROJECT_ID ||
    ''
  ).trim();
}

function parseList(envVal) {
  return String(envVal || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function timingSafeStringEqual(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

function base64UrlDecode(str) {
  const normalized = str.replace(/-/g, '+').replace(/_/g, '/');
  const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
  return Buffer.from(normalized + pad, 'base64');
}

async function fetchJwks(forceRefresh = false) {
  const now = Date.now();
  if (!forceRefresh && jwksCache.keys.size > 0 && now < jwksCache.expiresAt) {
    return jwksCache.keys;
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const res = await fetch(JWKS_URL, { signal: controller.signal });
    if (!res.ok) throw new Error(`JWKS fetch failed (${res.status})`);
    const data = await res.json();
    const map = new Map();
    for (const jwk of data.keys || []) {
      if (jwk.kid && jwk.kty === 'RSA') {
        map.set(jwk.kid, crypto.createPublicKey({ key: jwk, format: 'jwk' }));
      }
    }
    const cc = res.headers.get('cache-control') || '';
    const maxAgeMatch = /max-age=(\d+)/i.exec(cc);
    const maxAgeSec = maxAgeMatch ? Math.min(Number(maxAgeMatch[1]), 21600) : 3600;
    jwksCache = {
      keys: map,
      expiresAt: now + Math.max(60, maxAgeSec) * 1000,
    };
    return map;
  } finally {
    clearTimeout(timer);
  }
}

export async function verifyFirebaseIdToken(token) {
  const projectId = getProjectId();
  if (!projectId) {
    throw new Error('Server auth misconfigured: FIREBASE_PROJECT_ID missing');
  }
  if (typeof token !== 'string' || token.length < 40 || token.length > 8192) {
    throw new Error('Malformed token');
  }

  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('Invalid JWT structure');

  let header;
  let payload;
  try {
    header = JSON.parse(base64UrlDecode(parts[0]).toString('utf8'));
    payload = JSON.parse(base64UrlDecode(parts[1]).toString('utf8'));
  } catch {
    throw new Error('Unparseable JWT');
  }

  // Strictly require RS256 (blocks alg:none & HS256 downgrade attacks)
  if (header.alg !== 'RS256' || typeof header.kid !== 'string' || !header.kid) {
    throw new Error('Invalid JWT algorithm or key id');
  }

  let keys = await fetchJwks(false);
  let publicKey = keys.get(header.kid);
  if (!publicKey) {
    keys = await fetchJwks(true);
    publicKey = keys.get(header.kid);
  }
  if (!publicKey) throw new Error('Unknown signing key');

  const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`, 'ascii');
  const signature = base64UrlDecode(parts[2]);
  const validSig = crypto.verify('RSA-SHA256', signingInput, publicKey, signature);
  if (!validSig) throw new Error('Invalid JWT signature');

  const nowSec = Math.floor(Date.now() / 1000);
  const expectedIssuer = `https://securetoken.google.com/${projectId}`;

  if (payload.aud !== projectId) throw new Error('Invalid token audience');
  if (payload.iss !== expectedIssuer) throw new Error('Invalid token issuer');
  if (typeof payload.sub !== 'string' || !payload.sub || payload.sub.length > 128) {
    throw new Error('Invalid token subject');
  }
  if (typeof payload.exp !== 'number' || payload.exp <= nowSec) {
    throw new Error('Token expired');
  }
  if (typeof payload.iat !== 'number' || payload.iat > nowSec + 30) {
    throw new Error('Invalid token issued-at');
  }
  if (typeof payload.auth_time !== 'number' || payload.auth_time > nowSec + 30) {
    throw new Error('Invalid token auth_time');
  }

  const uid = payload.sub;
  const email = typeof payload.email === 'string' ? payload.email.trim() : '';
  const emailVerified = payload.email_verified === true;
  const displayName = typeof payload.name === 'string' ? payload.name.trim() : '';

  const ownerUids = parseList(process.env.OWNER_UID);
  const ownerEmails = parseList(process.env.OWNER_EMAIL).map((e) => e.toLowerCase());

  let isOwner = false;
  if (ownerUids.some((allowedUid) => timingSafeStringEqual(uid, allowedUid))) {
    isOwner = true;
  } else if (
    emailVerified &&
    email &&
    ownerEmails.some((allowedEmail) =>
      timingSafeStringEqual(email.toLowerCase(), allowedEmail)
    )
  ) {
    isOwner = true;
  }

  return {
    uid,
    email,
    emailVerified,
    displayName,
    isOwner,
    signInProvider: payload.firebase?.sign_in_provider || '',
  };
}

export function setNoStoreHeaders(res) {
  res.setHeader('Cache-Control', 'no-store, max-age=0');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('X-Content-Type-Options', 'nosniff');
}

export function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) {
    return fwd.split(',')[0].trim().slice(0, 64);
  }
  return (req.socket?.remoteAddress || 'unknown').slice(0, 64);
}

export async function enforceRateLimit(res, scope, identifier, maxHits, windowSec) {
  try {
    const bucket = Math.floor(Date.now() / 1000 / windowSec);
    const key = `rl:${scope}:${identifier}:${bucket}`;
    const count = await redis.incr(key);
    if (count === 1) {
      await redis.expire(key, windowSec + 5);
    }
    if (count > maxHits) {
      res.setHeader('Retry-After', String(windowSec));
      res.status(429).json({ error: 'Too many requests — please wait a moment' });
      return false;
    }
    return true;
  } catch {
    return true;
  }
}

export async function requireUser(req, res) {
  setNoStoreHeaders(res);
  const authHeader = req.headers.authorization || '';
  if (!authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required' });
    return null;
  }
  const token = authHeader.slice(7).trim();
  try {
    return await verifyFirebaseIdToken(token);
  } catch {
    res.status(401).json({ error: 'Invalid or expired session' });
    return null;
  }
}

export async function requireOwner(req, res) {
  const user = await requireUser(req, res);
  if (!user) return null;
  if (!user.isOwner) {
    res.status(403).json({ error: 'Owner access required' });
    return null;
  }
  return user;
}
