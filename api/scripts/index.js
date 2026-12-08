import { enforceRateLimit, requireUser } from '../_auth.js';
import {
  LIMITS,
  genId,
  isValidScriptId,
  redis,
  sanitizeScriptName,
} from '../_redis.js';

function userIndexKey(uid) {
  return `scripts:user:${uid}`;
}

export function isScriptOwnedBy(script, user) {
  if (!script || !user) return false;
  // Legacy scripts created before multi-user auth belong exclusively to the Owner
  if (!script.ownerUid) return user.isOwner === true;
  return script.ownerUid === user.uid;
}

function stripCode(s) {
  const { rawCode, code, ownerUid, ...rest } = s;
  return rest;
}

export default async function handler(req, res) {
  const user = await requireUser(req, res);
  if (!user) return;

  if (req.method === 'GET') {
    const allowed = await enforceRateLimit(res, 'scripts_list', user.uid, 60, 60);
    if (!allowed) return;

    const userIds = (await redis.zrange(userIndexKey(user.uid), 0, -1, { rev: true })) || [];
    const seen = new Set(userIds);
    const orderedIds = [...userIds];

    // Owner also retains access to all pre-existing scripts in the legacy global index
    if (user.isOwner) {
      const legacyIds = (await redis.zrange('scripts:index', 0, -1, { rev: true })) || [];
      for (const id of legacyIds) {
        if (!seen.has(id)) {
          seen.add(id);
          orderedIds.push(id);
        }
      }
    }

    if (!orderedIds.length) {
      return res.status(200).json({ scripts: [] });
    }

    const pipeline = redis.pipeline();
    orderedIds.forEach((id) => pipeline.get(`script:${id}`));
    const results = await pipeline.exec();

    const scripts = results
      .filter((s) => s && isScriptOwnedBy(s, user))
      .map(stripCode)
      .sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));

    return res.status(200).json({ scripts });
  }

  if (req.method === 'POST') {
    const allowed = await enforceRateLimit(
      res,
      'scripts_write',
      user.uid,
      user.isOwner ? 120 : 30,
      60
    );
    if (!allowed) return;

    const body = req.body || {};
    const name = sanitizeScriptName(body.name);
    if (!name || name.length > LIMITS.MAX_NAME_LENGTH) {
      return res.status(400).json({
        error: `Script name must be 1–${LIMITS.MAX_NAME_LENGTH} characters`,
      });
    }

    const rawInput = typeof body.rawCode === 'string' ? body.rawCode : body.code;
    if (typeof rawInput !== 'string' || !rawInput.trim()) {
      return res.status(400).json({ error: 'Lua code is required' });
    }

    const maxBytes = user.isOwner
      ? LIMITS.OWNER_MAX_CODE_BYTES
      : LIMITS.USER_MAX_CODE_BYTES;
    const rawByteLen = Buffer.byteLength(rawInput, 'utf8');
    if (rawByteLen > maxBytes) {
      return res.status(413).json({
        error: `Script exceeds size limit (${Math.round(maxBytes / 1024)} KB)`,
      });
    }

    // Non-owners are strictly locked out of obfuscated delivery
    let obfuscated = false;
    let obfuscator = null;
    let served = rawInput;

    if (user.isOwner) {
      obfuscated = Boolean(body.obfuscated);
      served = typeof body.code === 'string' && body.code.length > 0 ? body.code : rawInput;
      if (Buffer.byteLength(served, 'utf8') > LIMITS.OWNER_MAX_CODE_BYTES * 2) {
        return res.status(413).json({ error: 'Protected payload exceeds storage limit' });
      }
      obfuscator =
        obfuscated && body.obfuscator && typeof body.obfuscator === 'object'
          ? {
              engine: String(body.obfuscator.engine || 'prometheus').slice(0, 32),
              preset: body.obfuscator.preset ? String(body.obfuscator.preset).slice(0, 32) : undefined,
              luaVersion: body.obfuscator.luaVersion
                ? String(body.obfuscator.luaVersion).slice(0, 16)
                : undefined,
              profileLevel: body.obfuscator.profileLevel
                ? String(body.obfuscator.profileLevel).slice(0, 24)
                : undefined,
              protection:
                typeof body.obfuscator.protection === 'number'
                  ? body.obfuscator.protection
                  : undefined,
              prettyPrint:
                typeof body.obfuscator.prettyPrint === 'boolean'
                  ? body.obfuscator.prettyPrint
                  : undefined,
              uniqueOutput:
                typeof body.obfuscator.uniqueOutput === 'boolean'
                  ? body.obfuscator.uniqueOutput
                  : undefined,
              compressBytecode:
                typeof body.obfuscator.compressBytecode === 'boolean'
                  ? body.obfuscator.compressBytecode
                  : undefined,
              includeDebugLineInfo:
                typeof body.obfuscator.includeDebugLineInfo === 'boolean'
                  ? body.obfuscator.includeDebugLineInfo
                  : undefined,
              minify:
                typeof body.obfuscator.minify === 'boolean'
                  ? body.obfuscator.minify
                  : undefined,
              flatten:
                typeof body.obfuscator.flatten === 'boolean'
                  ? body.obfuscator.flatten
                  : undefined,
              opaque:
                typeof body.obfuscator.opaque === 'boolean'
                  ? body.obfuscator.opaque
                  : undefined,
              selfmod:
                typeof body.obfuscator.selfmod === 'boolean'
                  ? body.obfuscator.selfmod
                  : undefined,
              antidebug:
                typeof body.obfuscator.antidebug === 'boolean'
                  ? body.obfuscator.antidebug
                  : undefined,
              integrity:
                typeof body.obfuscator.integrity === 'boolean'
                  ? body.obfuscator.integrity
                  : undefined,
            }
          : null;
    } else if (body.obfuscated) {
      return res.status(403).json({
        error: 'Obfuscation is locked to the workspace owner',
      });
    }

    const now = Date.now();
    let scriptId = body.id ? String(body.id) : null;
    let createdAt = now;

    if (scriptId) {
      if (!isValidScriptId(scriptId)) {
        return res.status(400).json({ error: 'Invalid script id' });
      }
      const existing = await redis.get(`script:${scriptId}`);
      if (!existing || !isScriptOwnedBy(existing, user)) {
        // Return 404 to prevent IDOR and script ID enumeration
        return res.status(404).json({ error: 'Script not found' });
      }
      createdAt = existing.createdAt || now;
    } else {
      // Enforce per-user script quota on create
      if (!user.isOwner) {
        const currentCount = await redis.zcard(userIndexKey(user.uid));
        if (currentCount >= LIMITS.USER_MAX_SCRIPTS) {
          return res.status(403).json({
            error: `Account limit reached (${LIMITS.USER_MAX_SCRIPTS} scripts max)`,
          });
        }
      }
      scriptId = genId();
    }

    const script = {
      id: scriptId,
      ownerUid: user.uid,
      name,
      description:
        typeof body.description === 'string'
          ? body.description.trim().slice(0, 300)
          : '',
      rawCode: rawInput,
      code: served,
      obfuscated,
      obfuscator,
      createdAt,
      updatedAt: now,
    };

    await redis.set(`script:${scriptId}`, script);
    await redis.zadd(userIndexKey(user.uid), { score: now, member: scriptId });

    return res.status(200).json({ script: stripCode(script) });
  }

  return res.status(405).json({ error: 'Method not allowed' });
}

export const config = {
  api: {
    bodyParser: {
      sizeLimit: '10mb',
    },
  },
};
