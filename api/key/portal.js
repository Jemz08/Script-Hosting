import crypto from 'node:crypto';
import {
  enforceRateLimit,
  getClientIp,
  setNoStoreHeaders,
} from '../_auth.js';
import { redis } from '../_redis.js';
import {
  SESSION_COOKIE_NAME,
  SESSION_PREFIX_REDIS,
  clearSessionCookie,
  createKeyRecord,
  getMasterConfig,
  hashIdentifier,
  isLinkvertiseReferrer,
  parseCookie,
  setSessionCookie,
  signSessionId,
  verifyLinkvertiseHash,
  verifySessionToken,
} from '../_keys.js';

const SESSION_TTL_SEC = 15 * 60; // 15 minutes to finish checkpoints

function getSessionFromRequest(req) {
  const cookieTok = parseCookie(req, SESSION_COOKIE_NAME);
  const bodyTok = typeof req.body?.sessionToken === 'string' ? req.body.sessionToken : '';
  const queryTok = typeof req.query?.sid === 'string' ? req.query.sid : '';
  const candidate = cookieTok || bodyTok || queryTok;
  return verifySessionToken(candidate);
}

export default async function handler(req, res) {
  setNoStoreHeaders(res);
  const ip = getClientIp(req);
  const ipHash = hashIdentifier(ip);

  if (req.method === 'GET') {
    const allowed = await enforceRateLimit(res, 'key_portal_get', ipHash, 60, 60);
    if (!allowed) return;

    const cfg = await getMasterConfig();
    const checkpoints = cfg.keySystem?.checkpoints || [];
    const enabled = Boolean(cfg.keySystem?.enabled !== false && checkpoints.length > 0);

    let sessionState = null;
    const sid = getSessionFromRequest(req);
    if (sid) {
      const s = await redis.get(`${SESSION_PREFIX_REDIS}${sid}`);
      if (s && !s.consumed && s.ipHash === ipHash) {
        sessionState = {
          step: Number(s.step || 0),
          totalSteps: checkpoints.length,
          nextUrl: checkpoints[Number(s.step || 0)]?.url || null,
          nextLabel: checkpoints[Number(s.step || 0)]?.label || null,
        };
      }
    }

    return res.status(200).json({
      enabled,
      configured: checkpoints.length > 0,
      hubTitle: cfg.keyed?.title || 'Key Portal',
      hubSubtitle: cfg.keyed?.subtitle || 'Complete the checkpoint to get your key',
      hubAuthor: cfg.hubAuthor || 'Script Manager',
      keyNote: cfg.keyed?.keyNote || '',
      discordUrl: cfg.discordUrl || '',
      durationHours: cfg.keySystem?.durationHours || 24,
      hwidLock: cfg.keySystem?.hwidLock !== false,
      totalSteps: checkpoints.length,
      antiBypassEnabled: Boolean(cfg.keySystem?.linkvertiseAntiBypassToken),
      session: sessionState,
    });
  }

  if (req.method === 'POST') {
    const body = req.body || {};
    const action = String(body.action || '');
    const cfg = await getMasterConfig();
    const checkpoints = cfg.keySystem?.checkpoints || [];

    if (cfg.keySystem?.enabled === false) {
      return res
        .status(403)
        .json({ error: 'The key portal is currently paused by the owner' });
    }
    if (checkpoints.length === 0) {
      return res.status(503).json({
        error: 'No Linkvertise checkpoints have been configured by the owner yet',
      });
    }

    // ---- Start or resume a checkpoint session ----
    if (action === 'start') {
      const allowed = await enforceRateLimit(res, 'key_portal_start', ipHash, 20, 60);
      if (!allowed) return;

      let sid = getSessionFromRequest(req);
      let session = sid ? await redis.get(`${SESSION_PREFIX_REDIS}${sid}`) : null;

      if (!session || session.consumed || session.ipHash !== ipHash) {
        sid = crypto.randomBytes(16).toString('base64url');
        session = {
          id: sid,
          ipHash,
          step: 0,
          totalSteps: checkpoints.length,
          stepStartedAt: Date.now(),
          consumed: false,
          createdAt: Date.now(),
        };
      } else {
        session = {
          ...session,
          totalSteps: checkpoints.length,
          stepStartedAt: Date.now(),
        };
      }

      await redis.set(`${SESSION_PREFIX_REDIS}${sid}`, session, {
        ex: SESSION_TTL_SEC,
      });

      const signed = signSessionId(sid);
      setSessionCookie(res, signed, SESSION_TTL_SEC);

      const nextCp = checkpoints[session.step] || checkpoints[0];
      return res.status(200).json({
        ok: true,
        sessionToken: signed,
        step: session.step,
        totalSteps: checkpoints.length,
        nextUrl: nextCp.url,
        nextLabel: nextCp.label,
      });
    }

    // ---- Complete a Linkvertise checkpoint ----
    if (action === 'checkpoint') {
      const allowed = await enforceRateLimit(res, 'key_portal_cp', ipHash, 20, 60);
      if (!allowed) return;

      const requestedStep = Math.round(Number(body.step));
      if (!Number.isFinite(requestedStep) || requestedStep < 1 || requestedStep > checkpoints.length) {
        return res.status(400).json({ error: 'Invalid checkpoint step' });
      }

      const sid = getSessionFromRequest(req);
      if (!sid) {
        return res.status(400).json({
          error: 'No active key session found — start from the Key Portal first',
          restart: true,
        });
      }

      const session = await redis.get(`${SESSION_PREFIX_REDIS}${sid}`);
      if (!session || session.consumed) {
        clearSessionCookie(res);
        return res.status(400).json({
          error: 'This key session has expired or was already used — please start again',
          restart: true,
        });
      }

      if (session.ipHash !== ipHash) {
        return res.status(403).json({
          error: 'Session IP mismatch — please complete the checkpoint on the same network',
          restart: true,
        });
      }

      const expectedStep = Number(session.step || 0) + 1;
      if (requestedStep !== expectedStep) {
        return res.status(400).json({
          error: `Out-of-order checkpoint (expected step ${expectedStep} of ${checkpoints.length})`,
          step: session.step,
          totalSteps: checkpoints.length,
        });
      }

      const antiBypassToken = cfg.keySystem?.linkvertiseAntiBypassToken || '';
      const hash = typeof body.hash === 'string' ? body.hash.trim() : '';

      // 1. Official Linkvertise Anti-Bypassing API verification (when token configured)
      if (antiBypassToken) {
        const check = await verifyLinkvertiseHash(antiBypassToken, hash);
        if (!check.ok) {
          return res.status(403).json({ error: check.error, bypassBlocked: true });
        }
      } else {
        // 2. Fallback anti-bypass: minimum dwell timer + optional strict Linkvertise referrer
        const minWaitMs = (cfg.keySystem?.minWaitSeconds || 8) * 1000;
        const elapsedMs = Date.now() - Number(session.stepStartedAt || session.createdAt || 0);
        if (elapsedMs < minWaitMs) {
          const waitSec = Math.ceil((minWaitMs - elapsedMs) / 1000);
          return res.status(403).json({
            error: `Checkpoint completed too quickly — please complete the Linkvertise page normally (wait ${waitSec}s)`,
            bypassBlocked: true,
          });
        }
        if (cfg.keySystem?.requireReferrer) {
          const ref = String(body.referrer || req.headers.referer || '');
          if (!isLinkvertiseReferrer(ref)) {
            return res.status(403).json({
              error: 'Direct access blocked — you must arrive from the Linkvertise checkpoint link',
              bypassBlocked: true,
            });
          }
        }
      }

      // Advance checkpoint
      if (requestedStep < checkpoints.length) {
        const nextSession = {
          ...session,
          step: requestedStep,
          stepStartedAt: Date.now(),
        };
        await redis.set(`${SESSION_PREFIX_REDIS}${sid}`, nextSession, {
          ex: SESSION_TTL_SEC,
        });
        const nextCp = checkpoints[requestedStep];
        return res.status(200).json({
          ok: true,
          done: false,
          step: requestedStep,
          totalSteps: checkpoints.length,
          nextUrl: nextCp.url,
          nextLabel: nextCp.label,
        });
      }

      // Final checkpoint -> atomically consume session (prevents parallel key farming)
      const claimed = await redis.set(`${SESSION_PREFIX_REDIS}used:${sid}`, '1', {
        nx: true,
        ex: 3600,
      });
      if (!claimed) {
        clearSessionCookie(res);
        return res.status(409).json({
          error: 'This session has already claimed a key',
          restart: true,
        });
      }

      // Per-IP daily key cap (max 8 keys per IP per 24h)
      const ipQuotaAllowed = await enforceRateLimit(
        res,
        'key_claim_daily',
        ipHash,
        8,
        86400
      );
      if (!ipQuotaAllowed) return;

      await redis.del(`${SESSION_PREFIX_REDIS}${sid}`);
      clearSessionCookie(res);

      const record = await createKeyRecord({
        prefix: cfg.keySystem?.keyPrefix || 'HUB',
        tier: 'linkvertise',
        durationHours: cfg.keySystem?.durationHours || 24,
        lifetime: false,
        note: `Linkvertise (${checkpoints.length} cp)`,
        issuedIpHash: ipHash,
      });

      return res.status(200).json({
        ok: true,
        done: true,
        key: record.key,
        expiresAt: record.expiresAt,
        durationHours: cfg.keySystem?.durationHours || 24,
        hwidLock: cfg.keySystem?.hwidLock !== false,
      });
    }

    return res.status(400).json({ error: 'Unknown portal action' });
  }

  return res.status(405).json({ error: 'Method not allowed' });
}
