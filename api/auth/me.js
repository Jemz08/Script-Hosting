import { enforceRateLimit, getClientIp, requireUser } from '../_auth.js';
import { LIMITS } from '../_redis.js';

export default async function handler(req, res) {
  if (req.method !== 'GET') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const user = await requireUser(req, res);
  if (!user) return;

  const allowed = await enforceRateLimit(
    res,
    'auth_me',
    `${user.uid}:${getClientIp(req)}`,
    60,
    60
  );
  if (!allowed) return;

  return res.status(200).json({
    user: {
      uid: user.uid,
      email: user.email,
      emailVerified: user.emailVerified,
      displayName: user.displayName,
      isOwner: user.isOwner,
      limits: {
        maxScripts: user.isOwner ? null : LIMITS.USER_MAX_SCRIPTS,
        maxCodeBytes: user.isOwner
          ? LIMITS.OWNER_MAX_CODE_BYTES
          : LIMITS.USER_MAX_CODE_BYTES,
      },
    },
  });
}
