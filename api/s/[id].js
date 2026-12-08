import { enforceRateLimit, getClientIp } from '../_auth.js';
import { isValidScriptId, redis } from '../_redis.js';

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

  const script = await redis.get(`script:${id}`);
  if (!script) {
    return res.status(404).send('-- script not found');
  }

  return res.status(200).send(script.code);
}
