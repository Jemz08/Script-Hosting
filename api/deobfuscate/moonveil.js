import { requireAuth } from '../_redis.js';

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'method not allowed' });
  }
  if (!requireAuth(req, res)) return;

  const serviceUrl = (process.env.MOONVEIL_API_URL || '').replace(/\/+$/, '');
  if (!serviceUrl) {
    return res.status(200).json({
      ok: false,
      unconfigured: true,
      error: 'MOONVEIL_API_URL is not configured on Vercel',
    });
  }

  const { source } = req.body || {};
  if (typeof source !== 'string' || !source.trim()) {
    return res.status(400).json({ error: 'source required' });
  }

  try {
    const headers = { 'Content-Type': 'application/json' };
    if (process.env.MOONVEIL_API_SECRET) {
      headers.Authorization = `Bearer ${process.env.MOONVEIL_API_SECRET}`;
    }

    const upstream = await fetch(`${serviceUrl}/deobfuscate`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ source }),
    });
    const data = await upstream.json().catch(() => ({}));
    if (!upstream.ok || !data.ok) {
      return res.status(upstream.status || 502).json({
        ok: false,
        error: data.error || `MoonVeil service failed (${upstream.status})`,
      });
    }

    return res.status(200).json({
      ok: true,
      mode: 'full',
      output: data.output || '',
      notes: data.notes || [],
    });
  } catch (err) {
    return res.status(502).json({
      ok: false,
      error: err?.message || 'Could not reach MoonVeil deobfuscator service',
    });
  }
}

export const config = {
  api: {
    bodyParser: {
      sizeLimit: '10mb',
    },
  },
};
