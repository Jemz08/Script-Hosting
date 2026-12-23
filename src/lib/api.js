import { getFreshIdToken } from './firebase';

export class UnauthorizedError extends Error {
  constructor(message = 'Session expired') {
    super(message);
    this.name = 'UnauthorizedError';
  }
}

export class ForbiddenError extends Error {
  constructor(message = 'Owner access required') {
    super(message);
    this.name = 'ForbiddenError';
  }
}

async function authedFetch(path, opts = {}, retryOn401 = true) {
  const token = await getFreshIdToken(false);
  if (!token) throw new UnauthorizedError('Please sign in to continue');

  const headers = {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${token}`,
    ...(opts.headers || {}),
  };

  let res = await fetch(path, { ...opts, headers });

  if (res.status === 401 && retryOn401) {
    const refreshed = await getFreshIdToken(true).catch(() => '');
    if (refreshed) {
      res = await fetch(path, {
        ...opts,
        headers: { ...headers, Authorization: `Bearer ${refreshed}` },
      });
    }
  }

  if (res.status === 401) {
    throw new UnauthorizedError('Session expired — please sign in again');
  }
  return res;
}

export async function fetchSessionProfile() {
  const res = await authedFetch('/api/auth/me', { method: 'GET' });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Could not verify session (${res.status})`);
  }
  return data.user;
}

export async function fetchScripts() {
  const res = await authedFetch('/api/scripts', { method: 'GET' });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Could not load scripts (${res.status})`);
  }
  return data.scripts || [];
}

export async function fetchScriptById(id) {
  const res = await authedFetch(`/api/scripts/${encodeURIComponent(id)}`, {
    method: 'GET',
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Could not load script (${res.status})`);
  }
  return data.script;
}

export async function saveScript(payload) {
  const res = await authedFetch('/api/scripts', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 403) {
    throw new ForbiddenError(data.error || 'Action not permitted');
  }
  if (!res.ok) {
    throw new Error(data.error || 'Could not save script');
  }
  return data.script;
}

export async function deleteScriptById(id) {
  const res = await authedFetch(`/api/scripts/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || 'Could not delete script');
  }
  return true;
}

export async function fetchServedOutput(id) {
  const token = await getFreshIdToken(false).catch(() => '');
  const headers = token ? { Authorization: `Bearer ${token}` } : {};
  const res = await fetch(`/api/s/${encodeURIComponent(id)}`, {
    cache: 'no-store',
    headers,
  });
  if (!res.ok) {
    throw new Error(`Could not fetch served script (${res.status})`);
  }
  return await res.text();
}

export async function requestServerObfuscation(engine, source, options = {}) {
  const res = await authedFetch('/api/engine/obfuscate', {
    method: 'POST',
    body: JSON.stringify({ engine, source, options }),
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 403) {
    throw new ForbiddenError(data.error || 'Obfuscators are locked to the workspace owner');
  }
  if (!res.ok || !data.ok) {
    throw new Error(data.error || 'Obfuscation failed');
  }
  return data;
}

export async function requestServerDeobfuscation(engine, source) {
  const res = await authedFetch('/api/engine/deobfuscate', {
    method: 'POST',
    body: JSON.stringify({ engine, source }),
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 403) {
    throw new ForbiddenError(data.error || 'Deobfuscators are locked to the workspace owner');
  }
  if (!res.ok || !data.ok) {
    throw new Error(data.error || 'Deobfuscation failed');
  }
  return data;
}

// ---- Owner-only Master Loader Config APIs ----
export async function fetchMasterConfig() {
  const res = await authedFetch('/api/loader/config', { method: 'GET' });
  const data = await res.json().catch(() => ({}));
  if (res.status === 403) throw new ForbiddenError(data.error || 'Owner access required');
  if (!res.ok) throw new Error(data.error || 'Could not load master loader settings');
  return data;
}

export async function fetchLoaderPreviewLua(variant) {
  const res = await authedFetch(
    `/api/loader/config?preview=${encodeURIComponent(variant)}`,
    { method: 'GET' }
  );
  const data = await res.json().catch(() => ({}));
  if (res.status === 403) throw new ForbiddenError(data.error || 'Owner access required');
  if (!res.ok) throw new Error(data.error || 'Could not generate loader preview');
  return data;
}

export async function saveMasterConfig(payload) {
  const res = await authedFetch('/api/loader/config', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 403) throw new ForbiddenError(data.error || 'Owner access required');
  if (!res.ok) throw new Error(data.error || 'Could not save master loader settings');
  return data;
}

// ---- Owner-only Key Vault APIs ----
export async function fetchOwnerKeys() {
  const res = await authedFetch('/api/keys', { method: 'GET' });
  const data = await res.json().catch(() => ({}));
  if (res.status === 403) throw new ForbiddenError(data.error || 'Owner access required');
  if (!res.ok) throw new Error(data.error || 'Could not load keys');
  return data;
}

export async function createOwnerKeys(payload) {
  const res = await authedFetch('/api/keys', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 403) throw new ForbiddenError(data.error || 'Owner access required');
  if (!res.ok) throw new Error(data.error || 'Could not create key');
  return data;
}

export async function patchOwnerKey(payload) {
  const res = await authedFetch('/api/keys', {
    method: 'PATCH',
    body: JSON.stringify(payload),
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 403) throw new ForbiddenError(data.error || 'Owner access required');
  if (!res.ok) throw new Error(data.error || 'Could not update key');
  return data;
}

export async function deleteOwnerKey(key) {
  const res = await authedFetch(
    `/api/keys?key=${encodeURIComponent(key)}`,
    { method: 'DELETE' }
  );
  const data = await res.json().catch(() => ({}));
  if (res.status === 403) throw new ForbiddenError(data.error || 'Owner access required');
  if (!res.ok) throw new Error(data.error || 'Could not delete key');
  return data;
}

export async function purgeExpiredKeys() {
  const res = await authedFetch('/api/keys?purge=expired', { method: 'DELETE' });
  const data = await res.json().catch(() => ({}));
  if (res.status === 403) throw new ForbiddenError(data.error || 'Owner access required');
  if (!res.ok) throw new Error(data.error || 'Could not purge expired keys');
  return data;
}

// ---- Public Key Portal APIs (no login required) ----
export async function fetchKeyPortalStatus(sessionToken = '') {
  const q = sessionToken ? `?sid=${encodeURIComponent(sessionToken)}` : '';
  const res = await fetch(`/api/key/portal${q}`, { cache: 'no-store' });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Could not load key portal');
  return data;
}

export async function startKeyPortalSession(sessionToken = '') {
  const res = await fetch('/api/key/portal', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ action: 'start', sessionToken }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Could not start checkpoint');
  return data;
}

export async function completeKeyCheckpoint({ step, hash, sessionToken, referrer }) {
  const res = await fetch('/api/key/portal', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      action: 'checkpoint',
      step,
      hash,
      sessionToken,
      referrer,
    }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || 'Could not verify checkpoint');
    err.restart = Boolean(data.restart);
    err.bypassBlocked = Boolean(data.bypassBlocked);
    throw err;
  }
  return data;
}
