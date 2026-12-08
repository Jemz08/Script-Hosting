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
  const res = await fetch(`/api/s/${encodeURIComponent(id)}`, {
    cache: 'no-store',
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
