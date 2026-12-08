export class UnauthorizedError extends Error {
  constructor(message = 'Session expired') {
    super(message);
    this.name = 'UnauthorizedError';
  }
}

export async function apiRequest(path, password, opts = {}) {
  const headers = {
    'Content-Type': 'application/json',
    'x-edit-password': password || '',
    ...(opts.headers || {}),
  };
  const res = await fetch(path, { ...opts, headers });
  if (res.status === 401) {
    throw new UnauthorizedError();
  }
  return res;
}

export async function fetchScripts(password) {
  const res = await fetch('/api/scripts', {
    headers: { 'x-edit-password': password || '' },
  });
  if (res.status === 401) {
    throw new UnauthorizedError('Incorrect password');
  }
  if (!res.ok) {
    throw new Error(`Server error (${res.status})`);
  }
  const data = await res.json();
  return data.scripts || [];
}

export async function fetchScriptById(id, password) {
  const res = await apiRequest(`/api/scripts/${encodeURIComponent(id)}`, password);
  if (!res.ok) {
    throw new Error(`Could not load script (${res.status})`);
  }
  const data = await res.json();
  return data.script;
}

export async function saveScript(payload, password) {
  const res = await apiRequest('/api/scripts', password, {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.error || 'Could not save script');
  }
  return data.script;
}

export async function deleteScriptById(id, password) {
  const res = await apiRequest(`/api/scripts/${encodeURIComponent(id)}`, password, {
    method: 'DELETE',
  });
  if (!res.ok) {
    throw new Error('Could not delete script');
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
