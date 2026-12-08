export function formatRelativeTime(ts) {
  if (!ts) return '';
  const diff = Math.max(0, (Date.now() - ts) / 1000);
  if (diff < 60) return 'Just now';
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  if (diff < 86400 * 7) return `${Math.floor(diff / 86400)}d ago`;
  return new Date(ts).toLocaleDateString(undefined, {
    month: 'short',
    day: 'numeric',
  });
}

export function formatByteParts(bytes) {
  if (bytes < 1024) return { value: bytes, unit: ' B', decimals: 0 };
  if (bytes < 1024 * 1024) {
    return { value: Number((bytes / 1024).toFixed(1)), unit: ' KB', decimals: 1 };
  }
  return {
    value: Number((bytes / (1024 * 1024)).toFixed(2)),
    unit: ' MB',
    decimals: 2,
  };
}

export function formatBytes(bytes) {
  const { value, unit, decimals } = formatByteParts(bytes);
  return `${decimals ? value.toFixed(decimals) : value}${unit}`;
}

export function getByteLength(str) {
  return new TextEncoder().encode(str || '').length;
}

export function buildLoadstring(id) {
  return `loadstring(game:HttpGet("${window.location.origin}/api/s/${id}"))()`;
}

export function buildRawUrl(id) {
  return `${window.location.origin}/api/s/${id}`;
}

export async function copyToClipboard(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    ta.style.pointerEvents = 'none';
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } catch {
      ok = false;
    }
    ta.remove();
    return ok;
  }
}

export function downloadLuaFile(filename, content) {
  const safeBase = (filename || 'script').replace(/[^a-z0-9_-]+/gi, '_') || 'script';
  const name = safeBase.endsWith('.lua') ? safeBase : `${safeBase}.lua`;
  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
