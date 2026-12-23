import { useCallback, useEffect, useMemo, useState } from 'react';
import NumberFlow from '@number-flow/react';
import { Switch } from '@base-ui/react/switch';
import { toast } from 'sonner';
import {
  Ban,
  Check,
  Clock,
  Copy,
  ExternalLink,
  KeyRound,
  Loader2,
  Menu as MenuIcon,
  Plus,
  RefreshCw,
  RotateCcw,
  Save,
  Search,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Trash2,
} from 'lucide-react';
import clsx from 'clsx';
import { useAppStore } from '../store/useAppStore';
import {
  createOwnerKeys,
  deleteOwnerKey,
  fetchMasterConfig,
  fetchOwnerKeys,
  patchOwnerKey,
  purgeExpiredKeys,
  saveMasterConfig,
} from '../lib/api';
import { copyToClipboard, formatRelativeTime } from '../lib/format';
import { Button } from './ui/Button';

const DURATION_PRESETS = [
  { label: '6h', hours: 6 },
  { label: '12h', hours: 12 },
  { label: '24h', hours: 24 },
  { label: '48h', hours: 48 },
  { label: '7d', hours: 168 },
];

function formatRemaining(expiresAt, lifetime) {
  if (lifetime || !expiresAt) return 'Lifetime';
  const diff = expiresAt - Date.now();
  if (diff <= 0) return 'Expired';
  const mins = Math.floor(diff / 60000);
  if (mins < 60) return `${mins}m left`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 48) return `${hrs}h ${mins % 60}m left`;
  return `${Math.floor(hrs / 24)}d left`;
}

export function KeySystemStudio({ isMobile }) {
  const setMobileDrawerOpen = useAppStore((s) => s.setMobileDrawerOpen);

  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [config, setConfig] = useState(null);
  const [origin, setOrigin] = useState(() => window.location.origin);

  const [antiBypassInput, setAntiBypassInput] = useState('');
  const [keys, setKeys] = useState([]);
  const [stats, setStats] = useState({
    total: 0,
    active: 0,
    expired: 0,
    revoked: 0,
    totalUses: 0,
  });
  const [keyFilter, setKeyFilter] = useState('');
  const [copiedId, setCopiedId] = useState('');

  // Quick manual key generator state
  const [genTier, setGenTier] = useState('standard');
  const [genHours, setGenHours] = useState(24);
  const [genCount, setGenCount] = useState(1);
  const [genNote, setGenNote] = useState('');
  const [creatingKey, setCreatingKey] = useState(false);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [cfgRes, keysRes] = await Promise.all([
        fetchMasterConfig(),
        fetchOwnerKeys(),
      ]);
      setConfig(cfgRes.config);
      if (cfgRes.origin) setOrigin(cfgRes.origin);
      setKeys(keysRes.keys || []);
      setStats(
        keysRes.stats || { total: 0, active: 0, expired: 0, revoked: 0, totalUses: 0 }
      );
    } catch (err) {
      toast.error(err?.message || 'Could not load key system');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const ks = config?.keySystem || null;
  const portalUrl = `${origin}/key`;

  function updateKs(field, value) {
    setConfig((prev) =>
      prev
        ? {
            ...prev,
            keySystem: {
              ...prev.keySystem,
              [field]: value,
            },
          }
        : prev
    );
  }

  function updateCheckpoint(idx, field, value) {
    const list = [...(ks?.checkpoints || [])];
    list[idx] = { ...list[idx], [field]: value };
    updateKs('checkpoints', list);
  }

  function addCheckpoint() {
    const list = [...(ks?.checkpoints || [])];
    if (list.length >= 5) {
      toast.error('Maximum 5 checkpoints');
      return;
    }
    list.push({ url: '', label: `Linkvertise Checkpoint ${list.length + 1}` });
    updateKs('checkpoints', list);
  }

  function removeCheckpoint(idx) {
    const list = [...(ks?.checkpoints || [])];
    list.splice(idx, 1);
    updateKs('checkpoints', list);
  }

  async function handleSaveSettings() {
    if (!config || saving) return;
    setSaving(true);
    try {
      const payload = {
        ...config,
        keySystem: {
          ...config.keySystem,
          ...(antiBypassInput.trim()
            ? { linkvertiseAntiBypassToken: antiBypassInput.trim() }
            : {}),
        },
      };
      const res = await saveMasterConfig(payload);
      setConfig(res.config);
      setAntiBypassInput('');
      toast.success('Key System & Linkvertise settings saved');
    } catch (err) {
      toast.error(err?.message || 'Could not save settings');
    } finally {
      setSaving(false);
    }
  }

  async function handleClearAntiBypass() {
    if (!config || saving) return;
    setSaving(true);
    try {
      const res = await saveMasterConfig({
        ...config,
        keySystem: {
          ...config.keySystem,
          clearAntiBypassToken: true,
        },
      });
      setConfig(res.config);
      setAntiBypassInput('');
      toast.success('Removed Linkvertise Anti-Bypass token');
    } catch (err) {
      toast.error(err?.message || 'Could not clear token');
    } finally {
      setSaving(false);
    }
  }

  async function handleCopyText(text, id, label = 'Copied') {
    if (await copyToClipboard(text)) {
      setCopiedId(id);
      toast.success(label);
      setTimeout(() => setCopiedId(''), 1600);
    }
  }

  async function handleGenerateKeys(e) {
    e.preventDefault();
    if (creatingKey) return;
    setCreatingKey(true);
    try {
      const res = await createOwnerKeys({
        tier: genTier,
        lifetime: genTier === 'lifetime',
        durationHours: genTier === 'lifetime' ? null : Number(genHours) || 24,
        count: Number(genCount) || 1,
        note: genNote.trim(),
      });
      const minted = res.keys || [];
      if (minted.length === 1) {
        await copyToClipboard(minted[0].key);
        toast.success(`Created & copied ${minted[0].key}`);
      } else if (minted.length > 1) {
        await copyToClipboard(minted.map((k) => k.key).join('\n'));
        toast.success(`Created & copied ${minted.length} keys`);
      }
      setGenNote('');
      const refreshed = await fetchOwnerKeys();
      setKeys(refreshed.keys || []);
      setStats(refreshed.stats || stats);
    } catch (err) {
      toast.error(err?.message || 'Could not create key');
    } finally {
      setCreatingKey(false);
    }
  }

  async function handleKeyAction(keyCode, action, extra = {}) {
    try {
      await patchOwnerKey({ key: keyCode, action, ...extra });
      const refreshed = await fetchOwnerKeys();
      setKeys(refreshed.keys || []);
      setStats(refreshed.stats || stats);
      const labels = {
        revoke: 'Key revoked',
        restore: 'Key restored',
        reset_hwid: 'HWID lock reset',
        extend: 'Extended key by +24h',
      };
      toast.success(labels[action] || 'Key updated');
    } catch (err) {
      toast.error(err?.message || 'Could not update key');
    }
  }

  async function handleDeleteKey(keyCode) {
    try {
      await deleteOwnerKey(keyCode);
      const refreshed = await fetchOwnerKeys();
      setKeys(refreshed.keys || []);
      setStats(refreshed.stats || stats);
      toast.success('Key deleted');
    } catch (err) {
      toast.error(err?.message || 'Could not delete key');
    }
  }

  async function handlePurgeExpired() {
    try {
      const res = await purgeExpiredKeys();
      const refreshed = await fetchOwnerKeys();
      setKeys(refreshed.keys || []);
      setStats(refreshed.stats || stats);
      toast.success(`Purged ${res.purged || 0} expired/revoked key(s)`);
    } catch (err) {
      toast.error(err?.message || 'Could not purge keys');
    }
  }

  const filteredKeys = useMemo(() => {
    const q = keyFilter.trim().toLowerCase();
    if (!q) return keys;
    return keys.filter(
      (k) =>
        k.key.toLowerCase().includes(q) ||
        (k.note || '').toLowerCase().includes(q) ||
        (k.tier || '').toLowerCase().includes(q)
    );
  }, [keys, keyFilter]);

  const checkpointsList = ks?.checkpoints || [];

  return (
    <div className="studio-view">
      <header className="topbar">
        <div className="topbar-left">
          {isMobile ? (
            <Button
              variant="ghost"
              size="icon"
              onClick={() => setMobileDrawerOpen(true)}
              aria-label="Open navigation"
            >
              <MenuIcon size={18} strokeWidth={1.5} />
            </Button>
          ) : null}
          <div className="studio-heading-group">
            <h1 className="studio-heading">Key System &amp; Linkvertise</h1>
            <span className="studio-subhead hide-xs">
              Ad-supported checkpoints &amp; server-verified keys
            </span>
          </div>
        </div>

        <div className="topbar-actions">
          <Button
            variant="secondary"
            size="sm"
            onClick={() => window.open(portalUrl, '_blank', 'noopener,noreferrer')}
          >
            <ExternalLink size={14} strokeWidth={1.5} />
            <span className="hide-xs">Open /key</span>
          </Button>
          <Button
            variant="primary"
            size="sm"
            onClick={handleSaveSettings}
            disabled={loading || saving || !config}
          >
            {saving ? (
              <Loader2 size={15} strokeWidth={1.5} className="spin" />
            ) : (
              <Save size={15} strokeWidth={1.5} />
            )}
            <span>{saving ? 'Saving…' : 'Save'}</span>
          </Button>
        </div>
      </header>

      <div className="studio-scroll">
        {loading || !config || !ks ? (
          <div className="studio-loading">
            <Loader2 size={18} strokeWidth={1.5} className="spin" />
            <span>Loading Key System…</span>
          </div>
        ) : (
          <div className="studio-container">
            {/* Public Portal Link Card */}
            <section className="studio-card">
              <div className="studio-card-head">
                <div>
                  <h2 className="studio-card-title">Public Key Portal</h2>
                  <p className="studio-card-desc">
                    This link is automatically built into your Key-Gated Nucleus UI loader&apos;s <strong>Get Key</strong> button.
                  </p>
                </div>
                <label className="studio-switch-label">
                  <span>{ks.enabled ? 'Active' : 'Paused'}</span>
                  <Switch.Root
                    checked={ks.enabled}
                    onCheckedChange={(checked) => updateKs('enabled', checked)}
                    className="ui-switch"
                  >
                    <Switch.Thumb className="ui-switch-thumb" />
                  </Switch.Root>
                </label>
              </div>
              <div className="studio-snippet-row">
                <code className="studio-snippet-code">{portalUrl}</code>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => handleCopyText(portalUrl, 'portal', 'Key portal URL copied')}
                >
                  {copiedId === 'portal' ? (
                    <Check size={14} strokeWidth={1.5} />
                  ) : (
                    <Copy size={14} strokeWidth={1.5} />
                  )}
                  <span>{copiedId === 'portal' ? 'Copied' : 'Copy URL'}</span>
                </Button>
              </div>
            </section>

            {/* Linkvertise Setup Card */}
            <section className="studio-card">
              <div className="studio-card-head">
                <div>
                  <h2 className="studio-card-title">Linkvertise Monetization Checkpoints</h2>
                  <p className="studio-card-desc">
                    Copy the Target URL below, create a <strong>Link / Target URL</strong> post on Linkvertise, and paste your Linkvertise link back here.
                  </p>
                </div>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() =>
                    window.open(
                      'https://linkvertise.com/posts/create/targetType',
                      '_blank',
                      'noopener,noreferrer'
                    )
                  }
                >
                  <ExternalLink size={14} strokeWidth={1.5} />
                  <span>Open Linkvertise</span>
                </Button>
              </div>

              <div className="checkpoint-list">
                {checkpointsList.length === 0 ? (
                  <div className="studio-empty-box">
                    <KeyRound size={18} strokeWidth={1.5} />
                    <span>No Linkvertise checkpoints yet. Add Checkpoint 1 to activate ad-supported key generation.</span>
                    <Button variant="primary" size="sm" onClick={addCheckpoint}>
                      <Plus size={14} strokeWidth={1.5} />
                      <span>Add Checkpoint 1</span>
                    </Button>
                  </div>
                ) : (
                  checkpointsList.map((cp, idx) => {
                    const targetUrl = `${origin}/key/checkpoint/${idx + 1}`;
                    return (
                      <div key={idx} className="checkpoint-item">
                        <div className="checkpoint-head">
                          <span className="checkpoint-step-badge tabular">
                            Checkpoint {idx + 1}
                          </span>
                          <Button
                            variant="ghost"
                            size="icon-sm"
                            onClick={() => removeCheckpoint(idx)}
                            aria-label={`Remove checkpoint ${idx + 1}`}
                          >
                            <Trash2 size={14} strokeWidth={1.5} />
                          </Button>
                        </div>

                        <div className="checkpoint-target-box">
                          <div className="checkpoint-target-label">
                            Step 1 — Paste this Target URL into Linkvertise:
                          </div>
                          <div className="checkpoint-target-row">
                            <code className="checkpoint-target-code">{targetUrl}</code>
                            <Button
                              variant="secondary"
                              size="sm"
                              onClick={() =>
                                handleCopyText(
                                  targetUrl,
                                  `target-${idx}`,
                                  `Target URL #${idx + 1} copied`
                                )
                              }
                            >
                              {copiedId === `target-${idx}` ? (
                                <Check size={13} strokeWidth={1.5} />
                              ) : (
                                <Copy size={13} strokeWidth={1.5} />
                              )}
                              <span>Copy</span>
                            </Button>
                          </div>
                        </div>

                        <div className="studio-field">
                          <label className="studio-label" htmlFor={`cp-url-${idx}`}>
                            Step 2 — Paste the Linkvertise link you created:
                          </label>
                          <input
                            id={`cp-url-${idx}`}
                            type="url"
                            className="ui-input"
                            value={cp.url || ''}
                            onChange={(e) => updateCheckpoint(idx, 'url', e.target.value)}
                            placeholder="https://link-target.net/123456/your-key-step"
                          />
                        </div>
                      </div>
                    );
                  })
                )}

                {checkpointsList.length > 0 && checkpointsList.length < 5 ? (
                  <div>
                    <Button variant="secondary" size="sm" onClick={addCheckpoint}>
                      <Plus size={14} strokeWidth={1.5} />
                      <span>Add another checkpoint (multi-step ads)</span>
                    </Button>
                  </div>
                ) : null}
              </div>

              {/* Anti-Bypassing API Token */}
              <div className="antibypass-box">
                <div className="antibypass-head">
                  <div className="antibypass-title">
                    {ks.hasAntiBypassToken ? (
                      <ShieldCheck size={16} strokeWidth={1.5} className="icon-positive" />
                    ) : (
                      <ShieldAlert size={16} strokeWidth={1.5} className="icon-warning" />
                    )}
                    <span>Linkvertise Anti-Bypassing API Token</span>
                    {ks.hasAntiBypassToken ? (
                      <span className="status-pill is-positive">
                        Active {ks.antiBypassTokenHint}
                      </span>
                    ) : (
                      <span className="status-pill">Recommended</span>
                    )}
                  </div>
                  {ks.hasAntiBypassToken ? (
                    <Button variant="ghost" size="sm" onClick={handleClearAntiBypass}>
                      Remove token
                    </Button>
                  ) : null}
                </div>
                <p className="studio-card-desc">
                  Enable <strong>Anti-Bypassing</strong> in your Linkvertise Publisher Account settings and paste your 64-character token here. Every completion is cryptographically verified server-side within 10s so bypassers cannot generate free keys.
                </p>
                <input
                  type="password"
                  className="ui-input"
                  value={antiBypassInput}
                  onChange={(e) => setAntiBypassInput(e.target.value)}
                  placeholder={
                    ks.hasAntiBypassToken
                      ? 'Paste a new 64-char token to replace the saved one'
                      : 'Paste your 64-character Linkvertise Anti-Bypass token'
                  }
                  autoComplete="off"
                />
              </div>

              {/* Key Expiration & Anti-Crack Rules */}
              <div className="studio-grid-2" style={{ marginTop: 16 }}>
                <div className="studio-field">
                  <label className="studio-label" htmlFor="ks-prefix">
                    Key prefix
                  </label>
                  <input
                    id="ks-prefix"
                    type="text"
                    className="ui-input"
                    value={ks.keyPrefix || ''}
                    onChange={(e) => updateKs('keyPrefix', e.target.value.toUpperCase())}
                    placeholder="HUB"
                    maxLength={8}
                  />
                </div>

                <div className="studio-field">
                  <span className="studio-label">Linkvertise key duration</span>
                  <div className="duration-chips">
                    {DURATION_PRESETS.map((p) => (
                      <button
                        key={p.hours}
                        type="button"
                        className={clsx(
                          'duration-chip',
                          ks.durationHours === p.hours && 'is-active'
                        )}
                        onClick={() => updateKs('durationHours', p.hours)}
                      >
                        {p.label}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              <div className="studio-toggle-row">
                <div>
                  <div className="studio-toggle-title">HWID Device Lock</div>
                  <div className="studio-toggle-desc">
                    Binds each key to the first Roblox device/executor that verifies it so users cannot share one key with everyone.
                  </div>
                </div>
                <Switch.Root
                  checked={ks.hwidLock !== false}
                  onCheckedChange={(checked) => updateKs('hwidLock', checked)}
                  className="ui-switch"
                >
                  <Switch.Thumb className="ui-switch-thumb" />
                </Switch.Root>
              </div>

              {!ks.hasAntiBypassToken ? (
                <div className="studio-toggle-row">
                  <div>
                    <div className="studio-toggle-title">
                      Fallback minimum ad wait ({ks.minWaitSeconds || 8}s) &amp; strict referrer
                    </div>
                    <div className="studio-toggle-desc">
                      Blocks instant direct-URL skips when no Linkvertise Anti-Bypass token is set.
                    </div>
                  </div>
                  <div className="studio-inline-row">
                    <input
                      type="number"
                      min={3}
                      max={60}
                      className="ui-input studio-num-input tabular"
                      value={ks.minWaitSeconds || 8}
                      onChange={(e) => updateKs('minWaitSeconds', Number(e.target.value))}
                      aria-label="Minimum wait seconds"
                    />
                    <Switch.Root
                      checked={Boolean(ks.requireReferrer)}
                      onCheckedChange={(checked) => updateKs('requireReferrer', checked)}
                      className="ui-switch"
                    >
                      <Switch.Thumb className="ui-switch-thumb" />
                    </Switch.Root>
                  </div>
                </div>
              ) : null}
            </section>

            {/* Key Vault & Manual Key Generator */}
            <section className="studio-card">
              <div className="studio-card-head">
                <div>
                  <h2 className="studio-card-title">Key Vault</h2>
                  <p className="studio-card-desc">
                    Mint custom VIP or Lifetime keys for friends/buyers, reset device locks, or revoke leaked keys.
                  </p>
                </div>
                <div className="studio-inline-row">
                  <Button variant="ghost" size="sm" onClick={loadAll}>
                    <RefreshCw size={14} strokeWidth={1.5} />
                    <span>Refresh</span>
                  </Button>
                  <Button variant="secondary" size="sm" onClick={handlePurgeExpired}>
                    <Trash2 size={14} strokeWidth={1.5} />
                    <span>Purge expired</span>
                  </Button>
                </div>
              </div>

              <div className="kpi-strip">
                <div className="kpi-cell">
                  <span className="kpi-label">Active</span>
                  <span className="kpi-value tabular is-positive">
                    <NumberFlow value={stats.active} />
                  </span>
                </div>
                <div className="kpi-cell">
                  <span className="kpi-label">Total Uses</span>
                  <span className="kpi-value tabular">
                    <NumberFlow value={stats.totalUses} />
                  </span>
                </div>
                <div className="kpi-cell">
                  <span className="kpi-label">Expired</span>
                  <span className="kpi-value tabular">
                    <NumberFlow value={stats.expired} />
                  </span>
                </div>
                <div className="kpi-cell">
                  <span className="kpi-label">Revoked</span>
                  <span className="kpi-value tabular">
                    <NumberFlow value={stats.revoked} />
                  </span>
                </div>
              </div>

              <form className="keygen-bar" onSubmit={handleGenerateKeys}>
                <select
                  className="ui-select"
                  value={genTier}
                  onChange={(e) => setGenTier(e.target.value)}
                  aria-label="Key tier"
                >
                  <option value="standard">Standard Key</option>
                  <option value="vip">VIP Key</option>
                  <option value="lifetime">Lifetime Key</option>
                </select>
                {genTier !== 'lifetime' ? (
                  <select
                    className="ui-select"
                    value={genHours}
                    onChange={(e) => setGenHours(Number(e.target.value))}
                    aria-label="Key duration"
                  >
                    <option value={6}>6 hours</option>
                    <option value={12}>12 hours</option>
                    <option value={24}>24 hours</option>
                    <option value={72}>3 days</option>
                    <option value={168}>7 days</option>
                    <option value={720}>30 days</option>
                  </select>
                ) : null}
                <input
                  type="number"
                  min={1}
                  max={25}
                  value={genCount}
                  onChange={(e) => setGenCount(Number(e.target.value))}
                  className="ui-input studio-num-input tabular"
                  title="Batch count (1–25)"
                  aria-label="Key count"
                />
                <input
                  type="text"
                  value={genNote}
                  onChange={(e) => setGenNote(e.target.value)}
                  className="ui-input keygen-note"
                  placeholder="Optional note (e.g. Discord user)"
                />
                <Button type="submit" variant="primary" size="sm" disabled={creatingKey}>
                  {creatingKey ? (
                    <Loader2 size={14} strokeWidth={1.5} className="spin" />
                  ) : (
                    <Plus size={14} strokeWidth={1.5} />
                  )}
                  <span>Generate</span>
                </Button>
              </form>

              <div className="key-search-row">
                <Search size={15} strokeWidth={1.5} className="sidebar-filter-icon" />
                <input
                  type="text"
                  className="sidebar-filter-input"
                  value={keyFilter}
                  onChange={(e) => setKeyFilter(e.target.value)}
                  placeholder="Filter keys by code, tier, or note…"
                />
              </div>

              {filteredKeys.length === 0 ? (
                <div className="studio-empty-box">
                  <KeyRound size={18} strokeWidth={1.5} />
                  <span>
                    {keys.length === 0
                      ? 'No keys issued yet. Keys from Linkvertise or generated above will appear here.'
                      : 'No keys match your search.'}
                  </span>
                </div>
              ) : (
                <div className="key-list">
                  {filteredKeys.map((item) => {
                    const statusClass = item.revoked
                      ? 'is-negative'
                      : item.expired
                        ? 'is-muted'
                        : 'is-positive';
                    const statusLabel = item.revoked
                      ? 'Revoked'
                      : item.expired
                        ? 'Expired'
                        : 'Active';
                    return (
                      <div key={item.key} className="key-row">
                        <div className="key-row-main">
                          <div className="key-row-top">
                            <code className="key-row-code">{item.key}</code>
                            <span className={clsx('status-pill', statusClass)}>
                              {statusLabel}
                            </span>
                            <span className="status-pill">{item.tier}</span>
                            {item.hwidBound ? (
                              <span className="status-pill" title={`Device hash ${item.hwidHint}`}>
                                <Smartphone size={11} strokeWidth={1.5} />
                                HWID
                              </span>
                            ) : null}
                          </div>
                          <div className="key-row-meta tabular">
                            <span>{formatRemaining(item.expiresAt, item.lifetime)}</span>
                            <span>·</span>
                            <span>{item.uses} uses</span>
                            {item.note ? (
                              <>
                                <span>·</span>
                                <span>{item.note}</span>
                              </>
                            ) : null}
                            {item.createdAt ? (
                              <>
                                <span>·</span>
                                <span>{formatRelativeTime(item.createdAt)}</span>
                              </>
                            ) : null}
                          </div>
                        </div>

                        <div className="key-row-actions">
                          <Button
                            variant="ghost"
                            size="icon-sm"
                            onClick={() => handleCopyText(item.key, item.key, 'Key copied')}
                            title="Copy key"
                            aria-label="Copy key"
                          >
                            {copiedId === item.key ? (
                              <Check size={14} strokeWidth={1.5} />
                            ) : (
                              <Copy size={14} strokeWidth={1.5} />
                            )}
                          </Button>
                          {item.hwidBound ? (
                            <Button
                              variant="ghost"
                              size="icon-sm"
                              onClick={() => handleKeyAction(item.key, 'reset_hwid')}
                              title="Reset HWID device lock"
                              aria-label="Reset HWID"
                            >
                              <RotateCcw size={14} strokeWidth={1.5} />
                            </Button>
                          ) : null}
                          {!item.lifetime ? (
                            <Button
                              variant="ghost"
                              size="icon-sm"
                              onClick={() => handleKeyAction(item.key, 'extend', { hours: 24 })}
                              title="Extend +24h"
                              aria-label="Extend 24 hours"
                            >
                              <Clock size={14} strokeWidth={1.5} />
                            </Button>
                          ) : null}
                          <Button
                            variant="ghost"
                            size="icon-sm"
                            onClick={() =>
                              handleKeyAction(item.key, item.revoked ? 'restore' : 'revoke')
                            }
                            title={item.revoked ? 'Restore key' : 'Revoke key'}
                            aria-label={item.revoked ? 'Restore key' : 'Revoke key'}
                          >
                            <Ban size={14} strokeWidth={1.5} />
                          </Button>
                          <Button
                            variant="danger"
                            size="icon-sm"
                            onClick={() => handleDeleteKey(item.key)}
                            title="Delete key"
                            aria-label="Delete key"
                          >
                            <Trash2 size={14} strokeWidth={1.5} />
                          </Button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </section>
          </div>
        )}
      </div>
    </div>
  );
}
