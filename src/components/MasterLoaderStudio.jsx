import { useCallback, useEffect, useMemo, useState } from 'react';
import { motion } from 'motion/react';
import { Switch } from '@base-ui/react/switch';
import { Dialog } from '@base-ui/react/dialog';
import { toast } from 'sonner';
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  Check,
  Code2,
  Copy,
  ExternalLink,
  KeyRound,
  Layers,
  Link2,
  Loader2,
  Lock,
  Menu as MenuIcon,
  Plus,
  Save,
  ShieldCheck,
  Sparkles,
  Trash2,
  Unlock,
  X,
} from 'lucide-react';
import clsx from 'clsx';
import { useAppStore } from '../store/useAppStore';
import {
  fetchLoaderPreviewLua,
  fetchMasterConfig,
  requestServerObfuscation,
  saveMasterConfig,
} from '../lib/api';
import { OBFUSCATOR_ENGINES } from '../lib/engines';
import { copyToClipboard } from '../lib/format';
import { highlightLuaHtml } from '../lib/highlighter';
import { Button } from './ui/Button';

const NUCLEUS_THEME_SWATCHES = [
  { id: 'Violet', label: 'Violet', bg: '#0d0b13', accent: '#b094ff' },
  { id: 'Midnight', label: 'Midnight', bg: '#0c0e12', accent: '#96b4ff' },
  { id: 'Default', label: 'Mono', bg: '#0e0e0e', accent: '#e6e6eb' },
  { id: 'Obsidian', label: 'Obsidian', bg: '#030303', accent: '#f5f5f8' },
  { id: 'Ocean', label: 'Ocean', bg: '#0a0f11', accent: '#78dce6' },
  { id: 'Mint', label: 'Mint', bg: '#0a100e', accent: '#82ebbe' },
  { id: 'Moss', label: 'Moss', bg: '#0c100c', accent: '#b0deaa' },
  { id: 'Lavender', label: 'Lavender', bg: '#0e0e12', accent: '#ebc7f6' },
  { id: 'Rose', label: 'Rose', bg: '#120c0e', accent: '#ffaac3' },
  { id: 'Crimson', label: 'Crimson', bg: '#100b0b', accent: '#ff8080' },
  { id: 'Ember', label: 'Ember', bg: '#110e0b', accent: '#ffbe8c' },
  { id: 'Amber', label: 'Amber', bg: '#100e09', accent: '#ffd26e' },
  { id: 'Slate', label: 'Slate', bg: '#0f1114', accent: '#c8d4e4' },
  { id: 'Light', label: 'Light', bg: '#f3f3f5', accent: '#1e1e22' },
];

const ICON_PRESETS = ['play', 'sparkles', 'sword', 'zap', 'shield', 'code', 'flame', 'star'];

export function MasterLoaderStudio({ isMobile }) {
  const scripts = useAppStore((s) => s.scripts);
  const theme = useAppStore((s) => s.theme);
  const setMobileDrawerOpen = useAppStore((s) => s.setMobileDrawerOpen);
  const setActiveView = useAppStore((s) => s.setActiveView);

  const [variant, setVariant] = useState('free'); // 'free' | 'keyed'
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [config, setConfig] = useState(null);
  const [origin, setOrigin] = useState(() => window.location.origin);
  const [staleObf, setStaleObf] = useState({ free: false, keyed: false });
  const [copiedVariant, setCopiedVariant] = useState('');

  // External script quick add
  const [extOpen, setExtOpen] = useState(false);
  const [extTitle, setExtTitle] = useState('');
  const [extUrl, setExtUrl] = useState('');
  const [extCategory, setExtCategory] = useState('Scripts');

  // Preview Lua dialog
  const [previewOpen, setPreviewOpen] = useState(false);
  const [previewLua, setPreviewLua] = useState('');
  const [previewLoading, setPreviewLoading] = useState(false);

  // Optional loader obfuscation
  const [obfEngine, setObfEngine] = useState('aegisvm');
  const [publishingObf, setPublishingObf] = useState(false);

  const loadConfig = useCallback(async () => {
    setLoading(true);
    try {
      const data = await fetchMasterConfig();
      setConfig(data.config);
      if (data.origin) setOrigin(data.origin);
      setStaleObf(data.staleObfuscation || { free: false, keyed: false });
    } catch (err) {
      toast.error(err?.message || 'Could not load master loader settings');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadConfig();
  }, [loadConfig]);

  const activeVariant = config ? config[variant] : null;
  const loaderUrl = `${origin}/api/loader/${variant}`;
  const loaderSnippet = `loadstring(game:HttpGet("${loaderUrl}"))()`;
  const hasCheckpoints = (config?.keySystem?.checkpoints || []).length > 0;

  const selectedIdSet = useMemo(() => {
    const s = new Set();
    for (const item of activeVariant?.scripts || []) {
      s.add(item.id);
    }
    return s;
  }, [activeVariant]);

  const previewHtml = useMemo(() => {
    if (!previewLua) return '';
    return highlightLuaHtml(previewLua, theme, null);
  }, [previewLua, theme]);

  function updateRootField(key, value) {
    setConfig((prev) => (prev ? { ...prev, [key]: value } : prev));
  }

  function updateVariantField(key, value) {
    setConfig((prev) =>
      prev
        ? {
            ...prev,
            [variant]: {
              ...prev[variant],
              [key]: value,
            },
          }
        : prev
    );
  }

  function toggleHostedScript(script) {
    if (!config) return;
    const current = config[variant].scripts || [];
    const exists = current.some((s) => s.id === script.id);
    const next = exists
      ? current.filter((s) => s.id !== script.id)
      : [
          ...current,
          {
            id: script.id,
            title: script.name || 'Untitled Script',
            desc: script.description || '',
            category: 'Scripts',
            icon: 'play',
          },
        ];
    updateVariantField('scripts', next);
  }

  function addExternalScript(e) {
    e.preventDefault();
    const title = extTitle.trim();
    const url = extUrl.trim();
    if (!title || !/^https?:\/\//i.test(url)) {
      toast.error('Enter a title and a valid http(s) script URL');
      return;
    }
    const id = `ext_${Date.now().toString(36)}`;
    const next = [
      ...(config[variant].scripts || []),
      {
        id,
        title,
        desc: '',
        category: extCategory.trim() || 'Scripts',
        icon: 'external-link',
        externalUrl: url,
      },
    ];
    updateVariantField('scripts', next);
    setExtTitle('');
    setExtUrl('');
    setExtOpen(false);
    toast.success(`Added ${title}`);
  }

  function updateScriptEntry(idx, field, value) {
    const list = [...(config[variant].scripts || [])];
    list[idx] = { ...list[idx], [field]: value };
    updateVariantField('scripts', list);
  }

  function moveScriptEntry(idx, delta) {
    const list = [...(config[variant].scripts || [])];
    const target = idx + delta;
    if (target < 0 || target >= list.length) return;
    const [item] = list.splice(idx, 1);
    list.splice(target, 0, item);
    updateVariantField('scripts', list);
  }

  function removeScriptEntry(idx) {
    const list = [...(config[variant].scripts || [])];
    list.splice(idx, 1);
    updateVariantField('scripts', list);
  }

  async function handleSave() {
    if (!config || saving) return;
    setSaving(true);
    try {
      const res = await saveMasterConfig(config);
      setConfig(res.config);
      setStaleObf(res.staleObfuscation || { free: false, keyed: false });
      toast.success('Master Loader settings saved');
    } catch (err) {
      toast.error(err?.message || 'Could not save settings');
    } finally {
      setSaving(false);
    }
  }

  async function handleCopyLoader() {
    const ok = await copyToClipboard(loaderSnippet);
    if (ok) {
      setCopiedVariant(variant);
      toast.success(
        `${variant === 'keyed' ? 'Key-Gated' : 'Free'} Master Loader loadstring copied`
      );
      setTimeout(() => setCopiedVariant(''), 1800);
    }
  }

  async function handleOpenPreview() {
    if (!config) return;
    setPreviewOpen(true);
    setPreviewLoading(true);
    try {
      // Save first so preview matches latest edits
      const saved = await saveMasterConfig(config);
      setConfig(saved.config);
      setStaleObf(saved.staleObfuscation || { free: false, keyed: false });
      const data = await fetchLoaderPreviewLua(variant);
      setPreviewLua(data.lua || '');
    } catch (err) {
      toast.error(err?.message || 'Could not generate preview');
      setPreviewOpen(false);
    } finally {
      setPreviewLoading(false);
    }
  }

  async function handlePublishObfuscated() {
    if (!config || publishingObf) return;
    setPublishingObf(true);
    const meta = OBFUSCATOR_ENGINES.find((e) => e.id === obfEngine) || OBFUSCATOR_ENGINES[0];
    const toastId = toast.loading(
      `Protecting ${variant === 'keyed' ? 'Key-Gated' : 'Free'} Loader with ${meta.name}…`
    );
    try {
      const saved = await saveMasterConfig(config);
      setConfig(saved.config);
      const preview = await fetchLoaderPreviewLua(variant);
      const obf = await requestServerObfuscation(obfEngine, preview.lua, meta.defaults);
      const pub = await saveMasterConfig({
        action: 'publish_obfuscated',
        variant,
        engine: meta.shortName,
        code: obf.output,
      });
      setConfig(pub.config);
      setStaleObf(pub.staleObfuscation || { free: false, keyed: false });
      toast.success(`Published protected ${variant === 'keyed' ? 'Key-Gated' : 'Free'} Loader`, {
        id: toastId,
      });
    } catch (err) {
      toast.error(err?.message || 'Could not obfuscate loader', { id: toastId });
    } finally {
      setPublishingObf(false);
    }
  }

  async function handleClearObfuscated() {
    if (!config || publishingObf) return;
    setPublishingObf(true);
    try {
      const res = await saveMasterConfig({ action: 'clear_obfuscated', variant });
      setConfig(res.config);
      setStaleObf(res.staleObfuscation || { free: false, keyed: false });
      toast.success('Switched back to live auto-updating loader');
    } catch (err) {
      toast.error(err?.message || 'Could not clear protected build');
    } finally {
      setPublishingObf(false);
    }
  }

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
            <h1 className="studio-heading">Master Loaders</h1>
            <span className="studio-subhead hide-xs">
              Nucleus UI v4.14.1 · Free &amp; Key-Gated
            </span>
          </div>
        </div>

        <div className="topbar-actions">
          <Button
            variant="secondary"
            size="sm"
            onClick={handleOpenPreview}
            disabled={loading || !config}
          >
            <Code2 size={15} strokeWidth={1.5} />
            <span className="hide-xs">Preview Lua</span>
          </Button>
          <Button
            variant="primary"
            size="sm"
            onClick={handleSave}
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
        {loading || !config ? (
          <div className="studio-loading">
            <Loader2 size={18} strokeWidth={1.5} className="spin" />
            <span>Loading Master Loader studio…</span>
          </div>
        ) : (
          <div className="studio-container">
            {/* Edition switcher: Free vs Key-Gated */}
            <div className="studio-edition-bar">
              <div className="edition-tabs" role="tablist" aria-label="Loader edition">
                {[
                  { id: 'free', label: 'Free Loader', icon: Unlock, count: config.free.scripts.length },
                  { id: 'keyed', label: 'Key-Gated Loader', icon: KeyRound, count: config.keyed.scripts.length },
                ].map((tab) => {
                  const Icon = tab.icon;
                  const active = variant === tab.id;
                  return (
                    <button
                      key={tab.id}
                      type="button"
                      role="tab"
                      aria-selected={active}
                      className={clsx('edition-tab', active && 'is-active')}
                      onClick={() => setVariant(tab.id)}
                    >
                      {active ? (
                        <motion.span
                          layoutId="loader-edition-pill"
                          className="edition-tab-bg"
                          transition={{ type: 'spring', bounce: 0, duration: 0.28 }}
                        />
                      ) : null}
                      <span className="edition-tab-inner">
                        <Icon size={15} strokeWidth={1.5} />
                        <span>{tab.label}</span>
                        <span className="edition-count tabular">{tab.count}</span>
                      </span>
                    </button>
                  );
                })}
              </div>

              {variant === 'keyed' && !hasCheckpoints ? (
                <button
                  type="button"
                  className="studio-warn-pill"
                  onClick={() => setActiveView('keys')}
                >
                  <AlertTriangle size={14} strokeWidth={1.5} />
                  <span>Connect Linkvertise in Keys tab</span>
                </button>
              ) : null}
            </div>

            {/* Loadstring & Protection Card */}
            <section className="studio-card">
              <div className="studio-card-head">
                <div>
                  <h2 className="studio-card-title">
                    {variant === 'keyed' ? 'Key-Gated Master Loadstring' : 'Free Master Loadstring'}
                  </h2>
                  <p className="studio-card-desc">
                    {variant === 'keyed'
                      ? 'Shows the Nucleus UI key screen before opening and verifies every script launch on the server.'
                      : 'Runs immediately in Roblox with your selected free scripts and no key prompt.'}
                  </p>
                </div>
                <label className="studio-switch-label">
                  <span>{activeVariant.enabled ? 'Enabled' : 'Disabled'}</span>
                  <Switch.Root
                    checked={activeVariant.enabled}
                    onCheckedChange={(checked) => updateVariantField('enabled', checked)}
                    className="ui-switch"
                  >
                    <Switch.Thumb className="ui-switch-thumb" />
                  </Switch.Root>
                </label>
              </div>

              <div className="studio-snippet-row">
                <code className="studio-snippet-code">{loaderSnippet}</code>
                <Button variant="primary" size="sm" onClick={handleCopyLoader}>
                  {copiedVariant === variant ? (
                    <Check size={14} strokeWidth={1.5} />
                  ) : (
                    <Copy size={14} strokeWidth={1.5} />
                  )}
                  <span>{copiedVariant === variant ? 'Copied' : 'Copy'}</span>
                </Button>
              </div>

              <div className="studio-protect-strip">
                <div className="studio-protect-info">
                  <ShieldCheck size={15} strokeWidth={1.5} />
                  {activeVariant.hasObfuscatedBuild ? (
                    <span>
                      Serving protected build ({activeVariant.obfuscatedEngine})
                      {staleObf[variant] ? (
                        <strong className="studio-stale-tag"> · Outdated — re-protect after saving</strong>
                      ) : null}
                    </span>
                  ) : (
                    <span>
                      Serving live Nucleus UI loader (updates automatically when you save)
                    </span>
                  )}
                </div>
                <div className="studio-protect-controls">
                  <select
                    className="ui-select studio-mini-select"
                    value={obfEngine}
                    onChange={(e) => setObfEngine(e.target.value)}
                    aria-label="Obfuscator engine for master loader"
                  >
                    {OBFUSCATOR_ENGINES.map((e) => (
                      <option key={e.id} value={e.id}>
                        {e.name}
                      </option>
                    ))}
                  </select>
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={handlePublishObfuscated}
                    disabled={publishingObf}
                  >
                    {publishingObf ? (
                      <Loader2 size={14} strokeWidth={1.5} className="spin" />
                    ) : (
                      <Lock size={14} strokeWidth={1.5} />
                    )}
                    <span>
                      {activeVariant.hasObfuscatedBuild ? 'Re-protect' : 'Protect loader'}
                    </span>
                  </Button>
                  {activeVariant.hasObfuscatedBuild ? (
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={handleClearObfuscated}
                      disabled={publishingObf}
                    >
                      Use live
                    </Button>
                  ) : null}
                </div>
              </div>
            </section>

            {/* Nucleus UI Appearance & Branding */}
            <section className="studio-card">
              <div className="studio-card-head">
                <div>
                  <h2 className="studio-card-title">Nucleus UI Appearance</h2>
                  <p className="studio-card-desc">
                    Customize the window header, theme, and optional Discord button loaded from{' '}
                    <code>hassanxzayn-lua/Nucleus-UI</code>.
                  </p>
                </div>
              </div>

              <div className="studio-grid-2">
                <div className="studio-field">
                  <label className="studio-label" htmlFor="loader-title">
                    Window title
                  </label>
                  <input
                    id="loader-title"
                    type="text"
                    className="ui-input"
                    value={activeVariant.title || ''}
                    onChange={(e) => updateVariantField('title', e.target.value)}
                    placeholder={variant === 'keyed' ? 'Premium Hub' : 'Free Hub'}
                  />
                </div>
                <div className="studio-field">
                  <label className="studio-label" htmlFor="loader-subtitle">
                    Subtitle
                  </label>
                  <input
                    id="loader-subtitle"
                    type="text"
                    className="ui-input"
                    value={activeVariant.subtitle || ''}
                    onChange={(e) => updateVariantField('subtitle', e.target.value)}
                    placeholder="v1.0 · Roblox"
                  />
                </div>
                <div className="studio-field">
                  <label className="studio-label" htmlFor="loader-author">
                    Author (shared)
                  </label>
                  <input
                    id="loader-author"
                    type="text"
                    className="ui-input"
                    value={config.hubAuthor || ''}
                    onChange={(e) => updateRootField('hubAuthor', e.target.value)}
                    placeholder="by Jemz"
                  />
                </div>
                <div className="studio-field">
                  <label className="studio-label" htmlFor="loader-discord">
                    Discord invite URL (optional)
                  </label>
                  <input
                    id="loader-discord"
                    type="url"
                    className="ui-input"
                    value={config.discordUrl || ''}
                    onChange={(e) => updateRootField('discordUrl', e.target.value)}
                    placeholder="https://discord.gg/yourserver"
                  />
                </div>
              </div>

              {variant === 'keyed' ? (
                <div className="studio-field" style={{ marginTop: 12 }}>
                  <label className="studio-label" htmlFor="loader-keynote">
                    Key screen note
                  </label>
                  <input
                    id="loader-keynote"
                    type="text"
                    className="ui-input"
                    value={activeVariant.keyNote || ''}
                    onChange={(e) => updateVariantField('keyNote', e.target.value)}
                    placeholder="Complete a quick Linkvertise step on our site to get a 24h key."
                  />
                </div>
              ) : null}

              <div className="studio-field" style={{ marginTop: 16 }}>
                <span className="studio-label">Nucleus UI Theme</span>
                <div className="nucleus-theme-grid">
                  {NUCLEUS_THEME_SWATCHES.map((sw) => {
                    const selected = activeVariant.theme === sw.id;
                    return (
                      <button
                        key={sw.id}
                        type="button"
                        className={clsx('nucleus-swatch', selected && 'is-selected')}
                        onClick={() => updateVariantField('theme', sw.id)}
                      >
                        <span
                          className="nucleus-swatch-dot"
                          style={{
                            background: sw.bg,
                            boxShadow: `inset 0 0 0 1px rgba(255,255,255,0.14)`,
                          }}
                        >
                          <span style={{ background: sw.accent }} />
                        </span>
                        <span>{sw.label}</span>
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="studio-toggle-row">
                <div>
                  <div className="studio-toggle-title">
                    Auto-unload loader when running a script
                  </div>
                  <div className="studio-toggle-desc">
                    Automatically fades out and destroys the Nucleus UI loader right as a selected loadstring starts running.
                  </div>
                </div>
                <Switch.Root
                  checked={activeVariant.autoUnload !== false}
                  onCheckedChange={(checked) => updateVariantField('autoUnload', checked)}
                  className="ui-switch"
                >
                  <Switch.Thumb className="ui-switch-thumb" />
                </Switch.Root>
              </div>

              {variant === 'keyed' ? (
                <div className="studio-toggle-row">
                  <div>
                    <div className="studio-toggle-title">
                      Block direct <code>/api/s/</code> bypass for key-only scripts
                    </div>
                    <div className="studio-toggle-desc">
                      Scripts added only to the Key-Gated Loader will return 403 on their raw URL unless a valid key is supplied.
                    </div>
                  </div>
                  <Switch.Root
                    checked={config.lockKeyedScripts !== false}
                    onCheckedChange={(checked) => updateRootField('lockKeyedScripts', checked)}
                    className="ui-switch"
                  >
                    <Switch.Thumb className="ui-switch-thumb" />
                  </Switch.Root>
                </div>
              ) : null}
            </section>

            {/* Script Picker & Ordering */}
            <section className="studio-card">
              <div className="studio-card-head">
                <div>
                  <h2 className="studio-card-title">
                    Scripts in {variant === 'keyed' ? 'Key-Gated' : 'Free'} Loader
                  </h2>
                  <p className="studio-card-desc">
                    Pick scripts from your vault or add external loadstring URLs. Scripts with the same category appear under the same Nucleus UI tab.
                  </p>
                </div>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => setExtOpen((v) => !v)}
                >
                  <Link2 size={14} strokeWidth={1.5} />
                  <span>Add external URL</span>
                </Button>
              </div>

              {extOpen ? (
                <form className="studio-ext-form" onSubmit={addExternalScript}>
                  <input
                    type="text"
                    className="ui-input"
                    placeholder="Button title (e.g. Blox Fruits Hub)"
                    value={extTitle}
                    onChange={(e) => setExtTitle(e.target.value)}
                  />
                  <input
                    type="url"
                    className="ui-input"
                    placeholder="https://raw.githubusercontent.com/.../script.lua"
                    value={extUrl}
                    onChange={(e) => setExtUrl(e.target.value)}
                  />
                  <input
                    type="text"
                    className="ui-input"
                    placeholder="Tab category (e.g. Games)"
                    value={extCategory}
                    onChange={(e) => setExtCategory(e.target.value)}
                  />
                  <Button type="submit" variant="primary" size="sm">
                    <Plus size={14} strokeWidth={1.5} />
                    <span>Add</span>
                  </Button>
                </form>
              ) : null}

              {/* Vault script checkboxes */}
              <div className="studio-vault-picker">
                <div className="studio-mini-heading">Your hosted vault scripts</div>
                {scripts.length === 0 ? (
                  <p className="studio-muted-note">
                    You don&apos;t have any hosted scripts yet. Create one in the Scripts tab first, or add an external URL above.
                  </p>
                ) : (
                  <div className="studio-chip-grid">
                    {scripts.map((s) => {
                      const picked = selectedIdSet.has(s.id);
                      return (
                        <button
                          key={s.id}
                          type="button"
                          className={clsx('vault-pick-chip', picked && 'is-picked')}
                          onClick={() => toggleHostedScript(s)}
                        >
                          {picked ? (
                            <Check size={14} strokeWidth={2} />
                          ) : (
                            <Plus size={14} strokeWidth={1.5} />
                          )}
                          <span>{s.name || 'Untitled'}</span>
                          {s.obfuscated ? (
                            <ShieldCheck size={13} strokeWidth={1.5} className="vault-chip-shield" />
                          ) : null}
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* Selected entries editor */}
              <div className="studio-selected-list">
                <div className="studio-mini-heading">
                  Loader menu order ({activeVariant.scripts.length})
                </div>
                {activeVariant.scripts.length === 0 ? (
                  <div className="studio-empty-box">
                    <Layers size={18} strokeWidth={1.5} />
                    <span>Select one or more scripts above to populate this Nucleus UI loader.</span>
                  </div>
                ) : (
                  <div className="loader-entries">
                    {activeVariant.scripts.map((entry, idx) => (
                      <div key={entry.id} className="loader-entry-row">
                        <div className="loader-entry-order">
                          <Button
                            variant="ghost"
                            size="icon-sm"
                            onClick={() => moveScriptEntry(idx, -1)}
                            disabled={idx === 0}
                            aria-label="Move up"
                          >
                            <ArrowUp size={13} strokeWidth={1.5} />
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon-sm"
                            onClick={() => moveScriptEntry(idx, 1)}
                            disabled={idx === activeVariant.scripts.length - 1}
                            aria-label="Move down"
                          >
                            <ArrowDown size={13} strokeWidth={1.5} />
                          </Button>
                        </div>

                        <div className="loader-entry-fields">
                          <input
                            type="text"
                            className="ui-input loader-entry-input"
                            value={entry.title}
                            onChange={(e) => updateScriptEntry(idx, 'title', e.target.value)}
                            placeholder="Button title"
                            aria-label="Button title"
                          />
                          <input
                            type="text"
                            className="ui-input loader-entry-input"
                            value={entry.category}
                            onChange={(e) => updateScriptEntry(idx, 'category', e.target.value)}
                            placeholder="Tab name (e.g. Main)"
                            aria-label="Tab category"
                          />
                          <input
                            type="text"
                            className="ui-input loader-entry-input loader-entry-desc"
                            value={entry.desc || ''}
                            onChange={(e) => updateScriptEntry(idx, 'desc', e.target.value)}
                            placeholder="Optional button description"
                            aria-label="Description"
                          />
                          <select
                            className="ui-select loader-entry-icon"
                            value={ICON_PRESETS.includes(entry.icon) ? entry.icon : 'play'}
                            onChange={(e) => updateScriptEntry(idx, 'icon', e.target.value)}
                            aria-label="Icon"
                          >
                            {ICON_PRESETS.map((ic) => (
                              <option key={ic} value={ic}>
                                {ic}
                              </option>
                            ))}
                          </select>
                        </div>

                        <div className="loader-entry-end">
                          <span className="loader-entry-badge">
                            {entry.externalUrl ? 'URL' : 'Vault'}
                          </span>
                          <Button
                            variant="danger"
                            size="icon-sm"
                            onClick={() => removeScriptEntry(idx)}
                            aria-label="Remove from loader"
                          >
                            <Trash2 size={13} strokeWidth={1.5} />
                          </Button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </section>
          </div>
        )}
      </div>

      {/* Preview Lua Dialog */}
      <Dialog.Root open={previewOpen} onOpenChange={setPreviewOpen}>
        <Dialog.Portal>
          <Dialog.Backdrop className="ui-dialog-backdrop" />
          <Dialog.Popup className="ui-dialog-popup ui-viewer-popup">
            <div className="ui-viewer-head">
              <div>
                <Dialog.Title className="ui-dialog-title">
                  {variant === 'keyed' ? 'Key-Gated' : 'Free'} Master Loader Preview
                </Dialog.Title>
                <Dialog.Description className="ui-dialog-desc">
                  Generated Nucleus UI v4.14.1 script served at <code>/api/loader/{variant}</code>
                </Dialog.Description>
              </div>
              <div className="ui-viewer-actions">
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={async () => {
                    if (await copyToClipboard(previewLua)) {
                      toast.success('Copied generated Lua');
                    }
                  }}
                  disabled={!previewLua}
                >
                  <Copy size={14} strokeWidth={1.5} />
                  <span>Copy Lua</span>
                </Button>
                <Button
                  variant="ghost"
                  size="icon-sm"
                  onClick={() => setPreviewOpen(false)}
                  aria-label="Close preview"
                >
                  <X size={16} strokeWidth={1.5} />
                </Button>
              </div>
            </div>
            <div className="ui-viewer-body">
              {previewLoading ? (
                <div className="studio-loading">
                  <Loader2 size={18} strokeWidth={1.5} className="spin" />
                  <span>Generating Nucleus UI loader…</span>
                </div>
              ) : (
                <pre
                  className="viewer-code"
                  dangerouslySetInnerHTML={{ __html: previewHtml }}
                />
              )}
            </div>
          </Dialog.Popup>
        </Dialog.Portal>
      </Dialog.Root>
    </div>
  );
}
