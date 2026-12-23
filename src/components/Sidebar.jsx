import { useMemo } from 'react';
import { motion } from 'motion/react';
import NumberFlow from '@number-flow/react';
import { Drawer } from 'vaul';
import {
  FileCode2,
  KeyRound,
  Layers,
  LogOut,
  Moon,
  Plus,
  Search,
  ShieldCheck,
  Sun,
  Upload,
  X,
} from 'lucide-react';
import clsx from 'clsx';
import { useAppStore } from '../store/useAppStore';
import { formatRelativeTime } from '../lib/format';
import { Button } from './ui/Button';
import { BrandMark } from './ui/BrandMark';
import { Keycap } from './ui/Keycap';
import { AppTooltip } from './ui/Tooltip';

function SidebarContent({ onUploadClick, onNewClick, layoutScope = 'desktop' }) {
  const user = useAppStore((s) => s.user);
  const scripts = useAppStore((s) => s.scripts);
  const currentId = useAppStore((s) => s.currentId);
  const activeView = useAppStore((s) => s.activeView);
  const setActiveView = useAppStore((s) => s.setActiveView);
  const sidebarFilter = useAppStore((s) => s.sidebarFilter);
  const setSidebarFilter = useAppStore((s) => s.setSidebarFilter);
  const openScript = useAppStore((s) => s.openScript);
  const setCommandOpen = useAppStore((s) => s.setCommandOpen);
  const theme = useAppStore((s) => s.theme);
  const toggleTheme = useAppStore((s) => s.toggleTheme);
  const signOut = useAppStore((s) => s.signOut);

  const isOwner = Boolean(user?.isOwner);
  const accountLabel = user?.displayName || user?.email || 'Account';

  const filtered = useMemo(() => {
    const q = sidebarFilter.trim().toLowerCase();
    if (!q) return scripts;
    return scripts.filter((item) =>
      (item.name || '').toLowerCase().includes(q)
    );
  }, [scripts, sidebarFilter]);

  return (
    <div className="sidebar-inner">
      <div className="sidebar-head">
        <div className="sidebar-brand">
          <BrandMark size={24} />
          <span className="sidebar-wordmark">Script Manager</span>
        </div>
        <AppTooltip label="Command menu" shortcut="⌘K">
          <button
            type="button"
            className="sidebar-cmd-trigger"
            onClick={() => setCommandOpen(true)}
            aria-label="Open command menu"
          >
            <Keycap>⌘K</Keycap>
          </button>
        </AppTooltip>
      </div>

      {isOwner ? (
        <div className="sidebar-nav-wrap">
          <div className="sidebar-nav-tabs" role="tablist" aria-label="Owner workspace">
            {[
              { id: 'scripts', label: 'Scripts', icon: FileCode2 },
              { id: 'loaders', label: 'Loaders', icon: Layers },
              { id: 'keys', label: 'Keys', icon: KeyRound },
            ].map((item) => {
              const Icon = item.icon;
              const active = activeView === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  className={clsx('sidebar-nav-tab', active && 'is-active')}
                  onClick={() => setActiveView(item.id)}
                >
                  {active ? (
                    <motion.span
                      layoutId={`owner-nav-pill-${layoutScope}`}
                      className="sidebar-nav-bg"
                      transition={{ type: 'spring', bounce: 0, duration: 0.28 }}
                    />
                  ) : null}
                  <span className="sidebar-nav-label">
                    <Icon size={13} strokeWidth={1.5} />
                    <span>{item.label}</span>
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      ) : null}

      <div className="sidebar-controls">
        <div className="sidebar-actions">
          <Button
            variant="primary"
            size="sm"
            className="sidebar-new-btn"
            onClick={onNewClick}
          >
            <Plus size={16} strokeWidth={1.5} />
            <span>New script</span>
          </Button>
          <AppTooltip label="Import .lua or .luau file">
            <Button
              variant="secondary"
              size="sm"
              className="sidebar-import-btn"
              onClick={onUploadClick}
            >
              <Upload size={16} strokeWidth={1.5} />
              <span>Import</span>
            </Button>
          </AppTooltip>
        </div>

        <div className="sidebar-filter">
          <Search size={15} strokeWidth={1.5} className="sidebar-filter-icon" />
          <input
            type="text"
            value={sidebarFilter}
            onChange={(e) => setSidebarFilter(e.target.value)}
            placeholder="Filter scripts"
            className="sidebar-filter-input"
            aria-label="Filter scripts"
          />
          {sidebarFilter ? (
            <button
              type="button"
              className="sidebar-filter-clear"
              onClick={() => setSidebarFilter('')}
              aria-label="Clear filter"
            >
              <X size={14} strokeWidth={1.5} />
            </button>
          ) : null}
        </div>
      </div>

      <div className="sidebar-section-head">
        <span>Your scripts</span>
        <span className="sidebar-count tabular">
          <NumberFlow value={filtered.length} />
        </span>
      </div>

      <div className="sidebar-list" role="listbox" aria-label="Hosted scripts">
        {scripts.length === 0 ? (
          <div className="sidebar-empty">
            <div className="sidebar-empty-icon">
              <FileCode2 size={18} strokeWidth={1.5} />
            </div>
            <p className="sidebar-empty-title">
              {isOwner ? 'No hosted scripts yet' : 'Your workspace is blank'}
            </p>
            <p className="sidebar-empty-desc">
              Create a new Lua script or drop a file into the editor to generate a
              hosted loadstring link
            </p>
          </div>
        ) : filtered.length === 0 ? (
          <div className="sidebar-empty">
            <p className="sidebar-empty-title">No matches for “{sidebarFilter}”</p>
            <Button
              variant="ghost"
              size="sm"
              onClick={() => setSidebarFilter('')}
            >
              Clear filter
            </Button>
          </div>
        ) : (
          filtered.map((script) => {
            const isActive = script.id === currentId;
            return (
              <button
                key={script.id}
                type="button"
                role="option"
                aria-selected={isActive}
                className={clsx('script-row', isActive && 'is-active')}
                onClick={() => openScript(script.id)}
              >
                {isActive ? (
                  <motion.span
                    layoutId={`active-script-pill-${layoutScope}`}
                    className="script-row-bg"
                    transition={{ type: 'spring', bounce: 0, duration: 0.32 }}
                  />
                ) : null}
                <span
                  className={clsx(
                    'script-row-icon',
                    script.obfuscated && 'is-protected'
                  )}
                >
                  {script.obfuscated ? (
                    <ShieldCheck size={16} strokeWidth={1.5} />
                  ) : (
                    <FileCode2 size={16} strokeWidth={1.5} />
                  )}
                </span>
                <span className="script-row-main">
                  <span className="script-row-name">
                    {script.name || 'Untitled script'}
                  </span>
                  <span className="script-row-meta tabular">
                    {script.obfuscated ? 'Protected' : 'Raw'}
                    {script.updatedAt ? ` · ${formatRelativeTime(script.updatedAt)}` : ''}
                  </span>
                </span>
              </button>
            );
          })
        )}
      </div>

      <div className="sidebar-account">
        <div className="sidebar-account-info">
          <span className="sidebar-account-name" title={user?.email || ''}>
            {accountLabel}
          </span>
          <span className={clsx('sidebar-role-tag', isOwner && 'is-owner')}>
            {isOwner ? 'Owner' : 'Member'}
          </span>
        </div>
        <div className="sidebar-account-actions">
          <AppTooltip
            label={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
            side="top"
          >
            <Button
              variant="ghost"
              size="icon-sm"
              onClick={toggleTheme}
              aria-label="Toggle theme"
            >
              {theme === 'dark' ? (
                <Sun size={15} strokeWidth={1.5} />
              ) : (
                <Moon size={15} strokeWidth={1.5} />
              )}
            </Button>
          </AppTooltip>
          <AppTooltip label="Sign out" side="top">
            <Button
              variant="ghost"
              size="icon-sm"
              onClick={signOut}
              aria-label="Sign out"
            >
              <LogOut size={15} strokeWidth={1.5} />
            </Button>
          </AppTooltip>
        </div>
      </div>
    </div>
  );
}

export function Sidebar({ isMobile, onUploadClick, onNewClick }) {
  const mobileDrawerOpen = useAppStore((s) => s.mobileDrawerOpen);
  const setMobileDrawerOpen = useAppStore((s) => s.setMobileDrawerOpen);

  if (isMobile) {
    return (
      <Drawer.Root
        open={mobileDrawerOpen}
        onOpenChange={setMobileDrawerOpen}
        direction="left"
      >
        <Drawer.Portal>
          <Drawer.Overlay className="vaul-overlay" />
          <Drawer.Content className="vaul-sidebar-content">
            <Drawer.Title className="sr-only">Script library</Drawer.Title>
            <Drawer.Description className="sr-only">
              Browse, filter, create, or import hosted Lua scripts.
            </Drawer.Description>
            <SidebarContent
              onUploadClick={onUploadClick}
              onNewClick={onNewClick}
              layoutScope="mobile"
            />
          </Drawer.Content>
        </Drawer.Portal>
      </Drawer.Root>
    );
  }

  return (
    <aside className="sidebar" aria-label="Script library">
      <SidebarContent
        onUploadClick={onUploadClick}
        onNewClick={onNewClick}
        layoutScope="desktop"
      />
    </aside>
  );
}
