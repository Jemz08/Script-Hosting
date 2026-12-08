import { Menu } from '@base-ui/react/menu';
import {
  Braces,
  ChevronDown,
  Loader2,
  Lock,
  MailCheck,
  PanelLeft,
  Save,
  Search,
  Trash2,
} from 'lucide-react';
import clsx from 'clsx';
import { selectIsDirty, useAppStore } from '../store/useAppStore';
import { DEOBFUSCATOR_ENGINES, getObfuscatorMeta } from '../lib/engines';
import { Button } from './ui/Button';
import { Keycap } from './ui/Keycap';
import { AppTooltip } from './ui/Tooltip';

export function Toolbar({ nameInputRef, isMobile }) {
  const user = useAppStore((s) => s.user);
  const currentId = useAppStore((s) => s.currentId);
  const name = useAppStore((s) => s.name);
  const setName = useAppStore((s) => s.setName);
  const scripts = useAppStore((s) => s.scripts);
  const busyAction = useAppStore((s) => s.busyAction);
  const busyLabel = useAppStore((s) => s.busyLabel);
  const findOpen = useAppStore((s) => s.findOpen);
  const setFindOpen = useAppStore((s) => s.setFindOpen);
  const setMobileDrawerOpen = useAppStore((s) => s.setMobileDrawerOpen);
  const setDeleteModalOpen = useAppStore((s) => s.setDeleteModalOpen);
  const saveCurrentScript = useAppStore((s) => s.saveCurrentScript);
  const deobfuscateCurrent = useAppStore((s) => s.deobfuscateCurrent);
  const sendVerification = useAppStore((s) => s.sendVerification);
  const refreshVerification = useAppStore((s) => s.refreshVerification);
  const isDirty = useAppStore(selectIsDirty);

  const isOwner = Boolean(user?.isOwner);
  const needsEmailVerification = Boolean(user && !user.emailVerified);

  const currentScript = currentId
    ? scripts.find((s) => s.id === currentId)
    : null;
  const savedEngineMeta = currentScript?.obfuscator?.engine
    ? getObfuscatorMeta(currentScript.obfuscator.engine)
    : null;

  const statusMeta = !currentId
    ? { tone: 'draft', label: 'Draft' }
    : isDirty
      ? { tone: 'dirty', label: 'Unsaved' }
      : currentScript?.obfuscated
        ? {
            tone: 'protected',
            label: savedEngineMeta ? savedEngineMeta.shortName : 'Protected',
          }
        : { tone: 'live', label: 'Live' };

  const isSaving = busyAction === 'saving' || busyAction === 'obfuscating';
  const isDeob = busyAction === 'deobfuscating';

  return (
    <>
      <header className="topbar">
        <div className="topbar-left">
          {isMobile ? (
            <Button
              variant="ghost"
              size="icon"
              onClick={() => setMobileDrawerOpen(true)}
              aria-label="Open script library"
            >
              <PanelLeft size={18} strokeWidth={1.5} />
            </Button>
          ) : null}

          <div className="topbar-title-group">
            <input
              ref={nameInputRef}
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Untitled script"
              className="topbar-name-input"
              aria-label="Script name"
              spellCheck={false}
            />
            <span
              className={clsx('status-capsule', `is-${statusMeta.tone}`)}
              title={
                statusMeta.tone === 'protected'
                  ? `Served protected (${savedEngineMeta?.name || 'Obfuscated'})`
                  : statusMeta.tone === 'live'
                    ? 'Served directly as raw Lua'
                    : statusMeta.tone === 'dirty'
                      ? 'You have unsaved changes'
                      : 'Not saved yet'
              }
            >
              <span className="status-dot" aria-hidden="true" />
              <span>{statusMeta.label}</span>
            </span>
          </div>
        </div>

        <div className="topbar-actions">
          <AppTooltip label="Find in script" shortcut="⌘F">
            <Button
              variant={findOpen ? 'accent' : 'ghost'}
              size="icon"
              onClick={() => setFindOpen(!findOpen)}
              aria-label="Find in script"
              aria-pressed={findOpen}
            >
              <Search size={16} strokeWidth={1.5} />
            </Button>
          </AppTooltip>

          {isOwner ? (
            <Menu.Root>
              <Menu.Trigger
                disabled={Boolean(busyAction)}
                render={
                  <Button variant="secondary" size="sm" disabled={Boolean(busyAction)}>
                    {isDeob ? (
                      <Loader2 size={15} strokeWidth={1.5} className="spin" />
                    ) : (
                      <Braces size={15} strokeWidth={1.5} />
                    )}
                    <span className="hide-xs">
                      {isDeob ? busyLabel || 'Deobfuscating…' : 'Deobfuscate'}
                    </span>
                    {!isDeob ? <ChevronDown size={14} strokeWidth={1.5} /> : null}
                  </Button>
                }
              />
              <Menu.Portal>
                <Menu.Positioner
                  side="bottom"
                  align="end"
                  sideOffset={8}
                  className="ui-portal-z"
                >
                  <Menu.Popup className="ui-menu-popup">
                    {DEOBFUSCATOR_ENGINES.map((engine) => (
                      <Menu.Item
                        key={engine.id}
                        className="ui-menu-item"
                        onClick={() => deobfuscateCurrent(engine.id)}
                      >
                        <span className="ui-menu-item-title">{engine.name}</span>
                        <span className="ui-menu-item-desc">{engine.tagline}</span>
                      </Menu.Item>
                    ))}
                  </Menu.Popup>
                </Menu.Positioner>
              </Menu.Portal>
            </Menu.Root>
          ) : (
            <AppTooltip label="Deobfuscators are locked to the owner">
              <span className="locked-pill" aria-label="Deobfuscators locked">
                <Lock size={14} strokeWidth={1.5} />
                <span className="hide-xs">Deobfuscate</span>
              </span>
            </AppTooltip>
          )}

          <Button
            variant="primary"
            size="sm"
            onClick={saveCurrentScript}
            disabled={Boolean(busyAction)}
            className="topbar-save-btn"
          >
            {isSaving ? (
              <Loader2 size={15} strokeWidth={1.5} className="spin" />
            ) : (
              <Save size={15} strokeWidth={1.5} />
            )}
            <span>{isSaving ? busyLabel || 'Saving…' : 'Save'}</span>
            {!isSaving && !isMobile ? <Keycap className="btn-kbd">⌘S</Keycap> : null}
          </Button>

          {currentId ? (
            <AppTooltip label="Delete script">
              <Button
                variant="danger"
                size="icon"
                onClick={() => setDeleteModalOpen(true)}
                disabled={Boolean(busyAction)}
                aria-label="Delete script"
              >
                <Trash2 size={16} strokeWidth={1.5} />
              </Button>
            </AppTooltip>
          ) : null}
        </div>
      </header>

      {needsEmailVerification ? (
        <div className="verify-banner" role="status">
          <div className="verify-banner-text">
            <MailCheck size={15} strokeWidth={1.5} />
            <span>
              Verify your email ({user.email}) to complete account verification
            </span>
          </div>
          <div className="verify-banner-actions">
            <Button variant="ghost" size="sm" onClick={sendVerification}>
              Resend link
            </Button>
            <Button variant="secondary" size="sm" onClick={refreshVerification}>
              I verified
            </Button>
          </div>
        </div>
      ) : null}
    </>
  );
}
