import { useEffect } from 'react';
import { Command } from 'cmdk';
import { AnimatePresence, motion } from 'motion/react';
import {
  Braces,
  Copy,
  Download,
  Eye,
  FileCode2,
  KeyRound,
  Layers,
  LogOut,
  Moon,
  Plus,
  Save,
  Search,
  ShieldCheck,
  Sun,
  Upload,
} from 'lucide-react';
import { useAppStore } from '../store/useAppStore';
import { DEOBFUSCATOR_ENGINES, OBFUSCATOR_ENGINES } from '../lib/engines';
import { formatRelativeTime } from '../lib/format';
import { Keycap } from './ui/Keycap';

export function CommandPalette({ onUploadClick, onNewClick }) {
  const user = useAppStore((s) => s.user);
  const open = useAppStore((s) => s.commandOpen);
  const setOpen = useAppStore((s) => s.setCommandOpen);
  const scripts = useAppStore((s) => s.scripts);
  const currentId = useAppStore((s) => s.currentId);
  const obfuscate = useAppStore((s) => s.obfuscate);
  const obfEngine = useAppStore((s) => s.obfEngine);
  const theme = useAppStore((s) => s.theme);
  const openScript = useAppStore((s) => s.openScript);
  const saveCurrentScript = useAppStore((s) => s.saveCurrentScript);
  const copyLoadstring = useAppStore((s) => s.copyLoadstring);
  const openServedViewer = useAppStore((s) => s.openServedViewer);
  const downloadServedCode = useAppStore((s) => s.downloadServedCode);
  const deobfuscateCurrent = useAppStore((s) => s.deobfuscateCurrent);
  const setObfuscate = useAppStore((s) => s.setObfuscate);
  const setObfEngine = useAppStore((s) => s.setObfEngine);
  const setFindOpen = useAppStore((s) => s.setFindOpen);
  const setActiveView = useAppStore((s) => s.setActiveView);
  const toggleTheme = useAppStore((s) => s.toggleTheme);
  const signOut = useAppStore((s) => s.signOut);

  const isOwner = Boolean(user?.isOwner);

  useEffect(() => {
    if (!open) return;
    const onKey = (e) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        setOpen(false);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, setOpen]);

  function runAndClose(fn) {
    setOpen(false);
    fn();
  }

  return (
    <AnimatePresence>
      {open ? (
        <motion.div
          className="cmdk-backdrop"
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.16, ease: [0.22, 1, 0.36, 1] }}
          onClick={(e) => {
            if (e.target === e.currentTarget) setOpen(false);
          }}
        >
          <motion.div
            className="cmdk-shell"
            initial={{ opacity: 0, scale: 0.98, y: -8 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.98, y: -6 }}
            transition={{ type: 'spring', bounce: 0, duration: 0.26 }}
          >
            <Command label="Command menu" loop>
              <div className="cmdk-input-row">
                <Search size={16} strokeWidth={1.5} className="cmdk-search-icon" />
                <Command.Input
                  autoFocus
                  placeholder="Jump to script or run an action"
                  className="cmdk-input"
                />
                <Keycap>Esc</Keycap>
              </div>

              <Command.List className="cmdk-list">
                <Command.Empty className="cmdk-empty">
                  No scripts or actions match your search
                </Command.Empty>

                {scripts.length > 0 ? (
                  <Command.Group heading="Scripts" className="cmdk-group">
                    {scripts.map((s) => (
                      <Command.Item
                        key={s.id}
                        value={`script ${s.name || 'untitled'} ${s.id}`}
                        onSelect={() => runAndClose(() => openScript(s.id))}
                        className="cmdk-item"
                      >
                        {s.obfuscated ? (
                          <ShieldCheck size={16} strokeWidth={1.5} />
                        ) : (
                          <FileCode2 size={16} strokeWidth={1.5} />
                        )}
                        <span className="cmdk-item-label">
                          {s.name || 'Untitled script'}
                        </span>
                        <span className="cmdk-item-meta tabular">
                          {s.id === currentId
                            ? 'Open'
                            : formatRelativeTime(s.updatedAt)}
                        </span>
                      </Command.Item>
                    ))}
                  </Command.Group>
                ) : null}

                <Command.Group heading="Workspace" className="cmdk-group">
                  <Command.Item
                    value="new script create blank"
                    onSelect={() => runAndClose(onNewClick)}
                    className="cmdk-item"
                  >
                    <Plus size={16} strokeWidth={1.5} />
                    <span className="cmdk-item-label">New script</span>
                  </Command.Item>

                  <Command.Item
                    value="import upload lua file"
                    onSelect={() => runAndClose(onUploadClick)}
                    className="cmdk-item"
                  >
                    <Upload size={16} strokeWidth={1.5} />
                    <span className="cmdk-item-label">Import Lua file</span>
                  </Command.Item>

                  <Command.Item
                    value="save current script"
                    onSelect={() => runAndClose(saveCurrentScript)}
                    className="cmdk-item"
                  >
                    <Save size={16} strokeWidth={1.5} />
                    <span className="cmdk-item-label">Save script</span>
                    <Keycap>⌘S</Keycap>
                  </Command.Item>

                  <Command.Item
                    value="find search inside script"
                    onSelect={() => runAndClose(() => setFindOpen(true))}
                    className="cmdk-item"
                  >
                    <Search size={16} strokeWidth={1.5} />
                    <span className="cmdk-item-label">Find in script</span>
                    <Keycap>⌘F</Keycap>
                  </Command.Item>
                </Command.Group>

                {isOwner ? (
                  <>
                    <Command.Group heading="Master Loader &amp; Keys" className="cmdk-group">
                      <Command.Item
                        value="open master loaders nucleus ui free keyed"
                        onSelect={() => runAndClose(() => setActiveView('loaders'))}
                        className="cmdk-item"
                      >
                        <Layers size={16} strokeWidth={1.5} />
                        <span className="cmdk-item-label">Open Master Loaders (Nucleus UI)</span>
                      </Command.Item>
                      <Command.Item
                        value="open key system linkvertise checkpoints vault"
                        onSelect={() => runAndClose(() => setActiveView('keys'))}
                        className="cmdk-item"
                      >
                        <KeyRound size={16} strokeWidth={1.5} />
                        <span className="cmdk-item-label">Open Key System &amp; Linkvertise</span>
                      </Command.Item>
                    </Command.Group>

                    <Command.Group heading="Obfuscators" className="cmdk-group">
                      {OBFUSCATOR_ENGINES.map((engine) => (
                        <Command.Item
                          key={engine.id}
                          value={`obfuscate protect engine ${engine.name} ${engine.id}`}
                          onSelect={() =>
                            runAndClose(() => {
                              setObfEngine(engine.id);
                              setObfuscate(true);
                            })
                          }
                          className="cmdk-item"
                        >
                          <ShieldCheck size={16} strokeWidth={1.5} />
                          <span className="cmdk-item-label">
                            Protect with {engine.name}
                          </span>
                          {obfuscate && obfEngine === engine.id ? (
                            <span className="cmdk-item-meta">Active</span>
                          ) : null}
                        </Command.Item>
                      ))}
                      {obfuscate ? (
                        <Command.Item
                          value="disable obfuscation turn off protection raw lua"
                          onSelect={() => runAndClose(() => setObfuscate(false))}
                          className="cmdk-item"
                        >
                          <FileCode2 size={16} strokeWidth={1.5} />
                          <span className="cmdk-item-label">
                            Serve raw Lua (disable protection)
                          </span>
                        </Command.Item>
                      ) : null}
                    </Command.Group>

                    <Command.Group heading="Deobfuscators" className="cmdk-group">
                      {DEOBFUSCATOR_ENGINES.map((engine) => (
                        <Command.Item
                          key={engine.id}
                          value={`deobfuscate unpack ${engine.name} ${engine.id}`}
                          onSelect={() =>
                            runAndClose(() => deobfuscateCurrent(engine.id))
                          }
                          className="cmdk-item"
                        >
                          <Braces size={16} strokeWidth={1.5} />
                          <span className="cmdk-item-label">
                            Deobfuscate with {engine.name}
                          </span>
                        </Command.Item>
                      ))}
                    </Command.Group>
                  </>
                ) : null}

                {currentId ? (
                  <Command.Group heading="Delivery" className="cmdk-group">
                    <Command.Item
                      value="copy loadstring url endpoint"
                      onSelect={() => runAndClose(copyLoadstring)}
                      className="cmdk-item"
                    >
                      <Copy size={16} strokeWidth={1.5} />
                      <span className="cmdk-item-label">Copy loadstring</span>
                    </Command.Item>

                    <Command.Item
                      value="inspect view served lua output"
                      onSelect={() => runAndClose(openServedViewer)}
                      className="cmdk-item"
                    >
                      <Eye size={16} strokeWidth={1.5} />
                      <span className="cmdk-item-label">Inspect served output</span>
                    </Command.Item>

                    <Command.Item
                      value="download lua file"
                      onSelect={() => runAndClose(downloadServedCode)}
                      className="cmdk-item"
                    >
                      <Download size={16} strokeWidth={1.5} />
                      <span className="cmdk-item-label">Download served .lua</span>
                    </Command.Item>
                  </Command.Group>
                ) : null}

                <Command.Group heading="Account" className="cmdk-group">
                  <Command.Item
                    value="switch toggle light dark theme appearance"
                    onSelect={() => runAndClose(toggleTheme)}
                    className="cmdk-item"
                  >
                    {theme === 'dark' ? (
                      <Sun size={16} strokeWidth={1.5} />
                    ) : (
                      <Moon size={16} strokeWidth={1.5} />
                    )}
                    <span className="cmdk-item-label">
                      {theme === 'dark'
                        ? 'Switch to light mode'
                        : 'Switch to dark mode'}
                    </span>
                  </Command.Item>

                  <Command.Item
                    value="sign out log out account"
                    onSelect={() => runAndClose(signOut)}
                    className="cmdk-item"
                  >
                    <LogOut size={16} strokeWidth={1.5} />
                    <span className="cmdk-item-label">Sign out</span>
                  </Command.Item>
                </Command.Group>
              </Command.List>
            </Command>
          </motion.div>
        </motion.div>
      ) : null}
    </AnimatePresence>
  );
}
