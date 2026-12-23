import { useEffect, useRef } from 'react';
import { MotionConfig } from 'motion/react';
import { Tooltip } from '@base-ui/react/tooltip';
import { Toaster } from 'sonner';
import { Loader2 } from 'lucide-react';
import { useAppStore } from './store/useAppStore';
import { useMediaQuery } from './hooks/useMediaQuery';
import { AuthGate } from './components/AuthGate';
import { Sidebar } from './components/Sidebar';
import { Toolbar } from './components/Toolbar';
import { CodeEditor } from './components/CodeEditor';
import { DeliveryDock } from './components/DeliveryDock';
import { ServedViewer } from './components/ServedViewer';
import { DeleteDialog } from './components/DeleteDialog';
import { CommandPalette } from './components/CommandPalette';
import { MasterLoaderStudio } from './components/MasterLoaderStudio';
import { KeySystemStudio } from './components/KeySystemStudio';
import { KeyPortal } from './components/KeyPortal';

function isKeyPortalPath() {
  if (typeof window === 'undefined') return false;
  const p = window.location.pathname || '/';
  return p === '/key' || p.startsWith('/key/');
}

export function App() {
  const isPortal = isKeyPortalPath();
  const authStatus = useAppStore((s) => s.authStatus);
  const activeView = useAppStore((s) => s.activeView);
  const user = useAppStore((s) => s.user);
  const theme = useAppStore((s) => s.theme);
  const initAuth = useAppStore((s) => s.initAuth);
  const startNewScript = useAppStore((s) => s.startNewScript);
  const loadFileIntoEditor = useAppStore((s) => s.loadFileIntoEditor);
  const saveCurrentScript = useAppStore((s) => s.saveCurrentScript);
  const setCommandOpen = useAppStore((s) => s.setCommandOpen);
  const setFindOpen = useAppStore((s) => s.setFindOpen);

  const isMobile = useMediaQuery('(max-width: 860px)');
  const fileInputRef = useRef(null);
  const nameInputRef = useRef(null);

  useEffect(() => {
    if (isPortal) return;
    initAuth();
  }, [initAuth, isPortal]);

  useEffect(() => {
    if (isPortal || authStatus !== 'signed-in') return;
    function onKeyDown(e) {
      const mod = e.metaKey || e.ctrlKey;
      if (!mod) return;
      const key = e.key.toLowerCase();
      if (key === 'k') {
        e.preventDefault();
        setCommandOpen(!useAppStore.getState().commandOpen);
      } else if (key === 'f' && useAppStore.getState().activeView === 'scripts') {
        e.preventDefault();
        setFindOpen(true);
      } else if (key === 's' && useAppStore.getState().activeView === 'scripts') {
        e.preventDefault();
        saveCurrentScript();
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isPortal, authStatus, saveCurrentScript, setCommandOpen, setFindOpen]);

  function handleUploadClick() {
    fileInputRef.current?.click();
  }

  function handleNewClick() {
    startNewScript();
    requestAnimationFrame(() => {
      nameInputRef.current?.focus();
    });
  }

  const isOwner = Boolean(user?.isOwner);

  return (
    <MotionConfig reducedMotion="user">
      <Tooltip.Provider delay={320}>
        {isPortal ? (
          <KeyPortal />
        ) : authStatus === 'booting' ? (
          <div className="boot-screen" aria-live="polite">
            <Loader2 size={20} strokeWidth={1.5} className="spin" />
            <span>Verifying session…</span>
          </div>
        ) : authStatus !== 'signed-in' ? (
          <AuthGate />
        ) : (
          <div className="app-shell">
            <Sidebar
              isMobile={isMobile}
              onUploadClick={handleUploadClick}
              onNewClick={handleNewClick}
            />

            <main className="workspace">
              {isOwner && activeView === 'loaders' ? (
                <MasterLoaderStudio isMobile={isMobile} />
              ) : isOwner && activeView === 'keys' ? (
                <KeySystemStudio isMobile={isMobile} />
              ) : (
                <>
                  <Toolbar nameInputRef={nameInputRef} isMobile={isMobile} />
                  <div className="workspace-content">
                    <CodeEditor />
                    <DeliveryDock />
                  </div>
                </>
              )}
            </main>

            <ServedViewer isMobile={isMobile} />
            <DeleteDialog />
            <CommandPalette
              onUploadClick={handleUploadClick}
              onNewClick={handleNewClick}
            />

            <input
              ref={fileInputRef}
              type="file"
              accept=".lua,.luau,.txt,text/plain"
              className="sr-only"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) loadFileIntoEditor(file);
                e.target.value = '';
              }}
            />
          </div>
        )}

        <Toaster
          theme={theme}
          position={isMobile ? 'top-center' : 'bottom-right'}
          richColors
          offset={20}
          mobileOffset={16}
          toastOptions={{
            style: {
              fontFamily: 'var(--font-sans)',
              fontSize: '13px',
              borderRadius: '10px',
            },
          }}
        />
      </Tooltip.Provider>
    </MotionConfig>
  );
}

export default App;
