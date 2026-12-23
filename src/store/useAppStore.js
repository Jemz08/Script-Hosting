import { create } from 'zustand';
import { toast } from 'sonner';
import {
  ForbiddenError,
  UnauthorizedError,
  deleteScriptById,
  fetchScriptById,
  fetchScripts,
  fetchServedOutput,
  fetchSessionProfile,
  requestServerDeobfuscation,
  requestServerObfuscation,
  saveScript,
} from '../lib/api';
import {
  isFirebaseConfigured,
  reloadCurrentUser,
  resendVerificationEmail,
  signOutUser,
  subscribeAuthState,
} from '../lib/firebase';
import {
  createDefaultObfOptions,
  getDeobfuscatorMeta,
  getObfuscatorMeta,
  normalizeStoredObfuscator,
} from '../lib/engines';
import { buildLoadstring, copyToClipboard, downloadLuaFile } from '../lib/format';

function getInitialTheme() {
  try {
    const saved = localStorage.getItem('sm_theme');
    if (saved === 'light' || saved === 'dark') return saved;
    if (window.matchMedia('(prefers-color-scheme: light)').matches) return 'light';
  } catch {}
  return 'dark';
}

function applyThemeToDom(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute('content', theme === 'light' ? '#fafafb' : '#141416');
  try {
    localStorage.setItem('sm_theme', theme);
  } catch {}
}

const DEFAULT_DRAFT_CODE = '-- Write or drop a Lua script here\n';

function createEmptyWorkspaceState() {
  const defaultOpts = createDefaultObfOptions();
  return {
    scripts: [],
    sidebarFilter: '',
    currentId: null,
    name: '',
    code: DEFAULT_DRAFT_CODE,
    obfuscate: false,
    obfEngine: 'prometheus',
    obfOptions: defaultOpts,
    savedSnapshot: {
      name: '',
      code: DEFAULT_DRAFT_CODE,
      obfuscate: false,
      obfEngine: 'prometheus',
      obfEngineOpts: JSON.stringify(defaultOpts.prometheus),
    },
    servedCache: null,
    servedLoading: false,
    servedError: '',
    busyAction: null,
    busyLabel: '',
    mobileDrawerOpen: false,
    commandOpen: false,
    servedModalOpen: false,
    deleteModalOpen: false,
    findOpen: false,
    activeView: 'scripts',
  };
}

let unsubscribeAuth = null;

export const useAppStore = create((set, get) => ({
  // Theme
  theme: getInitialTheme(),

  // Firebase Auth & Server-Verified Session
  authStatus: isFirebaseConfigured ? 'booting' : 'signed-out', // 'booting' | 'signed-out' | 'signed-in'
  user: null, // { uid, email, emailVerified, displayName, isOwner, limits }
  authError: '',

  ...createEmptyWorkspaceState(),

  // ---- Theme ----
  setTheme: (theme) => {
    applyThemeToDom(theme);
    set({ theme });
  },
  toggleTheme: () => {
    const next = get().theme === 'dark' ? 'light' : 'dark';
    applyThemeToDom(next);
    set({ theme: next });
  },

  // ---- UI Overlays ----
  setMobileDrawerOpen: (open) => set({ mobileDrawerOpen: open }),
  setCommandOpen: (open) => set({ commandOpen: open }),
  setServedModalOpen: (open) => set({ servedModalOpen: open }),
  setDeleteModalOpen: (open) => set({ deleteModalOpen: open }),
  setFindOpen: (open) => set({ findOpen: open }),
  setSidebarFilter: (sidebarFilter) => set({ sidebarFilter }),
  setActiveView: (view) => {
    const isOwner = Boolean(get().user?.isOwner);
    const next = isOwner && (view === 'loaders' || view === 'keys') ? view : 'scripts';
    set({ activeView: next, mobileDrawerOpen: false });
  },

  // ---- Editor & engine setters ----
  setName: (name) => set({ name }),
  setCode: (code) => set({ code }),
  setObfuscate: (obfuscate) => {
    if (!get().user?.isOwner) return;
    set({ obfuscate });
  },
  setObfEngine: (obfEngine) => {
    if (!get().user?.isOwner) return;
    set({ obfEngine });
  },
  updateObfOption: (key, value) => {
    if (!get().user?.isOwner) return;
    set((s) => ({
      obfOptions: {
        ...s.obfOptions,
        [s.obfEngine]: {
          ...s.obfOptions[s.obfEngine],
          [key]: value,
        },
      },
    }));
  },

  // ---- Auth lifecycle ----
  initAuth: () => {
    if (unsubscribeAuth) return;
    if (!isFirebaseConfigured) {
      set({ authStatus: 'signed-out', user: null });
      return;
    }

    set({ authStatus: 'booting' });
    unsubscribeAuth = subscribeAuthState(async (fbUser) => {
      if (!fbUser) {
        set({
          authStatus: 'signed-out',
          user: null,
          authError: '',
          ...createEmptyWorkspaceState(),
        });
        return;
      }

      await get().hydrateSession();
    });
  },

  hydrateSession: async () => {
    set({ authStatus: 'booting', authError: '' });
    try {
      const [profile, scripts] = await Promise.all([
        fetchSessionProfile(),
        fetchScripts(),
      ]);
      const empty = createEmptyWorkspaceState();
      set({
        ...empty,
        authStatus: 'signed-in',
        user: profile,
        scripts,
        authError: '',
      });
      if (scripts.length > 0) {
        get().openScript(scripts[0].id, { silent: true });
      }
    } catch (err) {
      if (err instanceof UnauthorizedError) {
        await signOutUser().catch(() => {});
        set({
          authStatus: 'signed-out',
          user: null,
          authError: err.message,
          ...createEmptyWorkspaceState(),
        });
        return;
      }
      set({
        authStatus: 'signed-out',
        user: null,
        authError: err?.message || 'Could not verify your session with the server',
        ...createEmptyWorkspaceState(),
      });
    }
  },

  refreshVerification: async () => {
    const id = toast.loading('Checking verification status…');
    try {
      await reloadCurrentUser();
      await get().hydrateSession();
      const updated = get().user;
      if (updated?.emailVerified) {
        toast.success(
          updated.isOwner
            ? 'Email verified — owner workspace unlocked'
            : 'Email verified',
          { id }
        );
      } else {
        toast.info('Email is not verified yet — check your inbox', { id });
      }
    } catch (err) {
      toast.error(err?.message || 'Could not refresh status', { id });
    }
  },

  sendVerification: async () => {
    try {
      await resendVerificationEmail();
      toast.success('Verification email sent — check your inbox');
    } catch (err) {
      toast.error(err?.message || 'Could not send verification email');
    }
  },

  signOut: async () => {
    try {
      await signOutUser();
    } finally {
      set({
        authStatus: 'signed-out',
        user: null,
        authError: '',
        ...createEmptyWorkspaceState(),
      });
    }
  },

  // ---- Scripts CRUD ----
  openScript: async (id, { silent = false } = {}) => {
    set({
      activeView: 'scripts',
      busyAction: 'loading',
      busyLabel: '',
      mobileDrawerOpen: false,
    });
    try {
      const s = await fetchScriptById(id);
      const rawCode = s.rawCode ?? s.code ?? '';
      const isOwner = Boolean(get().user?.isOwner);
      const obfuscate = isOwner && Boolean(s.obfuscated);
      const norm = normalizeStoredObfuscator(s.obfuscator);
      const nextObfOptions = {
        ...get().obfOptions,
        [norm.engine]: norm.options,
      };
      const snapshot = {
        name: s.name || '',
        code: rawCode,
        obfuscate,
        obfEngine: norm.engine,
        obfEngineOpts: JSON.stringify(norm.options),
      };
      set({
        currentId: s.id,
        name: snapshot.name,
        code: snapshot.code,
        obfuscate,
        obfEngine: norm.engine,
        obfOptions: nextObfOptions,
        savedSnapshot: snapshot,
        servedCache: null,
        servedError: '',
        busyAction: null,
        busyLabel: '',
      });
    } catch (err) {
      set({ busyAction: null, busyLabel: '' });
      if (err instanceof UnauthorizedError) {
        get().signOut();
        return;
      }
      if (!silent) toast.error(err?.message || 'Could not load script');
    }
  },

  startNewScript: () => {
    const engine = get().obfEngine;
    const activeOpts = get().obfOptions[engine];
    const snapshot = {
      name: '',
      code: DEFAULT_DRAFT_CODE,
      obfuscate: false,
      obfEngine: engine,
      obfEngineOpts: JSON.stringify(activeOpts),
    };
    set({
      activeView: 'scripts',
      currentId: null,
      name: '',
      code: DEFAULT_DRAFT_CODE,
      obfuscate: false,
      savedSnapshot: snapshot,
      servedCache: null,
      servedError: '',
      mobileDrawerOpen: false,
      findOpen: false,
    });
  },

  loadFileIntoEditor: (file) => {
    if (!file) return;
    const maxBytes = get().user?.limits?.maxCodeBytes || 256 * 1024;
    if (file.size > maxBytes) {
      toast.error(`File is too large (max ${Math.round(maxBytes / 1024)} KB)`);
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const text = String(reader.result || '');
      const { currentId, name } = get();
      const nextName =
        !currentId && !name.trim()
          ? file.name.replace(/\.(lua|luau|txt)$/i, '')
          : name;
      set({
        code: text,
        name: nextName,
        mobileDrawerOpen: false,
      });
      toast.success(`Loaded ${file.name}`);
    };
    reader.onerror = () => toast.error('Could not read file');
    reader.readAsText(file);
  },

  saveCurrentScript: async () => {
    const state = get();
    if (state.busyAction) return;

    const trimmedName = state.name.trim();
    const rawCode = state.code;
    if (!trimmedName) {
      toast.error('Add a script name before saving');
      return;
    }
    if (!rawCode.trim()) {
      toast.error('Write or paste some Lua code first');
      return;
    }

    const isOwner = Boolean(state.user?.isOwner);
    const shouldObfuscate = isOwner && state.obfuscate;
    const engineId = state.obfEngine;
    const engineMeta = getObfuscatorMeta(engineId);
    const activeOpts = state.obfOptions[engineId] || engineMeta.defaults;

    let servedCode = rawCode;
    let obfuscated = false;
    let obfuscator = null;
    const isFirstObfSave = shouldObfuscate && !state.currentId;
    let toastId = null;

    if (shouldObfuscate) {
      set({
        busyAction: 'obfuscating',
        busyLabel: `Protecting (${engineMeta.shortName})…`,
      });
      toastId = toast.loading(`Protecting with ${engineMeta.name}…`);
      try {
        const result = await requestServerObfuscation(
          engineId,
          rawCode,
          activeOpts
        );
        servedCode = result.output;
        obfuscated = true;
        obfuscator = { engine: engineId, ...activeOpts };
      } catch (err) {
        set({ busyAction: null, busyLabel: '' });
        if (err instanceof UnauthorizedError) {
          toast.dismiss(toastId);
          get().signOut();
          return;
        }
        toast.error(err?.message || `${engineMeta.name} obfuscation failed`, {
          id: toastId,
        });
        return;
      }
    }

    set({ busyAction: 'saving', busyLabel: 'Saving…' });
    if (toastId) {
      toast.loading('Saving script…', { id: toastId });
    }

    try {
      const saved = await saveScript({
        id: state.currentId,
        name: trimmedName,
        rawCode,
        code: servedCode,
        obfuscated,
        obfuscator,
      });

      const nextList = [...state.scripts];
      const idx = nextList.findIndex((item) => item.id === saved.id);
      if (idx >= 0) nextList[idx] = saved;
      else nextList.unshift(saved);
      nextList.sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));

      const snapshot = {
        name: trimmedName,
        code: rawCode,
        obfuscate: shouldObfuscate,
        obfEngine: engineId,
        obfEngineOpts: JSON.stringify(activeOpts),
      };

      set({
        scripts: nextList,
        currentId: saved.id,
        name: trimmedName,
        savedSnapshot: snapshot,
        servedCache: servedCode,
        busyAction: null,
        busyLabel: '',
      });

      const successText = obfuscated
        ? `Saved and protected with ${engineMeta.name}`
        : 'Script saved';
      if (toastId) toast.success(successText, { id: toastId });
      else toast.success(successText);

      if (isFirstObfSave && obfuscated) {
        setTimeout(() => get().openServedViewer(), 360);
      }
    } catch (err) {
      set({ busyAction: null, busyLabel: '' });
      if (err instanceof UnauthorizedError) {
        if (toastId) toast.dismiss(toastId);
        get().signOut();
        return;
      }
      const msg = err?.message || 'Could not save script';
      if (toastId) toast.error(msg, { id: toastId });
      else toast.error(msg);
    }
  },

  deobfuscateCurrent: async (engineId = 'prometheus') => {
    const state = get();
    if (!state.user?.isOwner) {
      toast.error('Deobfuscators are locked to the workspace owner');
      return;
    }
    if (state.busyAction) return;
    if (!state.code.trim()) {
      toast.error('Editor is empty');
      return;
    }
    const meta = getDeobfuscatorMeta(engineId);
    set({
      busyAction: 'deobfuscating',
      busyLabel: `Running ${meta.shortName}…`,
    });
    const toastId = toast.loading(`Running ${meta.name}…`);
    try {
      const result = await requestServerDeobfuscation(engineId, state.code);
      set({ code: result.output, busyAction: null, busyLabel: '' });
      if (engineId === 'moonveil' && result.mode === 'wasm-dump') {
        toast.success(
          `Extracted ${result.layers || 1} MoonVeil VM layer(s) on server`,
          { id: toastId }
        );
      } else if (engineId === 'moonveil' && result.mode === 'wasm-clean') {
        toast.success('Inlined constant loadstring payloads', { id: toastId });
      } else if (engineId === 'luraph' && result.mode === 'wasm-sandbox') {
        toast.success(
          `Deobfuscated (${result.detected || 'Luraph'}) in server sandbox — review and save`,
          { id: toastId }
        );
      } else {
        toast.success(`Deobfuscated with ${meta.name} — review and save`, {
          id: toastId,
        });
      }
    } catch (err) {
      set({ busyAction: null, busyLabel: '' });
      if (err instanceof UnauthorizedError) {
        toast.dismiss(toastId);
        get().signOut();
        return;
      }
      if (err instanceof ForbiddenError) {
        toast.error(err.message, { id: toastId });
        return;
      }
      toast.error(err?.message || `${meta.name} failed`, { id: toastId });
    }
  },

  deleteCurrentScript: async () => {
    const state = get();
    if (!state.currentId || state.busyAction) return;
    const targetId = state.currentId;
    const targetName = state.name || 'script';
    set({ busyAction: 'deleting', busyLabel: 'Deleting…' });
    try {
      await deleteScriptById(targetId);
      const remaining = state.scripts.filter((s) => s.id !== targetId);
      set({
        scripts: remaining,
        deleteModalOpen: false,
        busyAction: null,
        busyLabel: '',
      });
      if (remaining.length > 0) {
        get().openScript(remaining[0].id, { silent: true });
      } else {
        get().startNewScript();
      }
      toast.success(`Deleted ${targetName}`);
    } catch (err) {
      set({ busyAction: null, busyLabel: '' });
      if (err instanceof UnauthorizedError) {
        get().signOut();
        return;
      }
      toast.error(err?.message || 'Could not delete script');
    }
  },

  // ---- Served output & delivery ----
  openServedViewer: async () => {
    const { currentId, servedCache } = get();
    if (!currentId) return;
    set({ servedModalOpen: true, servedError: '' });
    if (servedCache !== null) return;
    set({ servedLoading: true });
    try {
      const text = await fetchServedOutput(currentId);
      set({ servedCache: text, servedLoading: false });
    } catch (err) {
      set({
        servedLoading: false,
        servedError: err?.message || 'Could not fetch served output',
      });
    }
  },

  copyLoadstring: async () => {
    const { currentId } = get();
    if (!currentId) return false;
    const ok = await copyToClipboard(buildLoadstring(currentId));
    if (ok) toast.success('Loadstring copied to clipboard');
    else toast.error('Could not copy to clipboard');
    return ok;
  },

  copyServedCode: async () => {
    const { currentId, servedCache } = get();
    if (!currentId) return false;
    try {
      const text =
        servedCache !== null ? servedCache : await fetchServedOutput(currentId);
      set({ servedCache: text });
      const ok = await copyToClipboard(text);
      if (ok) toast.success('Served Lua copied to clipboard');
      return ok;
    } catch {
      toast.error('Could not fetch served output');
      return false;
    }
  },

  downloadServedCode: async () => {
    const { currentId, servedCache, scripts, name } = get();
    if (!currentId) return;
    try {
      const text =
        servedCache !== null ? servedCache : await fetchServedOutput(currentId);
      set({ servedCache: text });
      const current = scripts.find((s) => s.id === currentId);
      const base = current?.name || name || 'script';
      const suffix = current?.obfuscated ? '-obfuscated' : '';
      downloadLuaFile(`${base}${suffix}.lua`, text);
      toast.success(`Downloaded ${base}${suffix}.lua`);
    } catch {
      toast.error('Could not download script');
    }
  },
}));

export function selectIsDirty(state) {
  const snap = state.savedSnapshot;
  const activeOptsStr = JSON.stringify(state.obfOptions[state.obfEngine] || {});
  return (
    state.name !== snap.name ||
    state.code !== snap.code ||
    state.obfuscate !== snap.obfuscate ||
    state.obfEngine !== snap.obfEngine ||
    activeOptsStr !== snap.obfEngineOpts
  );
}
