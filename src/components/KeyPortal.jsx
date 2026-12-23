import { useEffect, useRef, useState } from 'react';
import { motion } from 'motion/react';
import { toast } from 'sonner';
import {
  AlertCircle,
  ArrowRight,
  Check,
  CheckCircle2,
  Clock,
  Copy,
  ExternalLink,
  KeyRound,
  Loader2,
  Moon,
  RotateCcw,
  ShieldCheck,
  Sun,
} from 'lucide-react';
import clsx from 'clsx';
import { useAppStore } from '../store/useAppStore';
import {
  completeKeyCheckpoint,
  fetchKeyPortalStatus,
  startKeyPortalSession,
} from '../lib/api';
import { copyToClipboard } from '../lib/format';
import { Button } from './ui/Button';
import { BrandMark } from './ui/BrandMark';

const SESSION_STORAGE_KEY = 'sh_key_session_tok';
const CLAIMED_KEY_STORAGE = 'sh_claimed_key_v1';

function parseCheckpointStep(pathname) {
  const m = /^\/key\/checkpoint\/(\d+)\/?$/i.exec(pathname || '');
  return m ? Number(m[1]) : null;
}

function loadSavedKey() {
  try {
    const raw = localStorage.getItem(CLAIMED_KEY_STORAGE);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!parsed?.key) return null;
    if (parsed.expiresAt && parsed.expiresAt <= Date.now()) {
      localStorage.removeItem(CLAIMED_KEY_STORAGE);
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function saveClaimedKey(data) {
  try {
    localStorage.setItem(CLAIMED_KEY_STORAGE, JSON.stringify(data));
  } catch {}
}

function formatCountdown(expiresAt) {
  if (!expiresAt) return 'Active';
  const diff = Math.max(0, expiresAt - Date.now());
  const h = Math.floor(diff / 3600000);
  const m = Math.floor((diff % 3600000) / 60000);
  const s = Math.floor((diff % 60000) / 1000);
  if (diff <= 0) return 'Expired';
  return `${h}h ${String(m).padStart(2, '0')}m ${String(s).padStart(2, '0')}s`;
}

export function KeyPortal() {
  const theme = useAppStore((s) => s.theme);
  const toggleTheme = useAppStore((s) => s.toggleTheme);

  const [status, setStatus] = useState('loading'); // 'loading' | 'ready' | 'verifying' | 'next-step' | 'claimed' | 'error'
  const [portal, setPortal] = useState(null);
  const [stepProgress, setStepProgress] = useState(0);
  const [nextUrl, setNextUrl] = useState('');
  const [claimed, setClaimed] = useState(() => loadSavedKey());
  const [errorMsg, setErrorMsg] = useState('');
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);
  const [countdown, setCountdown] = useState('');

  const didRunRef = useRef(false);

  // Live countdown ticker when a key is claimed
  useEffect(() => {
    if (!claimed?.expiresAt) return;
    const tick = () => setCountdown(formatCountdown(claimed.expiresAt));
    tick();
    const id = setInterval(tick, 1000);
    return () => clearInterval(id);
  }, [claimed]);

  useEffect(() => {
    if (didRunRef.current) return;
    didRunRef.current = true;

    async function boot() {
      const savedToken = sessionStorage.getItem(SESSION_STORAGE_KEY) || '';
      const checkpointStep = parseCheckpointStep(window.location.pathname);
      const params = new URLSearchParams(window.location.search);
      const hash = params.get('hash') || '';

      try {
        // If arriving back from Linkvertise at /key/checkpoint/:step, verify IMMEDIATELY
        // (Linkvertise Anti-Bypass hashes expire in 10 seconds!)
        if (checkpointStep) {
          setStatus('verifying');
          const [portalInfo, cpResult] = await Promise.all([
            fetchKeyPortalStatus(savedToken).catch(() => null),
            completeKeyCheckpoint({
              step: checkpointStep,
              hash,
              sessionToken: savedToken,
              referrer: document.referrer || '',
            }),
          ]);
          if (portalInfo) setPortal(portalInfo);

          // Clean URL back to /key so refreshing doesn't re-submit the consumed hash
          window.history.replaceState({}, '', '/key');

          if (cpResult.done && cpResult.key) {
            sessionStorage.removeItem(SESSION_STORAGE_KEY);
            const record = {
              key: cpResult.key,
              expiresAt: cpResult.expiresAt,
              durationHours: cpResult.durationHours,
              hwidLock: cpResult.hwidLock,
            };
            saveClaimedKey(record);
            setClaimed(record);
            setStatus('claimed');
            return;
          }

          setStepProgress(cpResult.step || checkpointStep);
          setNextUrl(cpResult.nextUrl || '');
          setStatus('next-step');
          return;
        }

        const info = await fetchKeyPortalStatus(savedToken);
        setPortal(info);

        const existing = loadSavedKey();
        if (existing) {
          setClaimed(existing);
          setStatus('claimed');
          return;
        }

        if (info.session && info.session.step > 0 && info.session.nextUrl) {
          setStepProgress(info.session.step);
          setNextUrl(info.session.nextUrl);
          setStatus('next-step');
          return;
        }

        setStatus('ready');
      } catch (err) {
        if (err.restart) {
          sessionStorage.removeItem(SESSION_STORAGE_KEY);
        }
        try {
          const info = await fetchKeyPortalStatus('');
          setPortal(info);
        } catch {}
        window.history.replaceState({}, '', '/key');
        setErrorMsg(err?.message || 'Checkpoint verification failed');
        setStatus('error');
      }
    }

    boot();
  }, []);

  async function handleStartOrContinue() {
    if (busy) return;
    setBusy(true);
    setErrorMsg('');
    try {
      const existingTok = sessionStorage.getItem(SESSION_STORAGE_KEY) || '';
      const res = await startKeyPortalSession(existingTok);
      if (res.sessionToken) {
        sessionStorage.setItem(SESSION_STORAGE_KEY, res.sessionToken);
      }
      if (!res.nextUrl) {
        throw new Error('Checkpoint URL is not configured yet');
      }
      window.location.assign(res.nextUrl);
    } catch (err) {
      setErrorMsg(err?.message || 'Could not start Linkvertise checkpoint');
      setBusy(false);
    }
  }

  function handleResetForNewKey() {
    try {
      localStorage.removeItem(CLAIMED_KEY_STORAGE);
      sessionStorage.removeItem(SESSION_STORAGE_KEY);
    } catch {}
    setClaimed(null);
    setStepProgress(0);
    setNextUrl('');
    setErrorMsg('');
    setStatus('ready');
  }

  async function handleCopyKey() {
    if (!claimed?.key) return;
    if (await copyToClipboard(claimed.key)) {
      setCopied(true);
      toast.success('Key copied — paste it into Roblox Nucleus UI');
      setTimeout(() => setCopied(false), 1800);
    }
  }

  const totalSteps = portal?.totalSteps || 1;
  const durationHours = claimed?.durationHours || portal?.durationHours || 24;

  return (
    <div className="gate-shell">
      <div className="gate-topbar">
        <Button
          variant="ghost"
          size="icon"
          onClick={toggleTheme}
          aria-label={
            theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'
          }
        >
          {theme === 'dark' ? (
            <Sun size={16} strokeWidth={1.5} />
          ) : (
            <Moon size={16} strokeWidth={1.5} />
          )}
        </Button>
      </div>

      <motion.div
        className="gate-card portal-card"
        initial={{ opacity: 0, y: 10 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{
          opacity: { duration: 0.24, ease: [0.22, 1, 0.36, 1] },
          y: { type: 'spring', bounce: 0, duration: 0.34 },
        }}
      >
        <div className="gate-brand">
          <BrandMark size={28} />
          <div>
            <h1 className="gate-title">{portal?.hubTitle || 'Key Portal'}</h1>
            <p className="gate-subtitle">
              {portal?.hubSubtitle || 'Complete the checkpoint to generate your access key'}
            </p>
          </div>
        </div>

        {status === 'loading' || status === 'verifying' ? (
          <div className="portal-center-state">
            <Loader2 size={22} strokeWidth={1.5} className="spin" />
            <p className="portal-state-text">
              {status === 'verifying'
                ? 'Verifying Linkvertise completion…'
                : 'Loading key portal…'}
            </p>
          </div>
        ) : !portal?.enabled && status !== 'claimed' ? (
          <div className="gate-error" role="alert">
            <AlertCircle size={16} strokeWidth={1.5} />
            <span>
              {portal?.configured === false
                ? 'The key portal is not configured with a Linkvertise checkpoint yet.'
                : 'The key portal is temporarily paused by the owner.'}
            </span>
          </div>
        ) : status === 'claimed' && claimed ? (
          <div className="portal-claimed">
            <div className="portal-success-pill">
              <CheckCircle2 size={15} strokeWidth={1.75} />
              <span>Your key is ready</span>
            </div>

            <div className="portal-key-box">
              <code className="portal-key-value">{claimed.key}</code>
              <Button variant="primary" size="sm" onClick={handleCopyKey}>
                {copied ? <Check size={14} strokeWidth={1.75} /> : <Copy size={14} strokeWidth={1.5} />}
                <span>{copied ? 'Copied' : 'Copy'}</span>
              </Button>
            </div>

            <div className="portal-meta-row tabular">
              <span>
                <Clock size={13} strokeWidth={1.5} />
                {countdown || `${durationHours}h validity`}
              </span>
              {claimed.hwidLock ? (
                <span>
                  <ShieldCheck size={13} strokeWidth={1.5} />
                  Device-locked on first use
                </span>
              ) : null}
            </div>

            <p className="portal-hint">
              Return to Roblox, paste this key into the Nucleus UI prompt, and press{' '}
              <strong>Continue</strong>.
            </p>

            <div className="portal-footer-actions">
              {portal?.discordUrl ? (
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => window.open(portal.discordUrl, '_blank', 'noopener,noreferrer')}
                >
                  <ExternalLink size={14} strokeWidth={1.5} />
                  <span>Join Discord</span>
                </Button>
              ) : null}
              <Button variant="ghost" size="sm" onClick={handleResetForNewKey}>
                <RotateCcw size={14} strokeWidth={1.5} />
                <span>Get a new key</span>
              </Button>
            </div>
          </div>
        ) : (
          <div className="portal-flow">
            {/* Stepper */}
            <div className="portal-stepper" aria-label="Checkpoint progress">
              {Array.from({ length: totalSteps }).map((_, i) => {
                const done = i < stepProgress;
                const current = i === stepProgress;
                return (
                  <div
                    key={i}
                    className={clsx(
                      'portal-step',
                      done && 'is-done',
                      current && 'is-current'
                    )}
                  >
                    <span className="portal-step-dot tabular">
                      {done ? <Check size={12} strokeWidth={2} /> : i + 1}
                    </span>
                    <span className="portal-step-label">Step {i + 1}</span>
                  </div>
                );
              })}
              <div className="portal-step">
                <span className="portal-step-dot">
                  <KeyRound size={11} strokeWidth={1.75} />
                </span>
                <span className="portal-step-label">Key</span>
              </div>
            </div>

            {portal?.keyNote ? (
              <p className="portal-note">{portal.keyNote}</p>
            ) : null}

            {errorMsg ? (
              <div className="gate-error" role="alert">
                <AlertCircle size={15} strokeWidth={1.5} />
                <span>{errorMsg}</span>
              </div>
            ) : null}

            <Button
              variant="primary"
              size="lg"
              className="gate-submit"
              onClick={handleStartOrContinue}
              disabled={busy}
            >
              {busy ? (
                <>
                  <Loader2 size={16} strokeWidth={1.5} className="spin" />
                  <span>Redirecting to Linkvertise…</span>
                </>
              ) : (
                <>
                  <span>
                    {stepProgress > 0
                      ? `Continue to Checkpoint ${stepProgress + 1} of ${totalSteps}`
                      : totalSteps > 1
                        ? `Start Checkpoint 1 of ${totalSteps}`
                        : 'Continue via Linkvertise'}
                  </span>
                  <ArrowRight size={16} strokeWidth={1.5} />
                </>
              )}
            </Button>

            <div className="portal-meta-row tabular">
              <span>
                <Clock size={13} strokeWidth={1.5} />
                Valid for {durationHours} hours
              </span>
              {portal?.antiBypassEnabled ? (
                <span>
                  <ShieldCheck size={13} strokeWidth={1.5} />
                  Anti-Bypass protected
                </span>
              ) : null}
            </div>

            {portal?.discordUrl ? (
              <button
                type="button"
                className="auth-link-btn"
                onClick={() => window.open(portal.discordUrl, '_blank', 'noopener,noreferrer')}
              >
                <ExternalLink size={13} strokeWidth={1.5} />
                <span>Need help? Join Discord</span>
              </button>
            ) : null}
          </div>
        )}

        <div className="gate-foot">
          <ShieldCheck size={14} strokeWidth={1.5} />
          <span>Server-verified key access · Powered by Linkvertise</span>
        </div>
      </motion.div>
    </div>
  );
}
