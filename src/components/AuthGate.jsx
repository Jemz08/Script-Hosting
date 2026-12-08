import { useState } from 'react';
import { motion } from 'motion/react';
import { toast } from 'sonner';
import {
  AlertCircle,
  ArrowLeft,
  ArrowRight,
  Eye,
  EyeOff,
  Loader2,
  Moon,
  ShieldCheck,
  Sun,
} from 'lucide-react';
import clsx from 'clsx';
import { useAppStore } from '../store/useAppStore';
import {
  formatFirebaseAuthError,
  isFirebaseConfigured,
  sendResetEmail,
  signInWithEmail,
  signInWithGoogle,
  signUpWithEmail,
} from '../lib/firebase';
import { Button } from './ui/Button';
import { BrandMark } from './ui/BrandMark';

function GoogleMark() {
  return (
    <svg width="16" height="16" viewBox="0 0 24 24" aria-hidden="true">
      <path
        fill="#4285F4"
        d="M23.49 12.27c0-.79-.07-1.54-.2-2.27H12v4.3h6.44a5.5 5.5 0 0 1-2.39 3.61v3h3.87c2.26-2.08 3.57-5.15 3.57-8.64Z"
      />
      <path
        fill="#34A853"
        d="M12 24c3.24 0 5.95-1.07 7.93-2.91l-3.87-3c-1.07.72-2.45 1.15-4.06 1.15-3.12 0-5.77-2.11-6.72-4.94H1.28v3.1A12 12 0 0 0 12 24Z"
      />
      <path
        fill="#FBBC05"
        d="M5.28 14.3a7.2 7.2 0 0 1 0-4.6V6.6H1.28a12 12 0 0 0 0 10.8l4-3.1Z"
      />
      <path
        fill="#EA4335"
        d="M12 4.76c1.76 0 3.34.61 4.59 1.8l3.44-3.44C17.95 1.19 15.24 0 12 0A12 12 0 0 0 1.28 6.6l4 3.1c.95-2.83 3.6-4.94 6.72-4.94Z"
      />
    </svg>
  );
}

export function AuthGate() {
  const theme = useAppStore((s) => s.theme);
  const toggleTheme = useAppStore((s) => s.toggleTheme);
  const serverAuthError = useAppStore((s) => s.authError);

  const [mode, setMode] = useState('signin'); // 'signin' | 'signup' | 'reset'
  const [displayName, setDisplayName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [revealed, setRevealed] = useState(false);
  const [busy, setBusy] = useState(null); // null | 'google' | 'email'
  const [error, setError] = useState('');

  const displayError = error || serverAuthError;

  async function handleGoogle() {
    if (busy) return;
    setError('');
    setBusy('google');
    try {
      await signInWithGoogle();
    } catch (err) {
      setError(formatFirebaseAuthError(err));
      setBusy(null);
    }
  }

  async function handleSubmit(e) {
    e.preventDefault();
    if (busy) return;
    setError('');

    const cleanEmail = email.trim();
    if (!cleanEmail) {
      setError('Enter your email address');
      return;
    }

    if (mode === 'reset') {
      setBusy('email');
      try {
        await sendResetEmail(cleanEmail);
        toast.success('Password reset email sent');
        setMode('signin');
      } catch (err) {
        setError(formatFirebaseAuthError(err));
      } finally {
        setBusy(null);
      }
      return;
    }

    if (!password) {
      setError('Enter your password');
      return;
    }

    setBusy('email');
    try {
      if (mode === 'signup') {
        await signUpWithEmail(cleanEmail, password, displayName);
        toast.success('Account created — check your email to verify');
      } else {
        await signInWithEmail(cleanEmail, password);
      }
    } catch (err) {
      setError(formatFirebaseAuthError(err));
      setBusy(null);
    }
  }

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
        className="gate-card auth-card"
        initial={{ opacity: 0, y: 10 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{
          opacity: { duration: 0.26, ease: [0.22, 1, 0.36, 1] },
          y: { type: 'spring', bounce: 0, duration: 0.36 },
        }}
      >
        <div className="gate-brand">
          <BrandMark size={28} />
          <div>
            <h1 className="gate-title">Script Manager</h1>
            <p className="gate-subtitle">
              {mode === 'reset'
                ? 'Reset your account password'
                : 'Sign in to open your private Lua script workspace'}
            </p>
          </div>
        </div>

        {!isFirebaseConfigured ? (
          <div className="gate-error" role="alert">
            <AlertCircle size={16} strokeWidth={1.5} />
            <span>
              Firebase Authentication is not configured yet. Add your{' '}
              <code>VITE_FIREBASE_*</code> and <code>OWNER_EMAIL</code> variables in
              Vercel settings.
            </span>
          </div>
        ) : mode === 'reset' ? (
          <form className="gate-form" onSubmit={handleSubmit} noValidate>
            <label className="gate-label" htmlFor="auth-reset-email">
              Email address
            </label>
            <input
              id="auth-reset-email"
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="you@example.com"
              autoComplete="email"
              className="ui-input"
              disabled={Boolean(busy)}
              autoFocus
            />

            {displayError ? (
              <div className="gate-error" role="alert">
                <AlertCircle size={15} strokeWidth={1.5} />
                <span>{displayError}</span>
              </div>
            ) : null}

            <Button
              type="submit"
              variant="primary"
              size="lg"
              className="gate-submit"
              disabled={Boolean(busy)}
            >
              {busy === 'email' ? (
                <>
                  <Loader2 size={16} strokeWidth={1.5} className="spin" />
                  <span>Sending link</span>
                </>
              ) : (
                <span>Send password reset link</span>
              )}
            </Button>

            <button
              type="button"
              className="auth-link-btn"
              onClick={() => {
                setError('');
                setMode('signin');
              }}
            >
              <ArrowLeft size={14} strokeWidth={1.5} />
              <span>Back to sign in</span>
            </button>
          </form>
        ) : (
          <>
            <Button
              variant="secondary"
              size="lg"
              className="auth-google-btn"
              onClick={handleGoogle}
              disabled={Boolean(busy)}
            >
              {busy === 'google' ? (
                <Loader2 size={16} strokeWidth={1.5} className="spin" />
              ) : (
                <GoogleMark />
              )}
              <span>Continue with Google</span>
            </Button>

            <div className="auth-divider" aria-hidden="true">
              <span>or with email</span>
            </div>

            <div className="auth-tabs" role="tablist" aria-label="Authentication mode">
              {['signin', 'signup'].map((tab) => {
                const active = mode === tab;
                return (
                  <button
                    key={tab}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    className={clsx('auth-tab', active && 'is-active')}
                    onClick={() => {
                      setError('');
                      setMode(tab);
                    }}
                  >
                    {active ? (
                      <motion.span
                        layoutId="auth-tab-pill"
                        className="auth-tab-pill"
                        transition={{ type: 'spring', bounce: 0, duration: 0.28 }}
                      />
                    ) : null}
                    <span className="auth-tab-label">
                      {tab === 'signin' ? 'Sign in' : 'Create account'}
                    </span>
                  </button>
                );
              })}
            </div>

            <form className="gate-form" onSubmit={handleSubmit} noValidate>
              {mode === 'signup' ? (
                <div className="auth-field">
                  <label className="gate-label" htmlFor="auth-name">
                    Display name
                  </label>
                  <input
                    id="auth-name"
                    type="text"
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    placeholder="Optional"
                    autoComplete="name"
                    className="ui-input"
                    disabled={Boolean(busy)}
                  />
                </div>
              ) : null}

              <div className="auth-field">
                <label className="gate-label" htmlFor="auth-email">
                  Email
                </label>
                <input
                  id="auth-email"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="you@example.com"
                  autoComplete="email"
                  className="ui-input"
                  disabled={Boolean(busy)}
                />
              </div>

              <div className="auth-field">
                <div className="auth-label-row">
                  <label className="gate-label" htmlFor="auth-password">
                    Password
                  </label>
                  {mode === 'signin' ? (
                    <button
                      type="button"
                      className="auth-forgot"
                      onClick={() => {
                        setError('');
                        setMode('reset');
                      }}
                    >
                      Forgot password
                    </button>
                  ) : null}
                </div>
                <div className="gate-input-wrap">
                  <input
                    id="auth-password"
                    type={revealed ? 'text' : 'password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={
                      mode === 'signup' ? 'At least 6 characters' : 'Enter password'
                    }
                    autoComplete={
                      mode === 'signup' ? 'new-password' : 'current-password'
                    }
                    className="ui-input gate-input"
                    disabled={Boolean(busy)}
                  />
                  <button
                    type="button"
                    className="gate-reveal"
                    onClick={() => setRevealed((r) => !r)}
                    aria-label={revealed ? 'Hide password' : 'Show password'}
                    tabIndex={-1}
                  >
                    {revealed ? (
                      <EyeOff size={16} strokeWidth={1.5} />
                    ) : (
                      <Eye size={16} strokeWidth={1.5} />
                    )}
                  </button>
                </div>
              </div>

              {displayError ? (
                <div className="gate-error" role="alert">
                  <AlertCircle size={15} strokeWidth={1.5} />
                  <span>{displayError}</span>
                </div>
              ) : null}

              <Button
                type="submit"
                variant="primary"
                size="lg"
                className="gate-submit"
                disabled={Boolean(busy)}
              >
                {busy === 'email' ? (
                  <>
                    <Loader2 size={16} strokeWidth={1.5} className="spin" />
                    <span>
                      {mode === 'signup' ? 'Creating account' : 'Signing in'}
                    </span>
                  </>
                ) : (
                  <>
                    <span>
                      {mode === 'signup' ? 'Create workspace' : 'Sign in'}
                    </span>
                    <ArrowRight size={16} strokeWidth={1.5} />
                  </>
                )}
              </Button>
            </form>

            <div className="auth-foot-note">
              <ShieldCheck size={14} strokeWidth={1.5} />
              <span>
                Every account starts with a private, isolated script workspace
              </span>
            </div>
          </>
        )}
      </motion.div>
    </div>
  );
}
