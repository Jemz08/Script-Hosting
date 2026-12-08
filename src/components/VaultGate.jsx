import { useEffect, useRef, useState } from 'react';
import { motion } from 'motion/react';
import {
  AlertCircle,
  ArrowRight,
  Eye,
  EyeOff,
  Loader2,
  Moon,
  Sun,
} from 'lucide-react';
import { useAppStore } from '../store/useAppStore';
import { Button } from './ui/Button';
import { BrandMark } from './ui/BrandMark';

export function VaultGate() {
  const unlock = useAppStore((s) => s.unlock);
  const gateError = useAppStore((s) => s.gateError);
  const gateBusy = useAppStore((s) => s.gateBusy);
  const theme = useAppStore((s) => s.theme);
  const toggleTheme = useAppStore((s) => s.toggleTheme);

  const [value, setValue] = useState('');
  const [revealed, setRevealed] = useState(false);
  const [shakeCount, setShakeCount] = useState(0);
  const inputRef = useRef(null);

  useEffect(() => {
    inputRef.current?.focus();
  }, []);

  async function handleSubmit(e) {
    e.preventDefault();
    if (gateBusy) return;
    const ok = await unlock(value);
    if (!ok) {
      setShakeCount((c) => c + 1);
      inputRef.current?.focus();
      inputRef.current?.select();
    }
  }

  return (
    <div className="gate-shell">
      <div className="gate-topbar">
        <Button
          variant="ghost"
          size="icon"
          onClick={toggleTheme}
          aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
        >
          {theme === 'dark' ? (
            <Sun size={16} strokeWidth={1.5} />
          ) : (
            <Moon size={16} strokeWidth={1.5} />
          )}
        </Button>
      </div>

      <motion.div
        className="gate-card"
        initial={{ opacity: 0, y: 10 }}
        animate={{
          opacity: 1,
          y: 0,
          x: shakeCount > 0 ? [0, -6, 6, -4, 4, 0] : 0,
        }}
        transition={{
          opacity: { duration: 0.28, ease: [0.22, 1, 0.36, 1] },
          y: { type: 'spring', bounce: 0, duration: 0.36 },
          x: { duration: 0.32, ease: [0.22, 1, 0.36, 1] },
        }}
      >
        <div className="gate-brand">
          <BrandMark size={28} />
          <div>
            <h1 className="gate-title">Script Manager</h1>
            <p className="gate-subtitle">
              Enter your workspace password to manage hosted Lua scripts
            </p>
          </div>
        </div>

        <form className="gate-form" onSubmit={handleSubmit} noValidate>
          <label className="gate-label" htmlFor="gate-password">
            Workspace password
          </label>
          <div className="gate-input-wrap">
            <input
              ref={inputRef}
              id="gate-password"
              type={revealed ? 'text' : 'password'}
              value={value}
              onChange={(e) => setValue(e.target.value)}
              placeholder="Enter password"
              autoComplete="current-password"
              className="ui-input gate-input"
              aria-invalid={Boolean(gateError)}
              disabled={gateBusy}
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

          {gateError ? (
            <div className="gate-error" role="alert">
              <AlertCircle size={15} strokeWidth={1.5} />
              <span>{gateError}</span>
            </div>
          ) : (
            <div className="gate-helper">
              Saved in this browser until you lock the workspace
            </div>
          )}

          <Button
            type="submit"
            variant="primary"
            size="lg"
            className="gate-submit"
            disabled={gateBusy}
          >
            {gateBusy ? (
              <>
                <Loader2 size={16} strokeWidth={1.5} className="spin" />
                <span>Checking password</span>
              </>
            ) : (
              <>
                <span>Continue to workspace</span>
                <ArrowRight size={16} strokeWidth={1.5} />
              </>
            )}
          </Button>
        </form>
      </motion.div>
    </div>
  );
}
