import { useMemo, useState } from 'react';
import { Dialog } from '@base-ui/react/dialog';
import { Drawer } from 'vaul';
import NumberFlow from '@number-flow/react';
import { Check, Copy, Download, Loader2, ShieldCheck, X } from 'lucide-react';
import { useAppStore } from '../store/useAppStore';
import { highlightLuaHtml } from '../lib/highlighter';
import { formatByteParts, getByteLength } from '../lib/format';
import { Button } from './ui/Button';

function ServedContent({ onClose }) {
  const currentId = useAppStore((s) => s.currentId);
  const scripts = useAppStore((s) => s.scripts);
  const name = useAppStore((s) => s.name);
  const theme = useAppStore((s) => s.theme);
  const servedCache = useAppStore((s) => s.servedCache);
  const servedLoading = useAppStore((s) => s.servedLoading);
  const servedError = useAppStore((s) => s.servedError);
  const copyServedCode = useAppStore((s) => s.copyServedCode);
  const downloadServedCode = useAppStore((s) => s.downloadServedCode);

  const [copied, setCopied] = useState(false);

  const currentScript = currentId
    ? scripts.find((s) => s.id === currentId)
    : null;
  const isObfuscated = Boolean(currentScript?.obfuscated);
  const byteSize = useMemo(
    () => (servedCache ? getByteLength(servedCache) : 0),
    [servedCache]
  );
  const sizeParts = useMemo(() => formatByteParts(byteSize), [byteSize]);

  const highlighted = useMemo(() => {
    if (!servedCache) return '';
    return highlightLuaHtml(servedCache, theme);
  }, [servedCache, theme]);

  async function handleCopy() {
    const ok = await copyServedCode();
    if (ok) {
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    }
  }

  return (
    <div className="served-shell">
      <div className="served-head">
        <div className="served-head-info">
          <div className="served-title-row">
            <h2 className="served-title">
              {currentScript?.name || name || 'Script'}
            </h2>
            <span className="served-meta-pill tabular">
              {isObfuscated ? (
                <>
                  <ShieldCheck size={13} strokeWidth={1.5} />
                  <span>Protected</span>
                </>
              ) : (
                <span>Raw Lua</span>
              )}
              {servedCache !== null ? (
                <>
                  <span> · </span>
                  <NumberFlow
                    value={sizeParts.value}
                    format={
                      sizeParts.decimals > 0
                        ? {
                            minimumFractionDigits: sizeParts.decimals,
                            maximumFractionDigits: sizeParts.decimals,
                          }
                        : undefined
                    }
                  />
                  {sizeParts.unit}
                </>
              ) : null}
            </span>
          </div>
          <p className="served-sub">
            Exact payload returned by <code>/api/s/{currentId}</code>
          </p>
        </div>

        <Button
          variant="ghost"
          size="icon"
          onClick={onClose}
          aria-label="Close served output"
        >
          <X size={16} strokeWidth={1.5} />
        </Button>
      </div>

      <div className="served-body">
        {servedLoading ? (
          <div className="served-state">
            <Loader2 size={18} strokeWidth={1.5} className="spin" />
            <span>Loading served payload…</span>
          </div>
        ) : servedError ? (
          <div className="served-state is-error">{servedError}</div>
        ) : !servedCache ? (
          <div className="served-state">Empty output</div>
        ) : (
          <pre
            className="served-code"
            dangerouslySetInnerHTML={{ __html: highlighted }}
          />
        )}
      </div>

      <div className="served-foot">
        <Button
          variant="primary"
          size="md"
          onClick={handleCopy}
          disabled={servedLoading || !servedCache}
        >
          {copied ? (
            <>
              <Check size={15} strokeWidth={1.75} />
              <span>Copied</span>
            </>
          ) : (
            <>
              <Copy size={15} strokeWidth={1.5} />
              <span>Copy output</span>
            </>
          )}
        </Button>
        <Button
          variant="secondary"
          size="md"
          onClick={downloadServedCode}
          disabled={servedLoading || !servedCache}
        >
          <Download size={15} strokeWidth={1.5} />
          <span>Download .lua</span>
        </Button>
      </div>
    </div>
  );
}

export function ServedViewer({ isMobile }) {
  const open = useAppStore((s) => s.servedModalOpen);
  const setOpen = useAppStore((s) => s.setServedModalOpen);

  if (isMobile) {
    return (
      <Drawer.Root open={open} onOpenChange={setOpen}>
        <Drawer.Portal>
          <Drawer.Overlay className="vaul-overlay" />
          <Drawer.Content className="vaul-sheet-content">
            <div className="vaul-handle-wrap" aria-hidden="true">
              <div className="vaul-handle" />
            </div>
            <Drawer.Title className="sr-only">Served Lua output</Drawer.Title>
            <Drawer.Description className="sr-only">
              Inspect, copy, or download the exact Lua served at this endpoint.
            </Drawer.Description>
            <ServedContent onClose={() => setOpen(false)} />
          </Drawer.Content>
        </Drawer.Portal>
      </Drawer.Root>
    );
  }

  return (
    <Dialog.Root open={open} onOpenChange={setOpen}>
      <Dialog.Portal>
        <Dialog.Backdrop className="ui-backdrop" />
        <Dialog.Popup className="ui-dialog ui-dialog-lg">
          <Dialog.Title className="sr-only">Served Lua output</Dialog.Title>
          <Dialog.Description className="sr-only">
            Inspect, copy, or download the exact Lua served at this endpoint.
          </Dialog.Description>
          <ServedContent onClose={() => setOpen(false)} />
        </Dialog.Popup>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
