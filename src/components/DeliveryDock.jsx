import { useState } from 'react';
import { Switch } from '@base-ui/react/switch';
import { Popover } from '@base-ui/react/popover';
import { Select } from '@base-ui/react/select';
import {
  Check,
  ChevronDown,
  Copy,
  Download,
  Eye,
  Link2,
  Lock,
  Shield,
  ShieldCheck,
  SlidersHorizontal,
} from 'lucide-react';
import clsx from 'clsx';
import { useAppStore } from '../store/useAppStore';
import {
  OBFUSCATOR_ENGINES,
  formatProtectionSummary,
  getObfuscatorMeta,
} from '../lib/engines';
import { buildLoadstring } from '../lib/format';
import { Button } from './ui/Button';
import { AppTooltip } from './ui/Tooltip';

const PROMETHEUS_PRESETS = [
  { value: 'Minify', label: 'Minify', hint: 'Compact whitespace and names' },
  { value: 'Weak', label: 'Weak', hint: 'Fast basic protection' },
  { value: 'Medium', label: 'Medium', hint: 'Balanced security and speed' },
  { value: 'Strong', label: 'Strong', hint: 'Heavy VM protection' },
];

const LUA_DIALECTS = [
  { value: 'LuaU', label: 'Luau (Roblox)' },
  { value: 'Lua51', label: 'Lua 5.1' },
];

const LUARN_LEVELS = [
  { value: '1', label: 'Light', hint: 'Fastest build and lowest overhead' },
  { value: '2', label: 'Standard', hint: 'Balanced VM capsule protection' },
  { value: '3', label: 'Maximum', hint: 'Strongest anti-tamper and rotation' },
];

const CLAX_PRESETS = [
  { value: 'fast', label: 'Fast', hint: 'Integrity checks with lighter transforms' },
  { value: 'normal', label: 'Normal', hint: 'Flattening, opaque predicates, anti-debug' },
  { value: 'strong', label: 'Strong', hint: 'All layers with self-modifying bytecode' },
];

const AEGIS_TIERS = [
  { value: 'standard', label: 'Standard', hint: 'Fast custom BST VM with Base91 & CBC cipher' },
  { value: 'maximum', label: 'Maximum', hint: 'Rolling-key CFG, cloned opcodes & state-tied junk' },
  { value: 'fortress', label: 'Fortress', hint: '3x clones, flattened loader, decoys & full hardening' },
];

const AEGIS_ID_STYLES = [
  { value: 'confusable', label: 'Confusable (lI1O0)', hint: 'Visually high-entropy polymorphic identifiers' },
  { value: 'compact', label: 'Compact', hint: 'Smallest output size with randomized short names' },
];

const ZEROLUA_PROFILES = [
  { value: 'SAFE', label: 'Safe', hint: 'Flat operand layout for maximum compatibility' },
  { value: 'PERFORMANCE', label: 'Performance', hint: 'Low-overhead polymorphic dispatch' },
  { value: 'BALANCED', label: 'Balanced', hint: 'Mixed protection and runtime speed' },
  { value: 'EXTREME', label: 'Extreme', hint: 'Full vNext VM with anti-hook and API hashing' },
];

function OptionSelect({ label, value, onChange, options }) {
  return (
    <div className="popover-field">
      <span className="popover-label">{label}</span>
      <Select.Root value={String(value)} onValueChange={onChange}>
        <Select.Trigger className="ui-select-trigger">
          <Select.Value>
            {(val) => options.find((o) => o.value === val)?.label || val}
          </Select.Value>
          <Select.Icon className="ui-select-icon">
            <ChevronDown size={15} strokeWidth={1.5} />
          </Select.Icon>
        </Select.Trigger>
        <Select.Portal>
          <Select.Positioner
            sideOffset={6}
            alignItemWithTrigger={false}
            className="ui-portal-z-high"
          >
            <Select.Popup className="ui-select-popup">
              <Select.List>
                {options.map((opt) => (
                  <Select.Item
                    key={opt.value}
                    value={opt.value}
                    className="ui-select-item"
                  >
                    <div className="ui-select-item-body">
                      <Select.ItemText className="ui-select-item-label">
                        {opt.label}
                      </Select.ItemText>
                      {opt.hint ? (
                        <span className="ui-select-item-hint">{opt.hint}</span>
                      ) : null}
                    </div>
                    <Select.ItemIndicator className="ui-select-check">
                      <Check size={14} strokeWidth={1.5} />
                    </Select.ItemIndicator>
                  </Select.Item>
                ))}
              </Select.List>
            </Select.Popup>
          </Select.Positioner>
        </Select.Portal>
      </Select.Root>
    </div>
  );
}

function OptionSwitch({ title, hint, checked, onChange }) {
  return (
    <label className="popover-switch-row">
      <div>
        <div className="popover-switch-title">{title}</div>
        {hint ? <div className="popover-switch-hint">{hint}</div> : null}
      </div>
      <Switch.Root
        checked={Boolean(checked)}
        onCheckedChange={onChange}
        className="ui-switch"
      >
        <Switch.Thumb className="ui-switch-thumb" />
      </Switch.Root>
    </label>
  );
}

export function DeliveryDock() {
  const user = useAppStore((s) => s.user);
  const currentId = useAppStore((s) => s.currentId);
  const obfuscate = useAppStore((s) => s.obfuscate);
  const setObfuscate = useAppStore((s) => s.setObfuscate);
  const obfEngine = useAppStore((s) => s.obfEngine);
  const setObfEngine = useAppStore((s) => s.setObfEngine);
  const obfOptions = useAppStore((s) => s.obfOptions);
  const updateObfOption = useAppStore((s) => s.updateObfOption);
  const copyLoadstring = useAppStore((s) => s.copyLoadstring);
  const openServedViewer = useAppStore((s) => s.openServedViewer);
  const downloadServedCode = useAppStore((s) => s.downloadServedCode);

  const [copied, setCopied] = useState(false);

  const isOwner = Boolean(user?.isOwner);
  const activeMeta = getObfuscatorMeta(obfEngine);
  const activeOpts = obfOptions[obfEngine] || activeMeta.defaults;
  const summary = formatProtectionSummary(obfEngine, activeOpts);
  const loadstring = currentId ? buildLoadstring(currentId) : '';

  const engineSelectOptions = OBFUSCATOR_ENGINES.map((e) => ({
    value: e.id,
    label: e.name,
    hint: e.tagline,
  }));

  async function handleCopy() {
    const ok = await copyLoadstring();
    if (ok) {
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    }
  }

  return (
    <section className="delivery-dock" aria-label="Protection and delivery">
      {isOwner ? (
        <div className="delivery-protection">
          <label className="protection-toggle">
            <Switch.Root
              checked={obfuscate}
              onCheckedChange={setObfuscate}
              className="ui-switch"
              aria-label="Protect script on save"
            >
              <Switch.Thumb className="ui-switch-thumb" />
            </Switch.Root>
            <span className="protection-label">
              {obfuscate ? (
                <ShieldCheck size={16} strokeWidth={1.5} className="is-accent" />
              ) : (
                <Shield size={16} strokeWidth={1.5} />
              )}
              <span>Protect on save</span>
            </span>
          </label>

          {obfuscate ? (
            <Popover.Root>
              <Popover.Trigger className="protection-config-trigger">
                <SlidersHorizontal size={14} strokeWidth={1.5} />
                <span>{summary}</span>
                <ChevronDown size={14} strokeWidth={1.5} />
              </Popover.Trigger>
              <Popover.Portal>
                <Popover.Positioner
                  side="top"
                  align="end"
                  sideOffset={8}
                  className="ui-portal-z"
                >
                  <Popover.Popup className="ui-popover protection-popover">
                    <div className="popover-head">
                      <Popover.Title className="popover-title">
                        Obfuscation engine
                      </Popover.Title>
                      <Popover.Description className="popover-desc">
                        Executed securely on the server when saving
                      </Popover.Description>
                    </div>

                    <OptionSelect
                      label="Engine"
                      value={obfEngine}
                      onChange={setObfEngine}
                      options={engineSelectOptions}
                    />

                    {obfEngine === 'aegisvm' ? (
                      <>
                        <OptionSelect
                          label="Hardening tier"
                          value={activeOpts.tier || 'fortress'}
                          onChange={(v) => updateObfOption('tier', v)}
                          options={AEGIS_TIERS}
                        />
                        <OptionSelect
                          label="Identifier style"
                          value={activeOpts.identifierStyle || 'confusable'}
                          onChange={(v) =>
                            updateObfOption('identifierStyle', v)
                          }
                          options={AEGIS_ID_STYLES}
                        />
                        <OptionSwitch
                          title="Anti-EnvLogger & anti-dumper"
                          hint="Binds rolling key to Roblox DataModel invariants & poisons dumpers"
                          checked={activeOpts.antiDumper !== false}
                          onChange={(v) => updateObfOption('antiDumper', v)}
                        />
                        <OptionSwitch
                          title="Ephemeral fragmented strings"
                          hint="Decrypts sharded strings just-in-time without a plaintext table"
                          checked={activeOpts.ephemeralStrings !== false}
                          onChange={(v) =>
                            updateObfOption('ephemeralStrings', v)
                          }
                        />
                      </>
                    ) : null}

                    {obfEngine === 'prometheus' ? (
                      <>
                        <OptionSelect
                          label="Protection level"
                          value={activeOpts.preset}
                          onChange={(v) => updateObfOption('preset', v)}
                          options={PROMETHEUS_PRESETS}
                        />
                        <OptionSelect
                          label="Lua dialect"
                          value={activeOpts.luaVersion}
                          onChange={(v) => updateObfOption('luaVersion', v)}
                          options={LUA_DIALECTS}
                        />
                        <OptionSwitch
                          title="Pretty print"
                          hint="Format obfuscated output with line breaks"
                          checked={activeOpts.prettyPrint}
                          onChange={(v) => updateObfOption('prettyPrint', v)}
                        />
                      </>
                    ) : null}

                    {obfEngine === 'luarn' ? (
                      <>
                        <OptionSelect
                          label="Protection tier"
                          value={String(activeOpts.protection ?? 2)}
                          onChange={(v) =>
                            updateObfOption('protection', Number(v))
                          }
                          options={LUARN_LEVELS}
                        />
                        <OptionSwitch
                          title="Unique per-build entropy"
                          hint="Rotate VM layout and keys on every save"
                          checked={activeOpts.uniqueOutput !== false}
                          onChange={(v) => updateObfOption('uniqueOutput', v)}
                        />
                      </>
                    ) : null}

                    {obfEngine === 'clax' ? (
                      <>
                        <OptionSelect
                          label="Preset"
                          value={activeOpts.preset || 'strong'}
                          onChange={(v) => updateObfOption('preset', v)}
                          options={CLAX_PRESETS}
                        />
                        <div className="popover-checks">
                          <OptionSwitch
                            title="Control-flow flattening"
                            checked={activeOpts.flatten !== false}
                            onChange={(v) => updateObfOption('flatten', v)}
                          />
                          <OptionSwitch
                            title="Opaque predicates"
                            checked={activeOpts.opaque !== false}
                            onChange={(v) => updateObfOption('opaque', v)}
                          />
                          <OptionSwitch
                            title="Self-modifying bytecode"
                            checked={Boolean(activeOpts.selfmod)}
                            onChange={(v) => updateObfOption('selfmod', v)}
                          />
                          <OptionSwitch
                            title="Anti-debug & integrity"
                            checked={activeOpts.antidebug !== false}
                            onChange={(v) => {
                              updateObfOption('antidebug', v);
                              updateObfOption('integrity', v);
                            }}
                          />
                        </div>
                      </>
                    ) : null}

                    {obfEngine === 'zerolua' ? (
                      <>
                        <OptionSelect
                          label="VM profile"
                          value={activeOpts.profileLevel || 'EXTREME'}
                          onChange={(v) => updateObfOption('profileLevel', v)}
                          options={ZEROLUA_PROFILES}
                        />
                        <OptionSelect
                          label="Lua dialect"
                          value={activeOpts.luaVersion || 'LuaU'}
                          onChange={(v) => updateObfOption('luaVersion', v)}
                          options={LUA_DIALECTS}
                        />
                        <OptionSwitch
                          title="Pretty print"
                          hint="Format generated VM output with indentation"
                          checked={Boolean(activeOpts.prettyPrint)}
                          onChange={(v) => updateObfOption('prettyPrint', v)}
                        />
                      </>
                    ) : null}

                    {obfEngine === 'luaobfv2' ? (
                      <>
                        <OptionSwitch
                          title="LZW compress bytecode"
                          hint="Pack FiOne bytecode into compact Base36 stream"
                          checked={activeOpts.compressBytecode !== false}
                          onChange={(v) =>
                            updateObfOption('compressBytecode', v)
                          }
                        />
                        <OptionSwitch
                          title="Minify VM output"
                          hint="Compress generated Lua with luamin"
                          checked={activeOpts.minify !== false}
                          onChange={(v) => updateObfOption('minify', v)}
                        />
                        <OptionSwitch
                          title="Keep debug line numbers"
                          hint="Preserve line info for runtime error messages"
                          checked={Boolean(activeOpts.includeDebugLineInfo)}
                          onChange={(v) =>
                            updateObfOption('includeDebugLineInfo', v)
                          }
                        />
                      </>
                    ) : null}
                  </Popover.Popup>
                </Popover.Positioner>
              </Popover.Portal>
            </Popover.Root>
          ) : (
            <span className="protection-hint">
              Served directly as readable Lua
            </span>
          )}
        </div>
      ) : (
        <div className="delivery-locked-row">
          <span className="delivery-locked-badge">
            <Lock size={14} strokeWidth={1.5} />
            <span>Obfuscators locked</span>
          </span>
          <span className="protection-hint">
            Owner only — your scripts are hosted directly as raw Lua
          </span>
        </div>
      )}

      {currentId ? (
        <div className="delivery-endpoint">
          <button
            type="button"
            className="loadstring-capsule"
            onClick={handleCopy}
            title="Click to copy loadstring"
          >
            <Link2 size={15} strokeWidth={1.5} className="loadstring-icon" />
            <code className="loadstring-code">{loadstring}</code>
            <span className={clsx('loadstring-copied', copied && 'is-copied')}>
              {copied ? (
                <>
                  <Check size={14} strokeWidth={1.75} />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <Copy size={14} strokeWidth={1.5} />
                  <span>Copy</span>
                </>
              )}
            </span>
          </button>

          <div className="delivery-actions">
            <AppTooltip label="Inspect served output">
              <Button variant="secondary" size="sm" onClick={openServedViewer}>
                <Eye size={15} strokeWidth={1.5} />
                <span>Inspect</span>
              </Button>
            </AppTooltip>
            <AppTooltip label="Download served .lua file">
              <Button variant="secondary" size="sm" onClick={downloadServedCode}>
                <Download size={15} strokeWidth={1.5} />
                <span className="hide-xs">Download</span>
              </Button>
            </AppTooltip>
          </div>
        </div>
      ) : (
        <div className="delivery-draft-note">
          <Link2 size={15} strokeWidth={1.5} />
          <span>Save this script to generate a hosted loadstring endpoint</span>
        </div>
      )}
    </section>
  );
}
