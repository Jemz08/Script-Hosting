import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import NumberFlow from '@number-flow/react';
import {
  ChevronDown,
  ChevronUp,
  Search,
  Upload,
  X,
} from 'lucide-react';
import clsx from 'clsx';
import { useAppStore } from '../store/useAppStore';
import { highlightLuaHtml } from '../lib/highlighter';
import { formatByteParts, getByteLength } from '../lib/format';
import { formatProtectionSummary } from '../lib/engines';
import { Button } from './ui/Button';

const LINE_HEIGHT = 22;
const EDITOR_PAD_TOP = 16;

export function CodeEditor() {
  const code = useAppStore((s) => s.code);
  const setCode = useAppStore((s) => s.setCode);
  const theme = useAppStore((s) => s.theme);
  const findOpen = useAppStore((s) => s.findOpen);
  const setFindOpen = useAppStore((s) => s.setFindOpen);
  const user = useAppStore((s) => s.user);
  const obfuscate = useAppStore((s) => s.obfuscate);
  const obfEngine = useAppStore((s) => s.obfEngine);
  const obfOptions = useAppStore((s) => s.obfOptions);
  const isOwner = Boolean(user?.isOwner);
  const loadFileIntoEditor = useAppStore((s) => s.loadFileIntoEditor);
  const saveCurrentScript = useAppStore((s) => s.saveCurrentScript);

  const textareaRef = useRef(null);
  const highlightRef = useRef(null);
  const gutterRef = useRef(null);
  const activeLineRef = useRef(null);
  const findInputRef = useRef(null);

  const [cursor, setCursor] = useState({ line: 1, col: 1 });
  const [dragOver, setDragOver] = useState(false);
  const [query, setQuery] = useState('');
  const [matchIndex, setMatchIndex] = useState(0);

  const lineCount = useMemo(() => {
    if (!code) return 1;
    let count = 1;
    for (let i = 0; i < code.length; i++) {
      if (code.charCodeAt(i) === 10) count++;
    }
    return count;
  }, [code]);

  const byteSize = useMemo(() => getByteLength(code), [code]);
  const sizeParts = useMemo(() => formatByteParts(byteSize), [byteSize]);

  // Compute search matches
  const matches = useMemo(() => {
    if (!findOpen || !query) return [];
    const lowerQ = query.toLowerCase();
    const lowerCode = code.toLowerCase();
    const out = [];
    let pos = 0;
    while (pos <= lowerCode.length && out.length < 5000) {
      const found = lowerCode.indexOf(lowerQ, pos);
      if (found === -1) break;
      out.push(found);
      pos = found + Math.max(1, lowerQ.length);
    }
    return out;
  }, [findOpen, query, code]);

  const safeMatchIndex =
    matches.length === 0 ? -1 : Math.min(matchIndex, matches.length - 1);

  // Shiki synchronous Lua highlighting + match overlay
  const highlightedHtml = useMemo(() => {
    return highlightLuaHtml(
      code,
      theme,
      findOpen && query
        ? { query, matches, activeIndex: safeMatchIndex }
        : null
    );
  }, [code, theme, findOpen, query, matches, safeMatchIndex]);

  // Focus find input whenever opened
  useEffect(() => {
    if (findOpen) {
      requestAnimationFrame(() => {
        findInputRef.current?.focus();
        findInputRef.current?.select();
      });
    }
  }, [findOpen]);

  const updateActiveLineIndicator = useCallback((lineNum, scrollTop) => {
    if (!activeLineRef.current) return;
    const y = EDITOR_PAD_TOP + (lineNum - 1) * LINE_HEIGHT - scrollTop;
    activeLineRef.current.style.transform = `translate3d(0, ${y}px, 0)`;
  }, []);

  const syncScroll = useCallback(() => {
    const ta = textareaRef.current;
    if (!ta) return;
    if (highlightRef.current) {
      highlightRef.current.scrollTop = ta.scrollTop;
      highlightRef.current.scrollLeft = ta.scrollLeft;
    }
    if (gutterRef.current) {
      gutterRef.current.scrollTop = ta.scrollTop;
    }
    updateActiveLineIndicator(cursor.line, ta.scrollTop);
  }, [cursor.line, updateActiveLineIndicator]);

  const updateCursorFromTextarea = useCallback(() => {
    const ta = textareaRef.current;
    if (!ta) return;
    const start = ta.selectionStart || 0;
    const before = ta.value.slice(0, start);
    const lastNl = before.lastIndexOf('\n');
    let line = 1;
    for (let i = 0; i < before.length; i++) {
      if (before.charCodeAt(i) === 10) line++;
    }
    const col = lastNl === -1 ? start + 1 : start - lastNl;
    setCursor({ line, col });
    updateActiveLineIndicator(line, ta.scrollTop);
  }, [updateActiveLineIndicator]);

  useEffect(() => {
    const ta = textareaRef.current;
    if (ta) updateActiveLineIndicator(cursor.line, ta.scrollTop);
  }, [cursor.line, updateActiveLineIndicator]);

  const jumpToMatch = useCallback(
    (idx) => {
      if (!matches.length || !textareaRef.current) return;
      const wrapped = ((idx % matches.length) + matches.length) % matches.length;
      setMatchIndex(wrapped);
      const pos = matches[wrapped];
      const ta = textareaRef.current;
      ta.focus();
      ta.setSelectionRange(pos, pos + query.length);
      const before = ta.value.slice(0, pos);
      let line = 0;
      for (let i = 0; i < before.length; i++) {
        if (before.charCodeAt(i) === 10) line++;
      }
      const targetTop = Math.max(
        0,
        line * LINE_HEIGHT - ta.clientHeight / 3
      );
      ta.scrollTop = targetTop;
      syncScroll();
      updateCursorFromTextarea();
    },
    [matches, query.length, syncScroll, updateCursorFromTextarea]
  );

  function handleKeyDown(e) {
    const ta = e.target;
    if (e.key === 'Tab') {
      e.preventDefault();
      const start = ta.selectionStart;
      const end = ta.selectionEnd;
      if (e.shiftKey) {
        const lineStart = ta.value.lastIndexOf('\n', start - 1) + 1;
        if (ta.value.slice(lineStart, lineStart + 2) === '  ') {
          const next =
            ta.value.slice(0, lineStart) + ta.value.slice(lineStart + 2);
          setCode(next);
          requestAnimationFrame(() => {
            ta.selectionStart = Math.max(lineStart, start - 2);
            ta.selectionEnd = Math.max(lineStart, end - 2);
            updateCursorFromTextarea();
          });
        }
      } else {
        const next = ta.value.slice(0, start) + '  ' + ta.value.slice(end);
        setCode(next);
        requestAnimationFrame(() => {
          ta.selectionStart = ta.selectionEnd = start + 2;
          updateCursorFromTextarea();
        });
      }
    } else if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 's') {
      e.preventDefault();
      saveCurrentScript();
    }
  }

  // Drag & drop Lua files
  function handleDragOver(e) {
    e.preventDefault();
    e.stopPropagation();
    if (!dragOver) setDragOver(true);
  }

  function handleDragLeave(e) {
    e.preventDefault();
    e.stopPropagation();
    if (e.currentTarget.contains(e.relatedTarget)) return;
    setDragOver(false);
  }

  function handleDrop(e) {
    e.preventDefault();
    e.stopPropagation();
    setDragOver(false);
    const file = e.dataTransfer?.files?.[0];
    if (file) loadFileIntoEditor(file);
  }

  const gutterText = useMemo(() => {
    const arr = new Array(lineCount);
    for (let i = 0; i < lineCount; i++) arr[i] = i + 1;
    return arr.join('\n');
  }, [lineCount]);

  return (
    <section
      className={clsx('editor-card', dragOver && 'is-dragover')}
      onDragEnter={handleDragOver}
      onDragOver={handleDragOver}
      onDragLeave={handleDragLeave}
      onDrop={handleDrop}
      aria-label="Lua source editor"
    >
      <AnimatePresence initial={false}>
        {findOpen ? (
          <motion.div
            className="find-bar"
            initial={{ opacity: 0, y: -8 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -8 }}
            transition={{ type: 'spring', bounce: 0, duration: 0.24 }}
          >
            <Search size={15} strokeWidth={1.5} className="find-icon" />
            <input
              ref={findInputRef}
              type="text"
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setMatchIndex(0);
              }}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  jumpToMatch(e.shiftKey ? safeMatchIndex - 1 : safeMatchIndex + 1);
                } else if (e.key === 'Escape') {
                  setFindOpen(false);
                  textareaRef.current?.focus();
                }
              }}
              placeholder="Find in script"
              className="find-input"
              spellCheck={false}
              autoComplete="off"
            />
            <span
              className={clsx(
                'find-count tabular',
                query && matches.length === 0 && 'is-none'
              )}
            >
              {!query ? (
                '—'
              ) : matches.length === 0 ? (
                'No matches'
              ) : (
                <>
                  <NumberFlow value={safeMatchIndex + 1} />
                  <span> / </span>
                  <NumberFlow value={matches.length} />
                </>
              )}
            </span>
            <div className="find-nav">
              <Button
                variant="ghost"
                size="icon-sm"
                onClick={() => jumpToMatch(safeMatchIndex - 1)}
                disabled={matches.length === 0}
                aria-label="Previous match"
              >
                <ChevronUp size={15} strokeWidth={1.5} />
              </Button>
              <Button
                variant="ghost"
                size="icon-sm"
                onClick={() => jumpToMatch(safeMatchIndex + 1)}
                disabled={matches.length === 0}
                aria-label="Next match"
              >
                <ChevronDown size={15} strokeWidth={1.5} />
              </Button>
              <Button
                variant="ghost"
                size="icon-sm"
                onClick={() => {
                  setFindOpen(false);
                  textareaRef.current?.focus();
                }}
                aria-label="Close find bar"
              >
                <X size={15} strokeWidth={1.5} />
              </Button>
            </div>
          </motion.div>
        ) : null}
      </AnimatePresence>

      <div className="editor-body">
        <div className="ed-gutter" ref={gutterRef} aria-hidden="true">
          <div className="ed-gutter-inner tabular">
            <div className="ed-gutter-numbers">{gutterText}</div>
            <div
              className="ed-gutter-active"
              style={{
                transform: `translate3d(0, ${(cursor.line - 1) * LINE_HEIGHT}px, 0)`,
              }}
            >
              {cursor.line}
            </div>
          </div>
        </div>

        <div className="ed-stage">
          <div
            ref={activeLineRef}
            className="ed-active-line"
            aria-hidden="true"
          />
          <pre
            ref={highlightRef}
            className="ed-layer ed-highlight"
            aria-hidden="true"
            dangerouslySetInnerHTML={{ __html: highlightedHtml }}
          />
          <textarea
            ref={textareaRef}
            className="ed-layer ed-textarea"
            value={code}
            onChange={(e) => {
              setCode(e.target.value);
              requestAnimationFrame(updateCursorFromTextarea);
            }}
            onScroll={syncScroll}
            onClick={updateCursorFromTextarea}
            onKeyUp={updateCursorFromTextarea}
            onKeyDown={handleKeyDown}
            spellCheck={false}
            autoCorrect="off"
            autoCapitalize="off"
            placeholder="-- Paste your Lua or Luau script here, or drop a .lua file"
            aria-label="Lua script source code"
          />
        </div>

        <AnimatePresence>
          {dragOver ? (
            <motion.div
              className="ed-drop-overlay"
              initial={{ opacity: 0, scale: 0.98 }}
              animate={{ opacity: 1, scale: 1 }}
              exit={{ opacity: 0, scale: 0.98 }}
              transition={{ duration: 0.16, ease: [0.22, 1, 0.36, 1] }}
            >
              <div className="ed-drop-card">
                <Upload size={20} strokeWidth={1.5} />
                <span>Drop Lua file to load into editor</span>
              </div>
            </motion.div>
          ) : null}
        </AnimatePresence>
      </div>

      <div className="editor-footer">
        <div className="editor-footer-left">
          <span className="editor-lang">Luau</span>
          <span className="editor-sep" aria-hidden="true">
            ·
          </span>
          <span className="tabular">
            Ln {cursor.line}, Col {cursor.col}
          </span>
        </div>

        <div className="editor-footer-right tabular">
          {isOwner && obfuscate ? (
            <>
              <span className="editor-obf-hint">
                {formatProtectionSummary(obfEngine, obfOptions[obfEngine])}
              </span>
              <span className="editor-sep" aria-hidden="true">
                ·
              </span>
            </>
          ) : null}
          <span>
            <NumberFlow value={lineCount} />{' '}
            {lineCount === 1 ? 'line' : 'lines'}
          </span>
          <span className="editor-sep" aria-hidden="true">
            ·
          </span>
          <span>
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
          </span>
        </div>
      </div>
    </section>
  );
}
