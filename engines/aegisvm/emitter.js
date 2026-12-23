/**
 * AegisVM Polymorphic Lua / Luau Virtual Machine Emitter.
 *
 * Emits a self-contained, zero-`loadstring`, zero-`table.concat` Luau & Lua 5.1
 * compatible register VM tailored to the exact cryptographic parameters of each build:
 *   - Per-build randomized identifiers (confusable or compact)
 *   - Immediate upvalue localization of stdlib primitives + safe bit32/Lua5.1 bxor fallback
 *   - Safe anti-dumper sentinel silent key poisoning + integrity watermark folded into dk0
 *   - Custom per-build Base91 decoder + CBC rolling stream cipher
 *   - Control-flow-flattened bytecode deserializer (fortress tier)
 *   - Just-in-time fragmented encrypted string shard resolver (chunked string.char)
 *   - Balanced Binary Search Tree (BST) opcode dispatcher with cloned polymorphic handlers
 *     and realistic decoy handlers
 */

import crypto from 'node:crypto';

const LUA_KEYWORDS = new Set([
  'and', 'break', 'do', 'else', 'elseif', 'end', 'false', 'for', 'function',
  'if', 'in', 'local', 'nil', 'not', 'or', 'repeat', 'return', 'then',
  'true', 'until', 'while', 'goto', 'continue',
]);

class NamePool {
  constructor(style = 'confusable') {
    this.style = style;
    this.used = new Set(LUA_KEYWORDS);
    this.counter = 0;
  }

  next() {
    if (this.style === 'compact') {
      const alpha = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ';
      while (true) {
        let n = this.counter++;
        let s = '_';
        do {
          s += alpha[n % alpha.length];
          n = Math.floor(n / alpha.length) - 1;
        } while (n >= 0);
        if (!this.used.has(s)) {
          this.used.add(s);
          return s;
        }
      }
    }

    // Confusable high-entropy style (l, I, 1, O, 0, _)
    const heads = ['l', 'I', 'O', '_l', '_I', '_O'];
    const body = ['l', 'I', '1', 'O', '0', '_'];
    while (true) {
      const len = 6 + crypto.randomInt(0, 5);
      let s = heads[crypto.randomInt(0, heads.length)];
      while (s.length < len) {
        s += body[crypto.randomInt(0, body.length)];
      }
      if (!this.used.has(s)) {
        this.used.add(s);
        return s;
      }
    }
  }
}

/**
 * Generates an obfuscated integer expression (MBA / affine split) for a small
 * constant so numeric parameters are not raw literals in the VM runtime.
 */
function obfNum(n, heavy = false) {
  if (!heavy) return String(n);
  const style = crypto.randomInt(0, 3);
  if (style === 0) {
    const r = crypto.randomInt(17, 4093);
    return `(${n + r}-${r})`;
  }
  if (style === 1) {
    const r = crypto.randomInt(17, 4093);
    return `(${n - r}+${r})`;
  }
  const f = crypto.randomInt(2, 13);
  const q = Math.floor(n / f);
  const rem = n - q * f;
  return rem >= 0 ? `(${q}*${f}+${rem})` : `(${q}*${f}-${-rem})`;
}

/**
 * Emits an encrypted byte-array string reconstruction expression (no plaintext string!).
 */
function emitHiddenStrExpr(str, vChar, vBxor) {
  const k = crypto.randomInt(23, 229);
  const step = crypto.randomInt(3, 37) | 1;
  const parts = [];
  for (let i = 0; i < str.length; i++) {
    const mask = (k + i * step) % 256;
    const enc = str.charCodeAt(i) ^ mask;
    parts.push(`${vBxor}(${enc},${mask})`);
  }
  return `${vChar}(${parts.join(',')})`;
}

/**
 * Emits the exact inverse Lua expression for `encodeVal(val, dk, pc1, mod, k1, k2, mode)`.
 */
function emitDecodeExpr(rawExpr, dkVar, pcVar, bxorVar, mod, k1, k2, mode, heavy) {
  const m = String(mod);
  const ck1 = obfNum(k1, heavy);
  const ck2 = obfNum(k2, heavy);
  if (mode === 0) {
    return `${bxorVar}(${rawExpr},(${dkVar}*${ck1}+${pcVar}*${ck2})%${m})`;
  }
  if (mode === 1) {
    return `(${rawExpr}-(${dkVar}*${ck1}+${ck2}))%${m}`;
  }
  if (mode === 2) {
    return `(${bxorVar}(${rawExpr},(${dkVar}+${pcVar}*${ck1})%${m})-${ck2})%${m}`;
  }
  return `${bxorVar}((${rawExpr}-${pcVar}*${ck1}-${ck2})%${m},${dkVar})`;
}

/**
 * Builds the Lua statement body for a single opcode handler (real or decoy),
 * using that handler's unique operand decoding formulas!
 */
function emitHandlerBody(handler, vars, cfg) {
  const {
    R, pc, dk, top, nextPc, nextDk, env, upvals, protos, uvBinds,
    ops, as, bs, cs, ds, ts, rks,
    bxor, unpackFn, tonumberFn, errorFn, packN, closeUpvals, wrapProto, getK,
  } = vars;
  const tx = handler.tx;
  const heavy = cfg.tier === 'fortress';

  const decA = () => emitDecodeExpr(`${as}[${pc}]`, dk, pc, bxor, 65536, tx.k1, tx.k2, tx.mode, heavy);
  const decB = () => emitDecodeExpr(`${bs}[${pc}]`, dk, pc, bxor, 16777216, tx.k3, tx.k4, (tx.mode + 1) % 4, heavy);
  const decC = () => emitDecodeExpr(`${cs}[${pc}]`, dk, pc, bxor, 16777216, tx.k1, tx.k4, (tx.mode + 2) % 4, heavy);
  const decD = () => emitDecodeExpr(`${ds}[${pc}]`, dk, pc, bxor, 65536, tx.k3, tx.k2, (tx.mode + 3) % 4, heavy);
  const decT = () => emitDecodeExpr(`${ts}[${pc}]`, dk, pc, bxor, 16777216, tx.k1, tx.k3, tx.mode, heavy);
  const decRk = () => `${bxor}(${bxor}(${rks}[${pc}],${dk}%4),${pc}%4)`;

  // Realistic decoy handlers (unreachable at runtime, visually indistinguishable from real ops)
  if (handler.isDecoy) {
    const k = handler.decoyKind;
    if (k === 0) {
      return `local _a=${decA()};local _b=${decB()};${R}[_a]=${R}[_b];${nextDk}=${bxor}(${dk},${decD()})`;
    }
    if (k === 1) {
      return `local _a=${decA()};local _b=${decB()};${R}[_a]=${getK}(_b);${nextPc}=${decT()}`;
    }
    if (k === 2) {
      return `local _a=${decA()};local _b=${decB()};local _c=${decC()};${R}[_a]=${R}[_b][_c]`;
    }
    if (k === 3) {
      return `local _a=${decA()};local _b=${decB()};${R}[_a]=${env}[${getK}(_b)]`;
    }
    if (k === 4) {
      return `local _a=${decA()};local _b=${decB()};local _c=${decC()};${R}[_a]=(${R}[_b] or 0)+(${R}[_c] or 0)`;
    }
    return `local _a=${decA()};local _u=${upvals}[${decB()}];if _u then ${R}[_a]=_u[1][_u[2]] end`;
  }

  const op = handler.canonical;

  const rkB = (rkExpr, bExpr, outVar) =>
    `local ${outVar};if (${rkExpr})%2==1 then ${outVar}=${getK}(${bExpr}) else ${outVar}=${R}[${bExpr}] end`;
  const rkC = (rkExpr, cExpr, outVar) =>
    `local ${outVar};if (${rkExpr})>=2 then ${outVar}=${getK}(${cExpr}) else ${outVar}=${R}[${cExpr}] end`;

  switch (op) {
    case 'MOVE':
      return `${R}[${decA()}]=${R}[${decB()}]`;

    case 'LOADK':
      return `${R}[${decA()}]=${getK}(${decB()})`;

    case 'LOADBOOL':
      return `${R}[${decA()}]=(${decB()}~=0)`;

    case 'LOADBOOL_JMP':
      return `${R}[${decA()}]=(${decB()}~=0);${nextPc}=${decC()};${nextDk}=${bxor}(${dk},${decD()})`;

    case 'LOADNIL':
      return `for _i=${decA()},${decB()} do ${R}[_i]=nil end`;

    case 'GETUPVAL':
      return `local _u=${upvals}[${decB()}];${R}[${decA()}]=_u[1][_u[2]]`;

    case 'SETUPVAL':
      return `local _u=${upvals}[${decB()}];_u[1][_u[2]]=${R}[${decA()}]`;

    case 'GETGLOBAL':
      return `${R}[${decA()}]=${env}[${getK}(${decB()})]`;

    case 'SETGLOBAL':
      return `${env}[${getK}(${decB()})]=${R}[${decA()}]`;

    case 'GETTABLE':
      return `local _rk=${decRk()};${rkC('_rk', decC(), '_cv')};${R}[${decA()}]=${R}[${decB()}][_cv]`;

    case 'SETTABLE':
      return `local _rk=${decRk()};${rkB('_rk', decB(), '_bv')};${rkC('_rk', decC(), '_cv')};${R}[${decA()}][_bv]=_cv`;

    case 'NEWTABLE':
      return `${R}[${decA()}]={}`;

    case 'SELF':
      return `local _a=${decA()};local _t=${R}[${decB()}];local _rk=${decRk()};${rkC('_rk', decC(), '_cv')};${R}[_a+1]=_t;${R}[_a]=_t[_cv]`;

    case 'ADD':
      return `local _rk=${decRk()};${rkB('_rk', decB(), '_bv')};${rkC('_rk', decC(), '_cv')};${R}[${decA()}]=_bv+_cv`;

    case 'SUB':
      return `local _rk=${decRk()};${rkB('_rk', decB(), '_bv')};${rkC('_rk', decC(), '_cv')};${R}[${decA()}]=_bv-_cv`;

    case 'MUL':
      return `local _rk=${decRk()};${rkB('_rk', decB(), '_bv')};${rkC('_rk', decC(), '_cv')};${R}[${decA()}]=_bv*_cv`;

    case 'DIV':
      return `local _rk=${decRk()};${rkB('_rk', decB(), '_bv')};${rkC('_rk', decC(), '_cv')};${R}[${decA()}]=_bv/_cv`;

    case 'MOD':
      return `local _rk=${decRk()};${rkB('_rk', decB(), '_bv')};${rkC('_rk', decC(), '_cv')};${R}[${decA()}]=_bv%_cv`;

    case 'POW':
      return `local _rk=${decRk()};${rkB('_rk', decB(), '_bv')};${rkC('_rk', decC(), '_cv')};${R}[${decA()}]=_bv^_cv`;

    case 'UNM':
      return `${R}[${decA()}]=-${R}[${decB()}]`;

    case 'NOT':
      return `${R}[${decA()}]=not ${R}[${decB()}]`;

    case 'LEN':
      return `${R}[${decA()}]=#${R}[${decB()}]`;

    case 'CONCAT':
      return `local _b=${decB()};local _c=${decC()};local _s=${R}[_b];for _i=_b+1,_c do _s=_s..${R}[_i] end;${R}[${decA()}]=_s`;

    case 'JMP':
      return `${nextPc}=${decB()};${nextDk}=${bxor}(${dk},${decD()})`;

    case 'BR_EQ':
      return `local _rk=${decRk()};${rkB('_rk', decB(), '_bv')};${rkC('_rk', decC(), '_cv')};if (_bv==_cv)==(${decA()}~=0) then ${nextPc}=${decT()};${nextDk}=${bxor}(${dk},${decD()}) end`;

    case 'BR_LT':
      return `local _rk=${decRk()};${rkB('_rk', decB(), '_bv')};${rkC('_rk', decC(), '_cv')};if (_bv<_cv)==(${decA()}~=0) then ${nextPc}=${decT()};${nextDk}=${bxor}(${dk},${decD()}) end`;

    case 'BR_LE':
      return `local _rk=${decRk()};${rkB('_rk', decB(), '_bv')};${rkC('_rk', decC(), '_cv')};if (_bv<=_cv)==(${decA()}~=0) then ${nextPc}=${decT()};${nextDk}=${bxor}(${dk},${decD()}) end`;

    case 'BR_TEST':
      return `if (not not ${R}[${decA()}])==(${decC()}~=0) then ${nextPc}=${decB()};${nextDk}=${bxor}(${dk},${decD()}) end`;

    case 'BR_TESTSET':
      return `local _v=${R}[${decB()}];if (not not _v)==(${decC()}~=0) then ${R}[${decA()}]=_v;${nextPc}=${decT()};${nextDk}=${bxor}(${dk},${decD()}) end`;

    case 'CALL':
      return [
        `local _a=${decA()};local _b=${decB()};local _c=${decC()};local _f=${R}[_a];local _n,_r`,
        `if _b==1 then _n,_r=${packN}(_f()) elseif _b==0 then _n,_r=${packN}(_f(${unpackFn}(${R},_a+1,${top}))) else _n,_r=${packN}(_f(${unpackFn}(${R},_a+1,_a+_b-1))) end`,
        `if _c==0 then ${top}=_a+_n-1;for _i=1,_n do ${R}[_a+_i-1]=_r[_i] end elseif _c>1 then for _i=1,_c-1 do ${R}[_a+_i-1]=_r[_i] end end`,
      ].join(';');

    case 'TAILCALL':
      return [
        `local _a=${decA()};local _b=${decB()};local _f=${R}[_a];${closeUpvals}(0)`,
        `if _b==1 then return _f() elseif _b==0 then return _f(${unpackFn}(${R},_a+1,${top})) else return _f(${unpackFn}(${R},_a+1,_a+_b-1)) end`,
      ].join(';');

    case 'RETURN':
      return [
        `local _a=${decA()};local _b=${decB()};${closeUpvals}(0)`,
        `if _b==1 then return elseif _b==0 then return ${unpackFn}(${R},_a,${top}) else return ${unpackFn}(${R},_a,_a+_b-2) end`,
      ].join(';');

    case 'FORPREP':
      return [
        `local _a=${decA()};local _i=${tonumberFn}(${R}[_a]);local _l=${tonumberFn}(${R}[_a+1]);local _s=${tonumberFn}(${R}[_a+2])`,
        `if not _i or not _l or not _s then ${errorFn}("for",0) end`,
        `${R}[_a]=_i-_s;${R}[_a+1]=_l;${R}[_a+2]=_s;${nextPc}=${decB()};${nextDk}=${bxor}(${dk},${decD()})`,
      ].join(';');

    case 'FORLOOP':
      return [
        `local _a=${decA()};local _s=${R}[_a+2];local _i=${R}[_a]+_s;${R}[_a]=_i`,
        `if (_s>0 and _i<=${R}[_a+1]) or (_s<=0 and _i>=${R}[_a+1]) then ${R}[_a+3]=_i;${nextPc}=${decB()};${nextDk}=${bxor}(${dk},${decD()}) end`,
      ].join(';');

    case 'TFORLOOP':
      return [
        `local _a=${decA()};local _c=${decC()};local _,_r=${packN}(${R}[_a](${R}[_a+1],${R}[_a+2]))`,
        `for _i=1,_c do ${R}[_a+2+_i]=_r[_i] end`,
        `if ${R}[_a+3]~=nil then ${R}[_a+2]=${R}[_a+3];${nextPc}=${decB()};${nextDk}=${bxor}(${dk},${decD()}) end`,
      ].join(';');

    case 'SETLIST':
      return [
        `local _a=${decA()};local _b=${decB()};local _t=${R}[_a];local _o=(${decC()}-1)*50;local _n=_b==0 and (${top}-_a) or _b`,
        `for _i=1,_n do _t[_o+_i]=${R}[_a+_i] end`,
      ].join(';');

    case 'CLOSE':
      return `${closeUpvals}(${decA()})`;

    case 'CLOSURE':
      return [
        `local _a=${decA()};local _p=${protos}[${decB()}];local _bi=${uvBinds}[${decC()}];local _cu={}`,
        `if _bi then for _i=1,#_bi,2 do local _ui=(_i+1)/2;if _bi[_i]==0 then local _sl=_bi[_i+1];local _u=${vars.openUpvals}[_sl];if not _u then _u={${R},_sl};${vars.openUpvals}[_sl]=_u end;_cu[_ui]=_u else _cu[_ui]=${upvals}[_bi[_i+1]] end end end`,
        `${R}[_a]=${wrapProto}(_p,${env},_cu)`,
      ].join(';');

    case 'VARARG':
      return [
        `local _a=${decA()};local _b=${decB()}`,
        `if _b==0 then for _i=1,${vars.vcount} do ${R}[_a+_i-1]=${vars.vargs}[_i] end;${top}=_a+${vars.vcount}-1 else for _i=1,_b-1 do ${R}[_a+_i-1]=${vars.vargs}[_i] end end`,
      ].join(';');

    case 'REKEY':
      return `${nextDk}=${bxor}(${dk},${decD()})`;

    case 'STATE_MIX':
      return `local _m=(${decB()}*${obfNum(cfg.mixMul, heavy)}+${decC()})%65536;${R}[${decA()}]=_m;${nextDk}=${bxor}(${nextDk},_m)`;

    default:
      throw new Error(`Unhandled canonical opcode: ${op}`);
  }
}

/**
 * Emits a balanced Binary Search Tree (BST) dispatcher over sorted `handlers`
 * (max nesting depth = ceil(log2(N)) <= 7, blazing fast O(log N) per instruction).
 */
function emitDispatchBST(handlers, opVar, vars, cfg) {
  if (handlers.length === 1) {
    return emitHandlerBody(handlers[0], vars, cfg);
  }
  const mid = Math.floor(handlers.length / 2);
  const pivot = handlers[mid].id;
  const left = handlers.slice(0, mid);
  const right = handlers.slice(mid);
  const leftCode = emitDispatchBST(left, opVar, vars, cfg);
  const rightCode = emitDispatchBST(right, opVar, vars, cfg);
  return `if ${opVar}<${pivot} then ${leftCode} else ${rightCode} end`;
}

/**
 * Splits a long armored string into randomized concatenated fragments so
 * simple regex scanners cannot spot a single giant literal.
 */
function emitArmoredLiteral(armored, heavy) {
  if (!heavy || armored.length < 256) {
    return `"${armored}"`;
  }
  const numChunks = Math.min(6, Math.max(3, Math.floor(armored.length / 600) + 2));
  const chunkLen = Math.ceil(armored.length / numChunks);
  const parts = [];
  for (let i = 0; i < armored.length; i += chunkLen) {
    parts.push(`"${armored.slice(i, i + chunkLen)}"`);
  }
  return `(${parts.join('..')})`;
}

export function emitAegisLua(compiled) {
  const { cfg, armoredPayload } = compiled;
  const heavy = cfg.tier === 'fortress';
  const pool = new NamePool(cfg.identifierStyle);

  // Outer runtime symbols (all per-build randomized!)
  const vSbyte = pool.next();
  const vSchar = pool.next();
  const vFloor = pool.next();
  const vBxor = pool.next();
  const vSelect = pool.next();
  const vUnpack = pool.next();
  const vPairs = pool.next();
  const vTonum = pool.next();
  const vType = pool.next();
  const vErr = pool.next();
  const vEnv = pool.next();
  const vRawget = pool.next();
  const vPack = pool.next();

  // Stream & decoding symbols
  const vAlpha = pool.next();
  const vPayload = pool.next();
  const vBin = pool.next();
  const vPos = pool.next();
  const vNextB = pool.next();
  const vU16 = pool.next();
  const vU24 = pool.next();
  const vF64 = pool.next();
  const vSblob = pool.next();
  const vStrCache = pool.next();
  const vResolveStr = pool.next();
  const vReadProto = pool.next();
  const vWm = pool.next();
  const vWrap = pool.next();
  const vRoot = pool.next();

  // VM closure inner locals
  const vmVars = {
    R: pool.next(),
    pc: pool.next(),
    dk: pool.next(),
    top: pool.next(),
    nextPc: pool.next(),
    nextDk: pool.next(),
    env: pool.next(),
    upvals: pool.next(),
    protos: pool.next(),
    uvBinds: pool.next(),
    ops: pool.next(),
    as: pool.next(),
    bs: pool.next(),
    cs: pool.next(),
    ds: pool.next(),
    ts: pool.next(),
    rks: pool.next(),
    openUpvals: pool.next(),
    closeUpvals: pool.next(),
    vcount: pool.next(),
    vargs: pool.next(),
    getK: pool.next(),
    bxor: vBxor,
    unpackFn: vUnpack,
    tonumberFn: vTonum,
    errorFn: vErr,
    packN: vPack,
    wrapProto: vWrap,
  };
  const vOp = pool.next();

  const lines = [];

  // 1. Wrapper IIFE capturing stdlib immediately (zero external mutations can hook internals)
  const vPcall = pool.next();
  lines.push(`--[[ Protected with AegisVM ]]`);
  lines.push(`return (function(...)`);
  lines.push(`local ${vSbyte}=string.byte;local ${vSchar}=string.char;local ${vFloor}=math.floor;local ${vSelect}=select;local ${vUnpack}=(table and table.unpack) or unpack;local ${vPairs}=pairs;local ${vTonum}=tonumber;local ${vType}=type;local ${vErr}=error;local ${vRawget}=rawget;local ${vPcall}=pcall`);
  lines.push(`local ${vEnv}=(${vType}(getfenv)=="function" and getfenv(1)) or _ENV or _G`);

  // Safe bxor using native Luau bit32.bxor with pure Lua 5.1 fallback
  lines.push(
    `local ${vBxor}=(bit32 and bit32.bxor) or function(x,y) local r,p=0,1 while x>0 or y>0 do local a,b=x%2,y%2 if a~=b then r=r+p end x=(x-a)/2 y=(y-b)/2 p=p*2 end return r end`
  );
  lines.push(`local function ${vPack}(...) return ${vSelect}("#",...),{...} end`);

  // 2. Self-integrity watermark + cryptographic anti-EnvLogger & anti-dumper key binding
  const dkAExpr = obfNum(cfg.dkStepA, heavy);
  const dkBExpr = obfNum(cfg.dkStepB, heavy);
  const dkCExpr = obfNum(cfg.dkStepC, heavy);
  const strAExpr = obfNum(cfg.strKeyA, heavy);
  const strBExpr = obfNum(cfg.strKeyB, heavy);
  const strCExpr = obfNum(cfg.strKeyC, heavy);
  const stAExpr = obfNum(cfg.streamA, heavy);
  const stBExpr = obfNum(cfg.streamB, heavy);

  lines.push(
    `local ${vWm}=${vBxor}((${dkAExpr}*7+${dkBExpr}*13+${dkCExpr}*31+${strAExpr}*17+${strBExpr}*23)%65536,${vBxor}(${stAExpr},${stBExpr})%65536)`
  );

  if (cfg.antiDumper) {
    // A) Cryptographic Roblox DataModel invariant binding:
    // On real Roblox (every mobile/PC executor), all 4 native DataModel checks pass
    // and contribute their 4 secret XOR shares to vWm -> exact dk0.
    // On wildcard proxy EnvLoggers (Luraph v15, 25ms, etc.), proxies fail these invariants
    // so dk0 silently desyncs BEFORE any user constant or HttpGet is ever touched!
    const ep = cfg.envProbes;
    const [s0, s1, s2, s3] = ep.shares;
    const sAll = s0 ^ s1 ^ s2 ^ s3;
    const vGm = pool.next();
    const hGame = emitHiddenStrExpr('game', vSchar, vBxor);
    const hProp = emitHiddenStrExpr(ep.prop, vSchar, vBxor);
    const hFfc = emitHiddenStrExpr('FindFirstChild', vSchar, vBxor);
    const hChild = emitHiddenStrExpr(ep.child, vSchar, vBxor);
    const hIsA = emitHiddenStrExpr('IsA', vSchar, vBxor);
    const hCls = emitHiddenStrExpr(ep.cls, vSchar, vBxor);
    const hDm = emitHiddenStrExpr('DataModel', vSchar, vBxor);

    lines.push(`do local ${vGm}=${vEnv}[${hGame}];if ${vGm}~=nil then`);
    lines.push(`local _o1=${vPcall}(function() return ${vGm}[${hProp}] end);if not _o1 then ${vWm}=${vBxor}(${vWm},${obfNum(s0, heavy)}) end`);
    lines.push(`local _o2,_r2=${vPcall}(function() return ${vGm}[${hFfc}](${vGm},${hChild}) end);if _o2 and _r2==nil then ${vWm}=${vBxor}(${vWm},${obfNum(s1, heavy)}) end`);
    lines.push(`local _o3,_r3=${vPcall}(function() return ${vGm}[${hIsA}](${vGm},${hCls}) end);if _o3 and _r3==false then ${vWm}=${vBxor}(${vWm},${obfNum(s2, heavy)}) end`);
    lines.push(`local _o4,_r4=${vPcall}(function() return ${vGm}[${hIsA}](${vGm},${hDm}) end);if _o4 and _r4==true then ${vWm}=${vBxor}(${vWm},${obfNum(s3, heavy)}) end`);
    lines.push(`else ${vWm}=${vBxor}(${vWm},${obfNum(sAll, heavy)}) end end`);

    // B) Explicit known open-source constant-dumper sentinel globals
    const sentinels = ['__25ms', 'HOOK_LOG', 'DEOB_TRACE', 'LURAPH_DUMP'];
    const checks = sentinels
      .map((s) => {
        const expr = emitHiddenStrExpr(s, vSchar, vBxor);
        return `(${vRawget}(${vEnv},${expr})~=nil or (${vType}(_G)=="table" and ${vRawget}(_G,${expr})~=nil))`;
      })
      .join(' or ');
    const poisonVal = crypto.randomInt(101, 64000);
    lines.push(`if ${checks} then ${vWm}=${vBxor}(${vWm},${poisonVal}) end`);
  }

  // 3. Custom Base91 + Rolling CBC Stream Cipher Decoder
  lines.push(`local ${vAlpha}="${cfg.alphabet}"`);
  lines.push(`local ${vPayload}=${emitArmoredLiteral(armoredPayload, heavy)}`);

  const vRev = pool.next();
  const vRawBin = pool.next();
  const vState = pool.next();
  const vPrev = pool.next();

  lines.push(`local ${vBin}={} local ${vPos}=1`);
  lines.push(`do`);
  lines.push(`local ${vRev}={} for i=1,91 do ${vRev}[${vSbyte}(${vAlpha},i)]=i-1 end`);
  lines.push(`local ${vRawBin}={} local ol=0 local v=-1 local b=0 local n=0 local pw=1`);
  lines.push(`for i=1,#${vPayload} do local d=${vRev}[${vSbyte}(${vPayload},i)] if d then if v<0 then v=d else v=v+d*91;b=b+v*pw;if (v%8192)>88 then n=n+13;pw=pw*8192 else n=n+14;pw=pw*16384 end while n>=8 do ol=ol+1;${vRawBin}[ol]=b%256;b=${vFloor}(b/256);n=n-8;pw=pw/256 end v=-1 end end end`);
  lines.push(`if v>=0 then ol=ol+1;${vRawBin}[ol]=(b+v*pw)%256 end`);
  lines.push(`local ${vState}=${obfNum(cfg.streamSeed, heavy)} local ${vPrev}=${obfNum(cfg.streamInitPrev, heavy)}`);
  lines.push(`for i=1,ol do local cb=${vRawBin}[i];local kb=${vBxor}(${vFloor}(${vState}/256)%256,${vPrev});${vBin}[i]=${vBxor}(cb,kb);${vState}=(${vState}*${stAExpr}+${stBExpr}+cb)%16777216;${vPrev}=cb end`);
  lines.push(`end`);

  // Binary readers
  lines.push(`local function ${vNextB}() local b=${vBin}[${vPos}];${vPos}=${vPos}+1;return b end`);
  lines.push(`local function ${vU16}() local a=${vNextB}();local b=${vNextB}();return a+b*256 end`);
  lines.push(`local function ${vU24}() local a=${vNextB}();local b=${vNextB}();local c=${vNextB}();return a+b*256+c*65536 end`);
  lines.push(
    `local function ${vF64}() local b1,b2,b3,b4,b5,b6,b7,b8=${vNextB}(),${vNextB}(),${vNextB}(),${vNextB}(),${vNextB}(),${vNextB}(),${vNextB}(),${vNextB}();local sg=b8>=128 and -1 or 1;local ex=(b8%128)*16+${vFloor}(b7/16);local fr=((((((b7%16)*256+b6)*256+b5)*256+b4)*256+b3)*256+b2)*256+b1;if ex==0 then if fr==0 then return sg*0 end return sg*(fr*(2^(-52)))*(2^(-1022)) elseif ex==2047 then if fr==0 then return sg*(1/0) end return 0/0 end return sg*(1+fr/4503599627370496)*(2^(ex-1023)) end`
  );

  // 4. Just-In-Time Fragmented String Shard Resolver (chunked string.char, ZERO table.concat!)
  lines.push(`local ${vSblob}={}`);
  if (!cfg.ephemeralStrings) {
    lines.push(`local ${vStrCache}={}`);
  }
  lines.push(`local function ${vResolveStr}(d)`);
  if (!cfg.ephemeralStrings) {
    lines.push(`local cv=${vStrCache}[d];if cv~=nil then return cv end`);
  }
  lines.push(`local sl=d[1];local fn=d[2];if fn==0 then return "" end`);
  lines.push(`local res="" local buf={} local bl=0`);
  lines.push(`for f=1,fn do local of=d[1+f*2];local ln=d[2+f*2];local ks=(sl*${strAExpr}+f*${strBExpr})%65536`);
  lines.push(`for j=1,ln do ks=(ks*${strAExpr}+${strBExpr}+j*${strCExpr})%65536;bl=bl+1;buf[bl]=${vBxor}(${vSblob}[of+j-1],${vFloor}(ks/16)%256);if bl==128 then res=res..${vSchar}(${vUnpack}(buf,1,128));bl=0 end end end`);
  lines.push(`if bl>0 then res=res..${vSchar}(${vUnpack}(buf,1,bl)) end`);
  if (!cfg.ephemeralStrings) {
    lines.push(`${vStrCache}[d]=res`);
  }
  lines.push(`return res end`);

  // 5. Prototype Deserializer
  const tNil = cfg.constTags.NIL;
  const tBF = cfg.constTags.BOOL_F;
  const tBT = cfg.constTags.BOOL_T;
  const tNum = cfg.constTags.NUM;
  const tStr = cfg.constTags.STR;

  lines.push(`local function ${vReadProto}()`);
  lines.push(`local pc0=${vNextB}();local uc0=${vNextB}();local ik0=${vU16}()`);
  lines.push(`local cl=${vU24}();local ck={};local cs_t={}`);
  lines.push(`for i=1,cl do local tg=${vNextB}();if tg==${tNil} then ck[i]=nil elseif tg==${tBF} then ck[i]=false elseif tg==${tBT} then ck[i]=true elseif tg==${tNum} then ck[i]=${vF64}() elseif tg==${tStr} then local sl=${vU16}();local nf=${vNextB}();local dd={sl,nf};for f=1,nf do dd[1+f*2]=${vU24}();dd[2+f*2]=${vU24}() end;ck[i]=dd;cs_t[i]=true end end`);
  lines.push(`local ubl=${vU16}();local ub={}`);
  lines.push(`for i=1,ubl do local cnt=${vNextB}();local ar={};for j=1,cnt do ar[j*2-1]=${vNextB}();ar[j*2]=${vU16}() end;ub[i]=ar end`);
  lines.push(`local il=${vU24}();local i_o={};local i_a={};local i_b={};local i_c={};local i_d={};local i_t={};local i_r={}`);
  lines.push(`for i=1,il do i_o[i]=${vU16}();i_a[i]=${vU16}();i_b[i]=${vU24}();i_c[i]=${vU24}();i_d[i]=${vU16}();i_t[i]=${vU24}();i_r[i]=${vNextB}() end`);
  lines.push(`local pl=${vU16}();local ch={};for i=1,pl do ch[i]=${vReadProto}() end`);
  lines.push(`return {pc0,uc0,ik0,ck,cs_t,ub,i_o,i_a,i_b,i_c,i_d,i_t,i_r,ch}`);
  lines.push(`end`);

  // 6. Section Unpacking (Control-Flow Flattened State Machine in fortress tier!)
  lines.push(`local ${vRoot}`);
  const readSblobStmt = `local sln=${vU24}();for i=1,sln do ${vSblob}[i]=${vNextB}() end`;
  const readRootStmt = `${vRoot}=${vReadProto}()`;

  if (heavy) {
    const [st0, st1, st2, stDone] = cfg.stateIds;
    const vSt = pool.next();
    const firstStmt = cfg.sectionOrder[0] === 'SBLOB' ? readSblobStmt : readRootStmt;
    const secondStmt = cfg.sectionOrder[1] === 'SBLOB' ? readSblobStmt : readRootStmt;
    lines.push(`local ${vSt}=${st0}`);
    lines.push(`while ${vSt}~=${stDone} do`);
    lines.push(`if ${vSt}==${st0} then ${firstStmt};${vSt}=${vBxor}(${vSt},${st0 ^ st1})`);
    lines.push(`elseif ${vSt}==${st1} then ${secondStmt};${vSt}=${vBxor}(${vSt},${st1 ^ st2})`);
    lines.push(`elseif ${vSt}==${st2} then ${vBin}=nil;${vSt}=${vBxor}(${vSt},${st2 ^ stDone}) end end`);
  } else {
    for (const sec of cfg.sectionOrder) {
      lines.push(sec === 'SBLOB' ? readSblobStmt : readRootStmt);
    }
    lines.push(`${vBin}=nil`);
  }

  // 7. Polymorphic Register VM Execution Engine (`wrapProto`)
  const pArg = pool.next();
  const cConst = pool.next();
  const cStrFlags = pool.next();

  lines.push(`local function ${vWrap}(${pArg},${vmVars.env},${vmVars.upvals})`);
  lines.push(`local pcnt=${pArg}[1];local ik=${pArg}[3];local ${cConst}=${pArg}[4];local ${cStrFlags}=${pArg}[5];local ${vmVars.uvBinds}=${pArg}[6];local ${vmVars.ops}=${pArg}[7];local ${vmVars.as}=${pArg}[8];local ${vmVars.bs}=${pArg}[9];local ${vmVars.cs}=${pArg}[10];local ${vmVars.ds}=${pArg}[11];local ${vmVars.ts}=${pArg}[12];local ${vmVars.rks}=${pArg}[13];local ${vmVars.protos}=${pArg}[14]`);
  lines.push(`local function ${vmVars.getK}(ix) if ${cStrFlags}[ix] then return ${vResolveStr}(${cConst}[ix]) end return ${cConst}[ix] end`);
  lines.push(`return function(...)`);
  lines.push(`local ac=${vSelect}("#",...);local ag={...};local ${vmVars.R}={};for i=1,pcnt do ${vmVars.R}[i-1]=ag[i] end`);
  lines.push(`local ${vmVars.vcount}=ac>pcnt and (ac-pcnt) or 0;local ${vmVars.vargs}={};for i=1,${vmVars.vcount} do ${vmVars.vargs}[i]=ag[pcnt+i] end`);
  lines.push(`local ${vmVars.openUpvals}={}`);
  lines.push(`local function ${vmVars.closeUpvals}(ms) for sl,uv in ${vPairs}(${vmVars.openUpvals}) do if sl>=ms then uv[3]=uv[1][uv[2]];uv[1]=uv;uv[2]=3;${vmVars.openUpvals}[sl]=nil end end end`);
  lines.push(`local ${vmVars.pc}=1;local ${vmVars.dk}=${vBxor}(ik,${vWm});local ${vmVars.top}=-1`);
  lines.push(`while true do`);
  lines.push(`local ${vOp}=${vBxor}(${vmVars.ops}[${vmVars.pc}],${vmVars.dk})`);
  lines.push(`local ${vmVars.nextPc}=${vmVars.pc}+1`);
  lines.push(`local ${vmVars.nextDk}=(${vmVars.dk}*${dkAExpr}+${dkBExpr}+${vmVars.pc}*${dkCExpr})%65536`);

  // Balanced BST Opcode Dispatch
  const bstCode = emitDispatchBST(cfg.allHandlers, vOp, vmVars, cfg);
  lines.push(bstCode);

  lines.push(`${vmVars.pc}=${vmVars.nextPc};${vmVars.dk}=${vmVars.nextDk}`);
  lines.push(`end`);
  lines.push(`end`);
  lines.push(`end`);

  // 8. Boot root prototype with forwarded varargs
  lines.push(`return ${vWrap}(${vRoot},${vEnv},{})(...)`);
  lines.push(`end)(...)`);

  // Safe compaction: lines are already pre-minified, so joining with a single space
  // produces a dense 1-line runtime without ever touching Base91 string literals.
  const banner = lines[0];
  const body = lines.slice(1).join(' ');

  return `${banner}\n${body}`;
}
