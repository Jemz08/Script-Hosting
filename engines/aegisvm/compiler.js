/**
 * AegisVM Core Compiler & Hardening Pipeline.
 *
 * Transforms disassembled Lua 5.1 prototypes into AegisVM's proprietary
 * polymorphic instruction set with:
 *   1. Conditional-branch fusion & pseudo-instruction detachment (non-Lua-5.1 ISA)
 *   2. Per-build CSPRNG sparse 16-bit opcode layout + opcode cloning + decoy handlers
 *   3. Per-basic-block & per-PC rolling dispatch key (`dk`) with static CFG proof
 *   4. Live state-tied junk operations (STATE_MIX) & unreachable decoy blocks
 *   5. Fragmented encrypted string shard pool (JIT decryption, zero plaintext pool)
 *   6. Multi-layer rolling CBC stream cipher + per-build shuffled Base91 armor
 *   7. Self-integrity watermark folded directly into initial rolling key `dk0`
 */

import crypto from 'node:crypto';

// 91 safe printable ASCII characters (ASCII 33..126 excluding ", ', \)
const BASE91_CHARS = (() => {
  const arr = [];
  for (let c = 33; c <= 126; c++) {
    if (c === 34 || c === 39 || c === 92) continue;
    arr.push(String.fromCharCode(c));
  }
  return arr; // length === 91
})();

const HONEYPOT_STRINGS = [
  'https://api.internal.local/v4/license',
  'HttpService',
  'ReplicatedStorage',
  '__AEGIS_GUARD_TOKEN__',
  'Workspace',
  'RunService',
  'UserInputService',
  'CoreGui',
  'GetService',
  'FireServer',
  'InvokeServer',
  'LocalPlayer',
  'CharacterAdded',
  'HumanoidRootPart',
];

const HOT_CLONE_OPS = new Set([
  'MOVE',
  'LOADK',
  'GETGLOBAL',
  'GETTABLE',
  'SETTABLE',
  'SELF',
  'CALL',
  'JMP',
  'BR_EQ',
  'BR_TEST',
  'ADD',
  'SUB',
  'RETURN',
]);

export const ALL_CANONICAL_OPS = [
  'MOVE',
  'LOADK',
  'LOADBOOL',
  'LOADBOOL_JMP',
  'LOADNIL',
  'GETUPVAL',
  'GETGLOBAL',
  'GETTABLE',
  'SETGLOBAL',
  'SETUPVAL',
  'SETTABLE',
  'NEWTABLE',
  'SELF',
  'ADD',
  'SUB',
  'MUL',
  'DIV',
  'MOD',
  'POW',
  'UNM',
  'NOT',
  'LEN',
  'CONCAT',
  'JMP',
  'BR_EQ',
  'BR_LT',
  'BR_LE',
  'BR_TEST',
  'BR_TESTSET',
  'CALL',
  'TAILCALL',
  'RETURN',
  'FORLOOP',
  'FORPREP',
  'TFORLOOP',
  'SETLIST',
  'CLOSE',
  'CLOSURE',
  'VARARG',
  'REKEY',
  'STATE_MIX',
];

function randU16() {
  return crypto.randomBytes(2).readUInt16LE(0);
}

function randInt(min, maxInclusive) {
  return crypto.randomInt(min, maxInclusive + 1);
}

function shuffleInPlace(arr) {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    const tmp = arr[i];
    arr[i] = arr[j];
    arr[j] = tmp;
  }
  return arr;
}

// ============================================================================
// 1. Per-Build Cryptographic Configuration
// ============================================================================
export function createBuildConfig(options = {}) {
  const tier = ['standard', 'maximum', 'fortress'].includes(options.tier)
    ? options.tier
    : 'fortress';
  const antiDumper = options.antiDumper !== false;
  const ephemeralStrings = options.ephemeralStrings !== false;
  const identifierStyle =
    options.identifierStyle === 'compact' ? 'compact' : 'confusable';

  // Per-build shuffled Base91 alphabet
  const alphabet = shuffleInPlace([...BASE91_CHARS]).join('');

  // Outer CBC rolling stream cipher parameters (exact in IEEE-754 double: S < 2^24, A < 2^21)
  const streamSeed = randInt(0x100001, 0xfeffff);
  const streamA = (randInt(0x20001, 0x1effff) & ~3) | 1; // A % 4 == 1
  const streamB = randInt(0x10001, 0xfeffff) | 1;
  const streamInitPrev = randInt(17, 241);

  // Rolling dispatch key `dk` parameters (16-bit exact)
  const dkStepA = (randInt(257, 65000) & ~3) | 1;
  const dkStepB = randInt(17, 65000) | 1;
  const dkStepC = randInt(13, 4093) | 1;
  const mixMul = randInt(19, 1021) | 1;

  // String shard cipher parameters (16-bit / 24-bit exact)
  const strKeyA = (randInt(131, 4093) & ~3) | 1;
  const strKeyB = randInt(29, 65000) | 1;
  const strKeyC = randInt(7, 251) | 1;

  // Constant type tags (randomized per build)
  const tagPool = shuffleInPlace([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
  const constTags = {
    NIL: tagPool[0],
    BOOL_F: tagPool[1],
    BOOL_T: tagPool[2],
    NUM: tagPool[3],
    STR: tagPool[4],
  };

  // Randomized section order for bytecode container (strings blob vs proto tree)
  const sectionOrder = shuffleInPlace(['SBLOB', 'PROTOS']);

  // Cryptographic Anti-EnvLogger probe key shares (folded directly into initial dk0!).
  // On real Roblox DataModel, all 4 native C++ invariants hold -> exact wmExpected.
  // On wildcard proxy EnvLoggers (Luraph v15, 25ms, etc.), probes receive fake proxies ->
  // dk0 silently desyncs so zero strings/URLs/HttpGet calls are ever decrypted or leaked.
  const randProbeName = () =>
    `_${crypto.randomBytes(6).toString('hex')}`;
  const envProbes = {
    prop: randProbeName(),
    child: randProbeName(),
    cls: randProbeName(),
    shares: [randInt(257, 65000), randInt(257, 65000), randInt(257, 65000), randInt(257, 65000)],
  };
  const envShareXor = antiDumper
    ? envProbes.shares[0] ^ envProbes.shares[1] ^ envProbes.shares[2] ^ envProbes.shares[3]
    : 0;

  // Integrity watermark computed deterministically from key constants + env probe shares
  const wmSeed =
    (((dkStepA * 7 + dkStepB * 13 + dkStepC * 31 + strKeyA * 17 + strKeyB * 23) %
      65536) ^
      ((streamA ^ streamB) & 0xffff) ^
      envShareXor) &
    0xffff;

  // Build polymorphic opcode table (unique sparse 16-bit opcode IDs)
  const usedIds = new Set([0, 65535]);
  const allocOpId = () => {
    while (true) {
      const id = randInt(16, 65510);
      if (!usedIds.has(id)) {
        usedIds.add(id);
        return id;
      }
    }
  };

  const cloneCountForHot = tier === 'fortress' ? 3 : tier === 'maximum' ? 2 : 1;
  const decoyCount = tier === 'fortress' ? 14 : tier === 'maximum' ? 8 : 0;

  // Each opcode variant has its own operand encoding transform!
  const makeTransform = () => ({
    mode: randInt(0, 3), // 4 distinct reversible algebraic/XOR formulas
    k1: randInt(3, 251) | 1,
    k2: randInt(11, 65000),
    k3: randInt(5, 509) | 1,
    k4: randInt(17, 65000),
  });

  const opVariantsByCanonical = new Map();
  const allHandlers = []; // { id, canonical, isDecoy, decoyKind, tx }

  for (const canonical of ALL_CANONICAL_OPS) {
    const count = HOT_CLONE_OPS.has(canonical) ? cloneCountForHot : 1;
    const list = [];
    for (let i = 0; i < count; i++) {
      const entry = {
        id: allocOpId(),
        canonical,
        isDecoy: false,
        tx: makeTransform(),
      };
      list.push(entry);
      allHandlers.push(entry);
    }
    opVariantsByCanonical.set(canonical, list);
  }

  for (let i = 0; i < decoyCount; i++) {
    allHandlers.push({
      id: allocOpId(),
      canonical: `DECOY_${i}`,
      isDecoy: true,
      decoyKind: i % 6,
      tx: makeTransform(),
    });
  }

  allHandlers.sort((a, b) => a.id - b.id);

  // Flattened deserializer state IDs (for fortress tier)
  const stateIds = [];
  const usedStates = new Set();
  while (stateIds.length < 7) {
    const s = randInt(100, 64000);
    if (!usedStates.has(s)) {
      usedStates.add(s);
      stateIds.push(s);
    }
  }

  return {
    tier,
    antiDumper,
    ephemeralStrings,
    identifierStyle,
    alphabet,
    streamSeed,
    streamA,
    streamB,
    streamInitPrev,
    dkStepA,
    dkStepB,
    dkStepC,
    mixMul,
    strKeyA,
    strKeyB,
    strKeyC,
    constTags,
    sectionOrder,
    envProbes,
    wmExpected: wmSeed & 0xffff,
    opVariantsByCanonical,
    allHandlers,
    stateIds,
  };
}

// Rolling key transitions (exact in JS & Lua doubles)
export function stepKey(cfg, dk, pc1) {
  return (dk * cfg.dkStepA + cfg.dkStepB + pc1 * cfg.dkStepC) % 65536;
}

export function stepMix(cfg, dk, pc1, k1, k2) {
  const base = stepKey(cfg, dk, pc1);
  const mix = (k1 * cfg.mixMul + k2) % 65536;
  return (base ^ mix) & 0xffff;
}

// ============================================================================
// 2. Operand Encoding (Invertible Per-Clone Transforms)
// ============================================================================
// Encodes an unsigned integer `val` in [0, mod-1] given live (dk, pc1) and transform `tx`.
function encodeVal(val, dk, pc1, mod, k1, k2, mode) {
  const v = ((val % mod) + mod) % mod;
  const mask1 = (dk * k1 + pc1 * k2) % mod;
  const mask2 = (dk * k1 + k2) % mod;
  const mask3 = (dk + pc1 * k1) % mod;

  if (mode === 0) {
    // decode: bxor(raw, (dk*k1 + pc1*k2) % mod)
    return (v ^ mask1) >>> 0;
  }
  if (mode === 1) {
    // decode: (raw - (dk*k1 + k2)) % mod
    return (v + mask2) % mod;
  }
  if (mode === 2) {
    // decode: (bxor(raw, (dk + pc1*k1) % mod) - k2) % mod
    return (((v + k2) % mod) ^ mask3) >>> 0;
  }
  // mode === 3:
  // decode: bxor((raw - pc1*k1 - k2) % mod, dk)
  return (((v ^ dk) + pc1 * k1 + k2) % mod) >>> 0;
}

// ============================================================================
// 3. Lua 5.1 -> AegisVM Symbolic IR Lowering + Hardening Passes
// ============================================================================
function resolveJmpChain(code, startIdx) {
  let idx = startIdx;
  const visited = new Set();
  while (idx >= 0 && idx < code.length && code[idx].op === 'JMP') {
    if (visited.has(idx)) break;
    visited.add(idx);
    idx = idx + 1 + code[idx].b;
  }
  return idx;
}

function splitRK(val) {
  if (val >= 256) {
    return { isConst: true, index: val - 256 + 1 }; // 1-based const index
  }
  return { isConst: false, index: val }; // 0-based register
}

function lowerProtoToIR(luaProto, cfg, shardPool) {
  const code = luaProto.code;
  const n = code.length;

  // Step A: Identify pseudo-instructions (CLOSURE upvalue binds & SETLIST batch words)
  const isPseudo = new Uint8Array(n);
  const closureBindsByPc = new Map();
  const setlistBatchByPc = new Map();

  for (let i = 0; i < n; i++) {
    if (isPseudo[i]) continue;
    const ins = code[i];
    if (ins.op === 'CLOSURE') {
      const child = luaProto.protos[ins.b];
      const nuvs = child ? child.upvalueCount : 0;
      const binds = [];
      for (let k = 1; k <= nuvs; k++) {
        const pIdx = i + k;
        isPseudo[pIdx] = 1;
        const pIns = code[pIdx];
        if (pIns.op === 'MOVE') {
          binds.push(0, pIns.b); // local stack slot (0-based)
        } else if (pIns.op === 'GETUPVAL') {
          binds.push(1, pIns.b + 1); // parent upvalue (1-based)
        } else {
          throw new Error(`Unexpected CLOSURE pseudo-op ${pIns.op} at pc ${pIdx}`);
        }
      }
      closureBindsByPc.set(i, binds);
    } else if (ins.op === 'SETLIST' && ins.c === 0) {
      const nextWord = code[i + 1];
      isPseudo[i + 1] = 1;
      setlistBatchByPc.set(i, nextWord.raw >>> 0);
    }
  }

  // Step B: Create symbolic labels for every original Lua 5.1 instruction index
  const labels = Array.from({ length: n + 1 }, (_, i) => ({ id: i, pc: -1 }));
  const uvBindsTable = []; // array of flat bind arrays (1-based indexed in VM)

  const ir = [];
  let i = 0;
  while (i < n) {
    if (isPseudo[i]) {
      i++;
      continue;
    }
    const ins = code[i];
    const label = labels[i];

    const push = (node) => {
      node.labels = node.labels || [];
      if (label && !node._attachedOrig) {
        node.labels.push(label);
        node._attachedOrig = true;
      }
      ir.push(node);
    };

    const op = ins.op;

    if (op === 'MOVE' || op === 'LOADNIL' || op === 'UNM' || op === 'NOT' || op === 'LEN') {
      push({ op, a: ins.a, b: ins.b, c: 0, d: 0, rk: 0 });
      i++;
    } else if (op === 'LOADK' || op === 'GETGLOBAL' || op === 'SETGLOBAL') {
      push({ op, a: ins.a, b: ins.b + 1, c: 0, d: 0, rk: 0 });
      i++;
    } else if (op === 'LOADBOOL') {
      if (ins.c !== 0) {
        const targetOrig = resolveJmpChain(code, i + 2);
        push({
          op: 'LOADBOOL_JMP',
          a: ins.a,
          b: ins.b ? 1 : 0,
          c: 0,
          d: 0,
          rk: 0,
          targetLabel: labels[targetOrig],
          isUncondBranch: true,
        });
      } else {
        push({ op: 'LOADBOOL', a: ins.a, b: ins.b ? 1 : 0, c: 0, d: 0, rk: 0 });
      }
      i++;
    } else if (op === 'GETUPVAL' || op === 'SETUPVAL') {
      push({ op, a: ins.a, b: ins.b + 1, c: 0, d: 0, rk: 0 });
      i++;
    } else if (op === 'GETTABLE' || op === 'SELF') {
      const rc = splitRK(ins.c);
      push({
        op,
        a: ins.a,
        b: ins.b,
        c: rc.index,
        d: 0,
        rk: rc.isConst ? 2 : 0,
      });
      i++;
    } else if (
      op === 'SETTABLE' ||
      op === 'ADD' ||
      op === 'SUB' ||
      op === 'MUL' ||
      op === 'DIV' ||
      op === 'MOD' ||
      op === 'POW'
    ) {
      const rb = splitRK(ins.b);
      const rc = splitRK(ins.c);
      push({
        op,
        a: ins.a,
        b: rb.index,
        c: rc.index,
        d: 0,
        rk: (rb.isConst ? 1 : 0) | (rc.isConst ? 2 : 0),
      });
      i++;
    } else if (op === 'NEWTABLE') {
      push({ op: 'NEWTABLE', a: ins.a, b: 0, c: 0, d: 0, rk: 0 });
      i++;
    } else if (op === 'CONCAT' || op === 'CALL' || op === 'TAILCALL' || op === 'RETURN' || op === 'VARARG') {
      push({
        op,
        a: ins.a,
        b: ins.b,
        c: ins.c,
        d: 0,
        rk: 0,
        isTerminator: op === 'RETURN' || op === 'TAILCALL',
      });
      i++;
    } else if (op === 'CLOSE') {
      push({ op: 'CLOSE', a: ins.a, b: 0, c: 0, d: 0, rk: 0 });
      i++;
    } else if (op === 'SETLIST') {
      const batch = ins.c === 0 ? setlistBatchByPc.get(i) : ins.c;
      push({ op: 'SETLIST', a: ins.a, b: ins.b, c: batch, d: 0, rk: 0 });
      i++;
    } else if (op === 'CLOSURE') {
      const binds = closureBindsByPc.get(i) || [];
      let bindIdx = 0;
      if (binds.length > 0) {
        uvBindsTable.push(binds);
        bindIdx = uvBindsTable.length; // 1-based
      }
      push({ op: 'CLOSURE', a: ins.a, b: ins.b + 1, c: bindIdx, d: 0, rk: 0 });
      i++;
    } else if (op === 'JMP') {
      const targetOrig = resolveJmpChain(code, i + 1 + ins.b);
      push({
        op: 'JMP',
        a: 0,
        b: 0,
        c: 0,
        d: 0,
        rk: 0,
        targetLabel: labels[targetOrig],
        isUncondBranch: true,
      });
      i++;
    } else if (op === 'FORPREP') {
      const targetOrig = resolveJmpChain(code, i + 1 + ins.b);
      push({
        op: 'FORPREP',
        a: ins.a,
        b: 0,
        c: 0,
        d: 0,
        rk: 0,
        targetLabel: labels[targetOrig],
        isUncondBranch: true,
      });
      i++;
    } else if (op === 'FORLOOP') {
      const targetOrig = resolveJmpChain(code, i + 1 + ins.b);
      push({
        op: 'FORLOOP',
        a: ins.a,
        b: 0,
        c: 0,
        d: 0,
        rk: 0,
        targetLabel: labels[targetOrig],
        isCondBranch: true,
      });
      i++;
    } else if (op === 'EQ' || op === 'LT' || op === 'LE') {
      const nextIns = code[i + 1];
      if (!nextIns || nextIns.op !== 'JMP') {
        throw new Error(`Expected JMP after ${op} at pc ${i}`);
      }
      const targetOrig = resolveJmpChain(code, i + 2 + nextIns.b);
      const rb = splitRK(ins.b);
      const rc = splitRK(ins.c);
      push({
        op: `BR_${op}`,
        a: ins.a ? 1 : 0,
        b: rb.index,
        c: rc.index,
        d: 0,
        rk: (rb.isConst ? 1 : 0) | (rc.isConst ? 2 : 0),
        targetLabel: labels[targetOrig],
        isCondBranch: true,
      });
      i += 2; // consumed paired JMP
    } else if (op === 'TEST') {
      const nextIns = code[i + 1];
      if (!nextIns || nextIns.op !== 'JMP') {
        throw new Error(`Expected JMP after TEST at pc ${i}`);
      }
      const targetOrig = resolveJmpChain(code, i + 2 + nextIns.b);
      push({
        op: 'BR_TEST',
        a: ins.a,
        b: 0,
        c: ins.c ? 1 : 0,
        d: 0,
        rk: 0,
        targetLabel: labels[targetOrig],
        isCondBranch: true,
      });
      i += 2;
    } else if (op === 'TESTSET') {
      const nextIns = code[i + 1];
      if (!nextIns || nextIns.op !== 'JMP') {
        throw new Error(`Expected JMP after TESTSET at pc ${i}`);
      }
      const targetOrig = resolveJmpChain(code, i + 2 + nextIns.b);
      push({
        op: 'BR_TESTSET',
        a: ins.a,
        b: ins.b,
        c: ins.c ? 1 : 0,
        d: 0,
        rk: 0,
        targetLabel: labels[targetOrig],
        isCondBranch: true,
      });
      i += 2;
    } else if (op === 'TFORLOOP') {
      const nextIns = code[i + 1];
      if (!nextIns || nextIns.op !== 'JMP') {
        throw new Error(`Expected JMP after TFORLOOP at pc ${i}`);
      }
      const targetOrig = resolveJmpChain(code, i + 2 + nextIns.b);
      push({
        op: 'TFORLOOP',
        a: ins.a,
        b: 0,
        c: ins.c,
        d: 0,
        rk: 0,
        targetLabel: labels[targetOrig],
        isCondBranch: true,
      });
      i += 2;
    } else {
      throw new Error(`Unsupported Lua 5.1 opcode ${op} at pc ${i}`);
    }
  }

  // Step C: Compile constants (plus honeypot decoy constants in fortress tier)
  const constants = luaProto.constants.map((c) => {
    if (c.type === 'NIL') return { type: 'NIL' };
    if (c.type === 'BOOL') return { type: 'BOOL', value: c.value };
    if (c.type === 'NUM') return { type: 'NUM', value: c.value };
    if (c.type === 'STR') {
      const desc = shardPool.addString(c.value);
      return { type: 'STR', desc };
    }
    throw new Error(`Unknown constant type ${c.type}`);
  });

  const decoyConstIndices = [];
  if (cfg.tier === 'fortress' && constants.length < 4000) {
    const decoyStrCount = randInt(2, 4);
    for (let k = 0; k < decoyStrCount; k++) {
      const fake = HONEYPOT_STRINGS[randInt(0, HONEYPOT_STRINGS.length - 1)];
      const desc = shardPool.addString(Buffer.from(fake, 'utf8'));
      constants.push({ type: 'STR', desc });
      decoyConstIndices.push(constants.length); // 1-based
    }
  }

  // Step D: Inject live state-tied junk ops (STATE_MIX) & unreachable decoy blocks
  // Scratch registers sit strictly above maxStackSize + 4 so they NEVER collide with user registers.
  const scratchBase = Math.max(luaProto.maxStackSize + 4, 24);
  const hardenedIr = [];

  for (let idx = 0; idx < ir.length; idx++) {
    const node = ir[idx];
    hardenedIr.push(node);

    // Inject live STATE_MIX inside straight-line sequences (maximum / fortress)
    // CRITICAL: NEVER insert STATE_MIX right between a multi-return/vararg producer
    // (CALL/VARARG with top write) and its consumer! Actually STATE_MIX doesn't touch `top`
    // or any real register `0..maxStackSize`, so it is 100% transparent to `top` AND registers!
    if (
      cfg.tier !== 'standard' &&
      !node.isUncondBranch &&
      !node.isCondBranch &&
      !node.isTerminator &&
      idx + 1 < ir.length &&
      (!ir[idx + 1].labels || ir[idx + 1].labels.length === 0)
    ) {
      const prob = cfg.tier === 'fortress' ? 28 : 14;
      if (randInt(1, 100) <= prob) {
        hardenedIr.push({
          op: 'STATE_MIX',
          a: scratchBase + randInt(0, 3),
          b: randInt(17, 65000),
          c: randInt(17, 65000),
          d: 0,
          rk: 0,
          labels: [],
        });
      }
    }

    // After unconditional RETURN / JMP, optionally place an unreachable decoy block
    if (
      cfg.tier === 'fortress' &&
      (node.isTerminator || node.isUncondBranch) &&
      decoyConstIndices.length > 0 &&
      randInt(1, 100) <= 35
    ) {
      const fakeK = decoyConstIndices[randInt(0, decoyConstIndices.length - 1)];
      hardenedIr.push({
        op: 'LOADK',
        a: scratchBase + randInt(0, 2),
        b: fakeK,
        c: 0,
        d: 0,
        rk: 0,
        labels: [],
        isDeadDecoy: true,
      });
      hardenedIr.push({
        op: 'GETGLOBAL',
        a: scratchBase + 3,
        b: fakeK,
        c: 0,
        d: 0,
        rk: 0,
        labels: [],
        isDeadDecoy: true,
      });
    }
  }

  // Step E: Identify actual jump targets (merge leaders) and insert REKEY nodes before
  // any merge leader that has a fall-through predecessor!
  const targetedLabels = new Set();
  for (const node of hardenedIr) {
    if (node.targetLabel) targetedLabels.add(node.targetLabel);
  }

  const finalIr = [];
  for (let idx = 0; idx < hardenedIr.length; idx++) {
    const node = hardenedIr[idx];
    const isTargeted = (node.labels || []).some((lbl) => targetedLabels.has(lbl));

    if (idx > 0 && isTargeted) {
      const prev = hardenedIr[idx - 1];
      const prevFallsThrough = !prev.isUncondBranch && !prev.isTerminator;
      if (prevFallsThrough) {
        // Insert a REKEY bridge that ONLY the fall-through hits (labels stay on `node`!)
        finalIr.push({
          op: 'REKEY',
          a: 0,
          b: 0,
          c: 0,
          d: 0,
          rk: 0,
          labels: [],
          isRekeyBridge: true,
        });
      }
    }
    finalIr.push(node);
  }

  // Step F: Resolve symbolic labels -> 1-based PCs
  for (let idx = 0; idx < finalIr.length; idx++) {
    const pc1 = idx + 1;
    finalIr[idx].pc1 = pc1;
    for (const lbl of finalIr[idx].labels || []) {
      lbl.pc = pc1;
    }
  }

  for (const node of finalIr) {
    if (node.targetLabel) {
      if (node.targetLabel.pc < 1 || node.targetLabel.pc > finalIr.length) {
        throw new Error(`Unresolved branch target label ${node.targetLabel.id}`);
      }
      node.targetPc1 = node.targetLabel.pc;
    }
  }

  // Step G: Assign Rolling Entry Keys `K_in[pc1]` across the entire CFG
  const totalInsts = finalIr.length;
  const kIn = new Array(totalInsts + 1).fill(-1);

  // Assign random 16-bit entry key to PC 1 and every jump target leader
  kIn[1] = randU16();
  for (const node of finalIr) {
    if (node.targetPc1 && kIn[node.targetPc1] === -1) {
      kIn[node.targetPc1] = randU16();
    }
  }

  // Propagate deterministically along non-leader linear fall-throughs
  for (let idx = 0; idx < totalInsts; idx++) {
    const pc1 = idx + 1;
    const node = finalIr[idx];
    if (kIn[pc1] === -1) {
      // Unreachable code (e.g. decoy block) — assign random key
      kIn[pc1] = randU16();
    }
    if (idx + 1 < totalInsts) {
      const nextPc1 = pc1 + 1;
      const fallsThrough = !node.isUncondBranch && !node.isTerminator;
      if (fallsThrough && kIn[nextPc1] === -1) {
        if (node.op === 'STATE_MIX') {
          kIn[nextPc1] = stepMix(cfg, kIn[pc1], pc1, node.b, node.c);
        } else if (node.op === 'REKEY') {
          kIn[nextPc1] = randU16();
        } else {
          kIn[nextPc1] = stepKey(cfg, kIn[pc1], pc1);
        }
      }
    }
  }

  // Compute exact `delta` for every REKEY and branch instruction
  for (let idx = 0; idx < totalInsts; idx++) {
    const pc1 = idx + 1;
    const node = finalIr[idx];
    if (node.op === 'REKEY') {
      const nextPc1 = pc1 + 1;
      node.d = (kIn[pc1] ^ kIn[nextPc1]) & 0xffff;
    } else if (node.targetPc1) {
      const targetKey = kIn[node.targetPc1];
      node.d = (kIn[pc1] ^ targetKey) & 0xffff;
      // Store targetPc1 into the appropriate operand field
      if (node.op === 'JMP' || node.op === 'FORPREP' || node.op === 'FORLOOP') {
        node.b = node.targetPc1;
      } else if (
        node.op === 'LOADBOOL_JMP' ||
        node.op === 'BR_TEST' ||
        node.op === 'TFORLOOP'
      ) {
        node.b = node.op === 'LOADBOOL_JMP' ? node.b : node.targetPc1;
        if (node.op === 'LOADBOOL_JMP') {
          node.c = node.targetPc1;
        }
      } else {
        // BR_EQ, BR_LT, BR_LE, BR_TESTSET already use a, b, c!
        // Pack (targetPc1, delta) via dedicated `t` field in `d` or 5th stream!
        node.t = node.targetPc1;
      }
    }
  }

  // Step H: Static CFG Rolling-Key Consistency Proof (BFS from PC 1)
  verifyRollingKeys(finalIr, kIn, cfg);

  // Step I: Encode every instruction with a randomly chosen polymorphic clone & operand cipher!
  const encodedInsts = finalIr.map((node) => {
    const pc1 = node.pc1;
    const dk = kIn[pc1];
    const variants = cfg.opVariantsByCanonical.get(node.op);
    if (!variants || variants.length === 0) {
      throw new Error(`No opcode variant registered for ${node.op}`);
    }
    const chosen = variants[randInt(0, variants.length - 1)];
    const tx = chosen.tx;

    const rawOp = (chosen.id ^ dk) & 0xffff;
    const rawA = encodeVal(node.a, dk, pc1, 65536, tx.k1, tx.k2, tx.mode);
    const rawB = encodeVal(node.b, dk, pc1, 16777216, tx.k3, tx.k4, (tx.mode + 1) % 4);
    const rawC = encodeVal(node.c, dk, pc1, 16777216, tx.k1, tx.k4, (tx.mode + 2) % 4);
    const rawD = encodeVal(node.d, dk, pc1, 65536, tx.k3, tx.k2, (tx.mode + 3) % 4);
    const rawT = encodeVal(node.t || 0, dk, pc1, 16777216, tx.k1, tx.k3, tx.mode);
    const rawRk = ((node.rk || 0) ^ (dk & 0x3) ^ (pc1 & 0x3)) & 0x3;

    return { rawOp, rawA, rawB, rawC, rawD, rawT, rawRk };
  });

  // Recurse for child prototypes
  const childProtos = luaProto.protos.map((cp) =>
    lowerProtoToIR(cp, cfg, shardPool)
  );

  return {
    paramCount: luaProto.parameterCount,
    upvalueCount: luaProto.upvalueCount,
    initKeyEncoded: (kIn[1] ^ cfg.wmExpected) & 0xffff,
    constants,
    uvBindsTable,
    encodedInsts,
    childProtos,
  };
}

function verifyRollingKeys(ir, kIn, cfg) {
  const n = ir.length;
  if (n === 0) return;

  const seen = new Map();
  const queue = [{ pc1: 1, dk: kIn[1] }];
  seen.set(1, kIn[1]);

  const visit = (nextPc1, nextDk, fromPc1, edgeKind) => {
    if (nextPc1 < 1 || nextPc1 > n) {
      throw new Error(`CFG edge out of bounds: ${fromPc1} -> ${nextPc1} (${edgeKind})`);
    }
    if (nextDk !== kIn[nextPc1]) {
      throw new Error(
        `Rolling-key mismatch on ${edgeKind} ${fromPc1} -> ${nextPc1}: got ${nextDk}, expected ${kIn[nextPc1]}`
      );
    }
    if (!seen.has(nextPc1)) {
      seen.set(nextPc1, nextDk);
      queue.push({ pc1: nextPc1, dk: nextDk });
    }
  };

  while (queue.length > 0) {
    const { pc1, dk } = queue.shift();
    const node = ir[pc1 - 1];

    if (node.isTerminator) continue;

    if (node.op === 'REKEY') {
      visit(pc1 + 1, (dk ^ node.d) & 0xffff, pc1, 'REKEY');
    } else if (node.op === 'STATE_MIX') {
      visit(pc1 + 1, stepMix(cfg, dk, pc1, node.b, node.c), pc1, 'STATE_MIX');
    } else if (node.isUncondBranch) {
      visit(node.targetPc1, (dk ^ node.d) & 0xffff, pc1, node.op);
    } else if (node.isCondBranch) {
      visit(node.targetPc1, (dk ^ node.d) & 0xffff, pc1, `${node.op}:taken`);
      visit(pc1 + 1, stepKey(cfg, dk, pc1), pc1, `${node.op}:fall`);
    } else {
      visit(pc1 + 1, stepKey(cfg, dk, pc1), pc1, `${node.op}:next`);
    }
  }
}

// ============================================================================
// 4. Fragmented Encrypted String Shard Pool
// ============================================================================
class ShardPool {
  constructor(cfg) {
    this.cfg = cfg;
    this.shards = []; // { id, encBytes }
    this.dedup = new Map();
  }

  addString(rawBytes) {
    const bytes = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
    const hexKey = Buffer.from(bytes).toString('hex');
    if (this.dedup.has(hexKey)) {
      return this.dedup.get(hexKey);
    }

    const salt = randU16();
    const len = bytes.length;
    const fragMeta = [];

    if (len === 0) {
      const desc = { salt, frags: [] };
      this.dedup.set(hexKey, desc);
      return desc;
    }

    // Split into 2..4 fragments (fortress/maximum) or 1..2 (standard)
    let numFrags = 1;
    if (len >= 6) {
      numFrags =
        this.cfg.tier === 'fortress'
          ? Math.min(4, randInt(2, 4))
          : this.cfg.tier === 'maximum'
            ? Math.min(3, randInt(2, 3))
            : 2;
    } else if (len >= 2 && this.cfg.tier === 'fortress') {
      numFrags = 2;
    }

    let offset = 0;
    for (let f = 0; f < numFrags; f++) {
      const remaining = len - offset;
      const fragsLeft = numFrags - f;
      const take =
        f === numFrags - 1
          ? remaining
          : randInt(1, Math.max(1, remaining - (fragsLeft - 1)));
      const slice = bytes.subarray(offset, offset + take);

      // Encrypt shard with rolling keystream tied to (salt, shardOrderIndex=f+1, byteIndex=j)
      const enc = new Uint8Array(take);
      let ks = (salt * this.cfg.strKeyA + (f + 1) * this.cfg.strKeyB) % 65536;
      for (let j = 0; j < take; j++) {
        ks = (ks * this.cfg.strKeyA + this.cfg.strKeyB + (j + 1) * this.cfg.strKeyC) % 65536;
        enc[j] = slice[j] ^ ((ks >>> 4) & 0xff);
      }

      const shardObj = { enc, startOffset: 0, len: take };
      this.shards.push(shardObj);
      fragMeta.push(shardObj);
      offset += take;
    }

    const desc = { salt, frags: fragMeta };
    this.dedup.set(hexKey, desc);
    return desc;
  }

  /**
   * Shuffles all shards across a single encrypted byte blob (interleaved with
   * random noise bytes between shards in fortress tier!) and resolves final offsets.
   */
  finalizeBlob() {
    const order = shuffleInPlace([...this.shards]);
    const chunks = [];
    let cursor = 1; // 1-based offset in Lua!

    for (const shard of order) {
      // Inject 1..3 noise bytes between shards in fortress/maximum tier
      if (this.cfg.tier !== 'standard') {
        const noiseLen = randInt(1, this.cfg.tier === 'fortress' ? 3 : 1);
        chunks.push(crypto.randomBytes(noiseLen));
        cursor += noiseLen;
      }
      shard.startOffset = cursor;
      chunks.push(shard.enc);
      cursor += shard.len;
    }

    if (chunks.length === 0) return new Uint8Array(0);
    return Uint8Array.from(Buffer.concat(chunks));
  }
}

// ============================================================================
// 5. Binary Serializer + CBC Rolling Stream Cipher + Custom Base91 Armor
// ============================================================================
class BinWriter {
  constructor() {
    this.bytes = [];
  }
  u8(v) {
    this.bytes.push(v & 0xff);
  }
  u16(v) {
    this.bytes.push(v & 0xff, (v >>> 8) & 0xff);
  }
  u24(v) {
    this.bytes.push(v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff);
  }
  u32(v) {
    this.bytes.push(
      v & 0xff,
      (v >>> 8) & 0xff,
      (v >>> 16) & 0xff,
      (v >>> 24) & 0xff
    );
  }
  f64(v) {
    const ab = new ArrayBuffer(8);
    new DataView(ab).setFloat64(0, v, true);
    const a = new Uint8Array(ab);
    for (let i = 0; i < 8; i++) this.bytes.push(a[i]);
  }
  rawBytes(u8arr) {
    for (let i = 0; i < u8arr.length; i++) this.bytes.push(u8arr[i]);
  }
  toUint8Array() {
    return new Uint8Array(this.bytes);
  }
}

function writeProtoBin(w, proto, cfg) {
  w.u8(proto.paramCount);
  w.u8(proto.upvalueCount);
  w.u16(proto.initKeyEncoded);

  // Constants
  w.u24(proto.constants.length);
  for (const c of proto.constants) {
    if (c.type === 'NIL') {
      w.u8(cfg.constTags.NIL);
    } else if (c.type === 'BOOL') {
      w.u8(c.value ? cfg.constTags.BOOL_T : cfg.constTags.BOOL_F);
    } else if (c.type === 'NUM') {
      w.u8(cfg.constTags.NUM);
      w.f64(c.value);
    } else if (c.type === 'STR') {
      w.u8(cfg.constTags.STR);
      w.u16(c.desc.salt);
      w.u8(c.desc.frags.length);
      for (const f of c.desc.frags) {
        w.u24(f.startOffset);
        w.u24(f.len);
      }
    }
  }

  // Upvalue bind descriptors
  w.u16(proto.uvBindsTable.length);
  for (const binds of proto.uvBindsTable) {
    w.u8(binds.length / 2);
    for (let i = 0; i < binds.length; i += 2) {
      w.u8(binds[i]);
      w.u16(binds[i + 1]);
    }
  }

  // Encoded polymorphic instructions
  w.u24(proto.encodedInsts.length);
  for (const ins of proto.encodedInsts) {
    w.u16(ins.rawOp);
    w.u16(ins.rawA);
    w.u24(ins.rawB);
    w.u24(ins.rawC);
    w.u16(ins.rawD);
    w.u24(ins.rawT);
    w.u8(ins.rawRk);
  }

  // Child protos
  w.u16(proto.childProtos.length);
  for (const cp of proto.childProtos) {
    writeProtoBin(w, cp, cfg);
  }
}

function encryptStreamCBC(plainBytes, cfg) {
  const out = new Uint8Array(plainBytes.length);
  let state = cfg.streamSeed;
  let prev = cfg.streamInitPrev;

  for (let i = 0; i < plainBytes.length; i++) {
    const keyByte = (((state >>> 8) & 0xff) ^ prev) & 0xff;
    const cb = plainBytes[i] ^ keyByte;
    out[i] = cb;
    state = (state * cfg.streamA + cfg.streamB + cb) % 16777216;
    prev = cb;
  }
  return out;
}

/**
 * Encodes arbitrary bytes into a per-build custom 91-character ASCII alphabet
 * (classic Base91 bit-packing: 13/14 bits -> 2 characters, zero escape chars needed).
 */
function encodeCustomBase91(bytes, alphabet) {
  let b = 0;
  let n = 0;
  const out = [];

  for (let i = 0; i < bytes.length; i++) {
    b |= bytes[i] << n;
    n += 8;
    if (n > 13) {
      let v = b & 8191;
      if (v > 88) {
        b >>>= 13;
        n -= 13;
      } else {
        v = b & 16383;
        b >>>= 14;
        n -= 14;
      }
      out.push(alphabet[v % 91], alphabet[Math.floor(v / 91)]);
    }
  }

  if (n > 0) {
    out.push(alphabet[b % 91]);
    if (n > 7 || b > 90) {
      out.push(alphabet[Math.floor(b / 91)]);
    }
  }

  return out.join('');
}

export function compileToAegisPayload(luaRootProto, options = {}) {
  const cfg = createBuildConfig(options);
  const shardPool = new ShardPool(cfg);
  const rootProto = lowerProtoToIR(luaRootProto, cfg, shardPool);
  const sblob = shardPool.finalizeBlob();

  // Pack binary container in randomized section order
  const w = new BinWriter();
  for (const sec of cfg.sectionOrder) {
    if (sec === 'SBLOB') {
      w.u24(sblob.length);
      w.rawBytes(sblob);
    } else {
      writeProtoBin(w, rootProto, cfg);
    }
  }

  const plainBin = w.toUint8Array();
  const cipherBin = encryptStreamCBC(plainBin, cfg);
  const armoredPayload = encodeCustomBase91(cipherBin, cfg.alphabet);

  return {
    cfg,
    armoredPayload,
    stats: {
      plainBytes: plainBin.length,
      armoredChars: armoredPayload.length,
      shards: shardPool.shards.length,
      handlers: cfg.allHandlers.length,
    },
  };
}
