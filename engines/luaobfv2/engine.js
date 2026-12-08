import {
  DESERIALIZER,
  DESERIALIZER_2,
  DESERIALIZER_3,
  OPCODE_STRINGS,
  RUN,
  RUN_2,
  RUN_2_LI,
  RUN_HELPERS,
  RUN_HELPERS_LI,
  VARIABLE_DECLARATION,
} from './vm_templates.js';

// Official Lua 5.1 opcode table (0..37)
// mode: 'ABC' | 'ABx' | 'AsBx'
// bConst: true if B is constant (ABx) or RK (ABC)
// cConst: true if C is RK (ABC)
const LUA51_OPCODES = [
  { name: 'OpMove', mode: 'ABC', bConst: false, cConst: false },       // 0
  { name: 'OpLoadConst', mode: 'ABx', bConst: true, cConst: false },   // 1
  { name: 'OpLoadBool', mode: 'ABC', bConst: false, cConst: false },   // 2
  { name: 'OpLoadNil', mode: 'ABC', bConst: false, cConst: false },    // 3
  { name: 'OpGetUpval', mode: 'ABC', bConst: false, cConst: false },   // 4
  { name: 'OpGetGlobal', mode: 'ABx', bConst: true, cConst: false },   // 5
  { name: 'OpGetTable', mode: 'ABC', bConst: false, cConst: true },    // 6
  { name: 'OpSetGlobal', mode: 'ABx', bConst: true, cConst: false },   // 7
  { name: 'OpSetUpval', mode: 'ABC', bConst: false, cConst: false },   // 8
  { name: 'OpSetTable', mode: 'ABC', bConst: true, cConst: true },     // 9
  { name: 'OpNewTable', mode: 'ABC', bConst: false, cConst: false },   // 10
  { name: 'OpSelf', mode: 'ABC', bConst: false, cConst: true },        // 11
  { name: 'OpAdd', mode: 'ABC', bConst: true, cConst: true },          // 12
  { name: 'OpSub', mode: 'ABC', bConst: true, cConst: true },          // 13
  { name: 'OpMul', mode: 'ABC', bConst: true, cConst: true },          // 14
  { name: 'OpDiv', mode: 'ABC', bConst: true, cConst: true },          // 15
  { name: 'OpMod', mode: 'ABC', bConst: true, cConst: true },          // 16
  { name: 'OpPow', mode: 'ABC', bConst: true, cConst: true },          // 17
  { name: 'OpUnm', mode: 'ABC', bConst: false, cConst: false },        // 18
  { name: 'OpNot', mode: 'ABC', bConst: false, cConst: false },        // 19
  { name: 'OpLen', mode: 'ABC', bConst: false, cConst: false },        // 20
  { name: 'OpConcat', mode: 'ABC', bConst: false, cConst: false },     // 21
  { name: 'OpJmp', mode: 'AsBx', bConst: false, cConst: false },       // 22
  { name: 'OpEq', mode: 'ABC', bConst: true, cConst: true },           // 23
  { name: 'OpLt', mode: 'ABC', bConst: true, cConst: true },           // 24
  { name: 'OpLe', mode: 'ABC', bConst: true, cConst: true },           // 25
  { name: 'OpTest', mode: 'ABC', bConst: false, cConst: false },       // 26
  { name: 'OpTestSet', mode: 'ABC', bConst: false, cConst: false },    // 27
  { name: 'OpCall', mode: 'ABC', bConst: false, cConst: false },       // 28
  { name: 'OpTailCall', mode: 'ABC', bConst: false, cConst: false },   // 29
  { name: 'OpReturn', mode: 'ABC', bConst: false, cConst: false },     // 30
  { name: 'OpForLoop', mode: 'AsBx', bConst: false, cConst: false },   // 31
  { name: 'OpForPrep', mode: 'AsBx', bConst: false, cConst: false },   // 32
  { name: 'OpTForLoop', mode: 'ABC', bConst: false, cConst: false },   // 33
  { name: 'OpSetList', mode: 'ABC', bConst: false, cConst: false },    // 34
  { name: 'OpClose', mode: 'ABC', bConst: false, cConst: false },      // 35
  { name: 'OpClosure', mode: 'ABx', bConst: false, cConst: false },    // 36
  { name: 'OpVarArg', mode: 'ABC', bConst: false, cConst: false },     // 37
];

class ByteReader {
  constructor(bytes) {
    this.bytes = bytes;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    this.pos = 0;
    this.littleEndian = true;
    this.intSize = 4;
    this.sizeTSize = 4;
  }

  u8() {
    return this.bytes[this.pos++];
  }

  u32() {
    const v = this.view.getUint32(this.pos, this.littleEndian);
    this.pos += 4;
    return v;
  }

  intVal(size) {
    if (size === 4) return this.u32();
    if (size === 8) {
      const lo = this.view.getUint32(this.pos, this.littleEndian);
      const hi = this.view.getUint32(this.pos + 4, this.littleEndian);
      this.pos += 8;
      return this.littleEndian ? lo + hi * 0x100000000 : hi + lo * 0x100000000;
    }
    throw new Error(`Unsupported integer size: ${size}`);
  }

  f64() {
    const v = this.view.getFloat64(this.pos, this.littleEndian);
    this.pos += 8;
    return v;
  }

  luaStringBytes() {
    const len = this.intVal(this.sizeTSize);
    if (len === 0) return new Uint8Array(0);
    // Strip trailing NUL byte included in Lua 5.1 binary chunks
    const raw = this.bytes.slice(this.pos, this.pos + len - 1);
    this.pos += len;
    return raw;
  }
}

export function deserializeLua51(bytes) {
  const r = new ByteReader(bytes);
  if (
    r.u8() !== 0x1b ||
    r.u8() !== 0x4c ||
    r.u8() !== 0x75 ||
    r.u8() !== 0x61
  ) {
    throw new Error('Invalid Lua 5.1 bytecode signature');
  }
  const version = r.u8();
  if (version !== 0x51) {
    throw new Error(`Expected Lua 5.1 bytecode (0x51), got 0x${version.toString(16)}`);
  }
  r.u8(); // format
  r.littleEndian = r.u8() === 1;
  r.intSize = r.u8();
  r.sizeTSize = r.u8();
  const instSize = r.u8();
  const numSize = r.u8();
  const integral = r.u8();
  if (instSize !== 4 || numSize !== 8 || integral !== 0) {
    throw new Error('Unsupported Lua 5.1 bytecode header layout');
  }

  function readChunk() {
    const sourceName = r.luaStringBytes();
    r.intVal(r.intSize); // lineDefined
    r.intVal(r.intSize); // lastLineDefined
    const upvalueCount = r.u8();
    const parameterCount = r.u8();
    r.u8(); // isVararg
    r.u8(); // maxStackSize

    const codeLen = r.intVal(r.intSize);
    const instructions = [];
    for (let i = 0; i < codeLen; i++) {
      const raw = r.u32();
      const opId = raw & 0x3f;
      const spec = LUA51_OPCODES[opId];
      if (!spec) throw new Error(`Unknown Lua 5.1 opcode ${opId}`);
      const a = (raw >>> 6) & 0xff;
      let b = 0;
      let c = 0;
      if (spec.mode === 'ABC') {
        c = (raw >>> 14) & 0x1ff;
        b = (raw >>> 23) & 0x1ff;
      } else if (spec.mode === 'ABx') {
        b = (raw >>> 14) & 0x3ffff;
      } else {
        b = ((raw >>> 14) & 0x3ffff) - 131071;
      }
      instructions.push({
        opcode: spec.name,
        mode: spec.mode,
        a,
        b,
        c,
        isConstantB: spec.bConst,
        isConstantC: spec.cConst,
      });
    }

    const constLen = r.intVal(r.intSize);
    const constants = [];
    for (let i = 0; i < constLen; i++) {
      const t = r.u8();
      if (t === 0) constants.push({ type: 'NIL', value: null });
      else if (t === 1) constants.push({ type: 'BOOLEAN', value: r.u8() !== 0 });
      else if (t === 3) constants.push({ type: 'NUMBER', value: r.f64() });
      else if (t === 4) constants.push({ type: 'STRING', value: r.luaStringBytes() });
      else throw new Error(`Unknown Lua 5.1 constant type ${t}`);
    }

    const protoLen = r.intVal(r.intSize);
    const protos = [];
    for (let i = 0; i < protoLen; i++) {
      protos.push(readChunk());
    }

    const lineLen = r.intVal(r.intSize);
    const sourceLines = [];
    for (let i = 0; i < lineLen; i++) {
      sourceLines.push(r.intVal(r.intSize));
    }

    // Skip locals and upvalue debug names
    const localLen = r.intVal(r.intSize);
    for (let i = 0; i < localLen; i++) {
      r.luaStringBytes();
      r.intVal(r.intSize);
      r.intVal(r.intSize);
    }
    const upvalLen = r.intVal(r.intSize);
    for (let i = 0; i < upvalLen; i++) {
      r.luaStringBytes();
    }

    return {
      sourceName,
      upvalueCount,
      parameterCount,
      instructions,
      constants,
      protos,
      sourceLines,
    };
  }

  return readChunk();
}

class ByteWriter {
  constructor() {
    this.buf = [];
  }
  u8(v) {
    this.buf.push(v & 0xff);
  }
  u16(v) {
    this.buf.push(v & 0xff, (v >>> 8) & 0xff);
  }
  u32(v) {
    this.buf.push(
      v & 0xff,
      (v >>> 8) & 0xff,
      (v >>> 16) & 0xff,
      (v >>> 24) & 0xff
    );
  }
  u64(v) {
    const lo = v >>> 0;
    const hi = Math.floor(v / 0x100000000) >>> 0;
    this.u32(lo);
    this.u32(hi);
  }
  f64(v) {
    const ab = new ArrayBuffer(8);
    new DataView(ab).setFloat64(0, v, true);
    const arr = new Uint8Array(ab);
    for (let i = 0; i < 8; i++) this.buf.push(arr[i]);
  }
  lstring(bytes) {
    if (!bytes || bytes.length === 0) {
      this.u64(0);
      return;
    }
    this.u64(bytes.length + 1);
    for (let i = 0; i < bytes.length; i++) this.buf.push(bytes[i]);
    this.buf.push(0);
  }
  toUint8Array() {
    return new Uint8Array(this.buf);
  }
}

function shuffle(arr) {
  const out = [...arr];
  const rand = new Uint32Array(out.length);
  globalThis.crypto.getRandomValues(rand);
  for (let i = out.length - 1; i > 0; i--) {
    const j = rand[i] % (i + 1);
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out;
}

function collectUsedOpcodes(chunk, out = []) {
  for (const inst of chunk.instructions) {
    if (!out.includes(inst.opcode)) out.push(inst.opcode);
  }
  for (const p of chunk.protos) {
    collectUsedOpcodes(p, out);
  }
  return out;
}

function serializeChunk(w, chunk, ctx, includeDebugLineInfo) {
  w.lstring(chunk.sourceName);
  w.u8(chunk.upvalueCount);
  w.u8(chunk.parameterCount);

  for (const comp of ctx.chunkComponentMap) {
    if (comp === 'CONSTANTS') {
      w.u64(chunk.constants.length);
      for (const k of chunk.constants) {
        w.u8(ctx.constantTypeMap.indexOf(k.type));
        if (k.type === 'BOOLEAN') w.u8(k.value ? 1 : 0);
        else if (k.type === 'NUMBER') w.f64(k.value);
        else if (k.type === 'STRING') w.lstring(k.value);
      }
    } else if (comp === 'INSTRUCTIONS') {
      w.u64(chunk.instructions.length);
      for (const inst of chunk.instructions) {
        const opNum = ctx.opcodeMap.indexOf(inst.opcode);
        const modeBits =
          inst.mode === 'ABC' ? 1 : inst.mode === 'ABx' ? 2 : 3;
        const header =
          ((opNum & 0x3f) << 4) |
          (modeBits << 2) |
          (inst.isConstantB ? 2 : 0) |
          (inst.isConstantC ? 1 : 0);
        w.u16(header);
        w.u8(inst.a);
        if (inst.mode === 'ABC') {
          w.u16(inst.b);
          w.u16(inst.c);
        } else if (inst.mode === 'ABx') {
          w.u32(inst.b >>> 0);
        } else {
          w.u32((inst.b + 131071) >>> 0);
        }
      }
    } else if (comp === 'PROTOS') {
      w.u64(chunk.protos.length);
      for (const p of chunk.protos) {
        serializeChunk(w, p, ctx, includeDebugLineInfo);
      }
    }
  }

  if (includeDebugLineInfo) {
    w.u64(chunk.sourceLines.length);
    for (const ln of chunk.sourceLines) {
      w.u64(ln);
    }
  }
}

function lzwCompress(bytes) {
  const dict = new Map();
  for (let i = 0; i < 256; i++) dict.set(String.fromCharCode(i), i);
  let nextCode = 256;
  let w = '';
  const result = [];
  for (let i = 0; i < bytes.length; i++) {
    const ch = String.fromCharCode(bytes[i]);
    const wc = w + ch;
    if (dict.has(wc)) {
      w = wc;
    } else {
      result.push(dict.get(w));
      dict.set(wc, nextCode++);
      w = ch;
    }
  }
  if (w !== '') result.push(dict.get(w));
  return result;
}

const BASE36 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ';
function toBase36(num) {
  let n = num;
  if (n === 0) return '0';
  let out = '';
  while (n > 0) {
    out = BASE36[n % 36] + out;
    n = Math.floor(n / 36);
  }
  return out;
}

function buildClosureOpcode(opcodeList) {
  const hasMove = opcodeList.includes('OpMove');
  const hasUpval = opcodeList.includes('OpGetUpval');
  let s = `local sub = subs[inst[$B_REGISTER$] + 1]
local nups = sub[$UPVALUE_COUNT$]
local uvlist
if nups ~= 0 then
  uvlist = {}`;
  if (hasMove || hasUpval) {
    s += `
  for i = 1, nups do
    local pseudo = code[pc + i - 1]`;
    if (hasMove) {
      s += `
    if pseudo[$OPCODE$] == $MOVE_OPCODE$ then
      uvlist[i - 1] = open_lua_upvalue(open_list, pseudo[$B_REGISTER$], memory)
    end`;
    }
    if (hasUpval) {
      s += `
    if pseudo[$OPCODE$] == $GETUPVAL_OPCODE$ then
      uvlist[i - 1] = upvals[pseudo[$B_REGISTER$]]
    end`;
    }
    s += `
  end
  pc = pc + nups`;
  }
  s += `
end
memory[inst[$A_REGISTER$]] = lua_wrap_state(sub, env, uvlist)`;
  return s;
}

export function generateLuaObfV2(bytecodeBytes, options = {}) {
  const compressBytecode = options.compressBytecode !== false;
  const includeDebugLineInfo = Boolean(options.includeDebugLineInfo);

  const mainChunk = deserializeLua51(bytecodeBytes);
  const opcodeList = shuffle(collectUsedOpcodes(mainChunk));
  const constantTypeMap = shuffle(['NIL', 'BOOLEAN', 'NUMBER', 'STRING']);
  const chunkComponentMap = shuffle(['CONSTANTS', 'INSTRUCTIONS', 'PROTOS']);

  const ctx = {
    opcodeMap: opcodeList,
    constantTypeMap,
    chunkComponentMap,
  };

  const writer = new ByteWriter();
  serializeChunk(writer, mainChunk, ctx, includeDebugLineInfo);
  const serialized = writer.toUint8Array();

  let bytecodeString;
  if (compressBytecode) {
    const compressed = lzwCompress(serialized);
    bytecodeString = compressed
      .map((code) => {
        const enc = toBase36(code);
        return toBase36(enc.length) + enc;
      })
      .join('');
  } else {
    let acc = '';
    for (let i = 0; i < serialized.length; i++) {
      acc += '\\' + serialized[i];
    }
    bytecodeString = acc;
  }

  let vm = '';
  vm += VARIABLE_DECLARATION;
  vm += DESERIALIZER;
  if (includeDebugLineInfo) {
    vm += `
local function stm_line_list(S)
  local len = stm_int64(S)
  local list = TableCreate(len)
  for i = 1, len do
    list[i] = stm_int64(S)
  end
  return list
end
`;
  }
  vm += `
local function stm_const_list(S)
  local len = stm_int64(S)
  local list = TableCreate(len)
  for i = 1, len do
    local tt = stm_byte(S)
    local k
    if tt == ${constantTypeMap.indexOf('BOOLEAN')} then
      k = stm_byte(S) ~= 0
    elseif tt == ${constantTypeMap.indexOf('NUMBER')} then
      k = stm_num(S)
    elseif tt == ${constantTypeMap.indexOf('STRING')} then
      k = stm_lstring(S)
    end
    list[i] = k
  end
  return list
end
`;
  vm += DESERIALIZER_2;
  for (const comp of chunkComponentMap) {
    if (comp === 'CONSTANTS') vm += 'proto[$CONSTANT_LIST$] = stm_const_list(stream)\n';
    else if (comp === 'INSTRUCTIONS') vm += 'proto[$OPCODE_LIST$] = stm_inst_list(stream)\n';
    else if (comp === 'PROTOS') vm += 'proto[$PROTO_LIST$] = stm_sub_list(stream, src)\n';
  }
  if (includeDebugLineInfo) {
    vm += 'proto[$LINE_LIST$] = stm_line_list(stream)\n';
  }
  vm += DESERIALIZER_3;
  vm += includeDebugLineInfo ? RUN_HELPERS_LI : RUN_HELPERS;
  vm += RUN;

  opcodeList.forEach((opName, idx) => {
    vm += idx === 0 ? 'if ' : ' elseif ';
    vm += `op == ${idx} then `;
    vm +=
      opName === 'OpClosure'
        ? buildClosureOpcode(opcodeList)
        : OPCODE_STRINGS[opName];
  });
  vm += ' end\n';
  vm += includeDebugLineInfo ? RUN_2_LI : RUN_2;

  if (compressBytecode) {
    vm += `
local base36Chars = StringChar(TableUnpack(TableMerge(RangeGen(48, 57), RangeGen(65, 90))))
local function base36Decode(inputStr)
  local num, str = 0, StringReverse(inputStr)
  for i = 1, #str do
    num = num + StringFind(base36Chars, StringSub(str, i, i)) * 36 ^ (i - 1)
  end
  return num
end
local function decompress(compressed)
  local dictionary, dictSize, entry, w, k = {}, 256, '', StringChar(compressed[1])
  local result = {w}
  for i = 0, 255 do
    dictionary[i] = StringChar(i)
  end
  for i = 2, #compressed do
    k = compressed[i]
    if dictionary[k] then
      entry = dictionary[k]
    elseif k == dictSize then
      entry = w .. StringSub(w, 1, 1)
    else
      return nil, i
    end
    TableInsert(result, entry)
    dictionary[dictSize] = w .. StringSub(entry, 1, 1)
    dictSize = dictSize + 1
    w = entry
  end
  return TableConcat(result)
end
local function decode(bytecode)
  local ret = {}
  local i = 1
  while i <= #bytecode do
    local len = base36Decode(StringSub(bytecode, i, i))
    i = i + 1
    TableInsert(ret, base36Decode(StringSub(bytecode, i, i + len - 1)))
    i = i + len
  end
  return decompress(ret)
end
return lua_wrap_state(lua_bc_to_state(decode('${bytecodeString}')))()
`;
  } else {
    vm += `\nreturn lua_wrap_state(lua_bc_to_state('${bytecodeString}'))()\n`;
  }

  const renameMap = shuffle([
    'OPCODE',
    'A_REGISTER',
    'B_REGISTER',
    'C_REGISTER',
    'IS_CONST',
    'IS_KB',
    'IS_KC',
    'CONSTANT',
    'CONST_B',
    'CONST_C',
    'SOURCE_NAME',
    'UPVALUE_COUNT',
    'PARAMETER_COUNT',
    'CONSTANT_LIST',
    'OPCODE_LIST',
    'PROTO_LIST',
    'LINE_LIST',
  ]);

  renameMap.forEach((token, idx) => {
    vm = vm.replaceAll(`$${token}$`, String(idx + 1));
  });

  const moveIdx = opcodeList.indexOf('OpMove');
  if (moveIdx >= 0) vm = vm.replaceAll('$MOVE_OPCODE$', String(moveIdx));
  const upvalIdx = opcodeList.indexOf('OpGetUpval');
  if (upvalIdx >= 0) vm = vm.replaceAll('$GETUPVAL_OPCODE$', String(upvalIdx));

  return vm;
}
