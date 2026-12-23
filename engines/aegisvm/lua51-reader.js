/**
 * Lua 5.1 Binary Chunk Reader for AegisVM.
 * Disassembles binary output from wasmoon-lua5.1 into structured prototype trees
 * (keeping raw 32-bit words so SETLIST extended batches & CLOSURE upvalue binds
 * can be detached cleanly during IR lowering).
 */

export const LUA51_OPS = [
  { name: 'MOVE', mode: 'ABC' },       // 0
  { name: 'LOADK', mode: 'ABx' },      // 1
  { name: 'LOADBOOL', mode: 'ABC' },   // 2
  { name: 'LOADNIL', mode: 'ABC' },    // 3
  { name: 'GETUPVAL', mode: 'ABC' },   // 4
  { name: 'GETGLOBAL', mode: 'ABx' },  // 5
  { name: 'GETTABLE', mode: 'ABC' },   // 6
  { name: 'SETGLOBAL', mode: 'ABx' },  // 7
  { name: 'SETUPVAL', mode: 'ABC' },   // 8
  { name: 'SETTABLE', mode: 'ABC' },   // 9
  { name: 'NEWTABLE', mode: 'ABC' },   // 10
  { name: 'SELF', mode: 'ABC' },       // 11
  { name: 'ADD', mode: 'ABC' },        // 12
  { name: 'SUB', mode: 'ABC' },        // 13
  { name: 'MUL', mode: 'ABC' },        // 14
  { name: 'DIV', mode: 'ABC' },        // 15
  { name: 'MOD', mode: 'ABC' },        // 16
  { name: 'POW', mode: 'ABC' },        // 17
  { name: 'UNM', mode: 'ABC' },        // 18
  { name: 'NOT', mode: 'ABC' },        // 19
  { name: 'LEN', mode: 'ABC' },        // 20
  { name: 'CONCAT', mode: 'ABC' },     // 21
  { name: 'JMP', mode: 'AsBx' },       // 22
  { name: 'EQ', mode: 'ABC' },         // 23
  { name: 'LT', mode: 'ABC' },         // 24
  { name: 'LE', mode: 'ABC' },         // 25
  { name: 'TEST', mode: 'ABC' },       // 26
  { name: 'TESTSET', mode: 'ABC' },    // 27
  { name: 'CALL', mode: 'ABC' },       // 28
  { name: 'TAILCALL', mode: 'ABC' },   // 29
  { name: 'RETURN', mode: 'ABC' },     // 30
  { name: 'FORLOOP', mode: 'AsBx' },   // 31
  { name: 'FORPREP', mode: 'AsBx' },   // 32
  { name: 'TFORLOOP', mode: 'ABC' },   // 33
  { name: 'SETLIST', mode: 'ABC' },    // 34
  { name: 'CLOSE', mode: 'ABC' },      // 35
  { name: 'CLOSURE', mode: 'ABx' },    // 36
  { name: 'VARARG', mode: 'ABC' },     // 37
];

class ChunkReader {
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
    throw new Error(`Unsupported Lua integer size: ${size}`);
  }

  f64() {
    const v = this.view.getFloat64(this.pos, this.littleEndian);
    this.pos += 8;
    return v;
  }

  lstring() {
    const len = this.intVal(this.sizeTSize);
    if (len === 0) return new Uint8Array(0);
    const out = this.bytes.slice(this.pos, this.pos + len - 1);
    this.pos += len;
    return out;
  }
}

export function readLua51Chunk(bytes) {
  const r = new ChunkReader(bytes);
  if (
    r.u8() !== 0x1b ||
    r.u8() !== 0x4c ||
    r.u8() !== 0x75 ||
    r.u8() !== 0x61
  ) {
    throw new Error('Invalid Lua 5.1 chunk signature');
  }
  const version = r.u8();
  if (version !== 0x51) {
    throw new Error(`Expected Lua 5.1 chunk (0x51), got 0x${version.toString(16)}`);
  }
  r.u8(); // format
  r.littleEndian = r.u8() === 1;
  r.intSize = r.u8();
  r.sizeTSize = r.u8();
  const instSize = r.u8();
  const numSize = r.u8();
  const integral = r.u8();
  if (instSize !== 4 || numSize !== 8 || integral !== 0) {
    throw new Error('Unsupported Lua 5.1 chunk header parameters');
  }

  function readProto() {
    r.lstring(); // sourceName (stripped!)
    r.intVal(r.intSize); // lineDefined
    r.intVal(r.intSize); // lastLineDefined
    const upvalueCount = r.u8();
    const parameterCount = r.u8();
    const isVararg = r.u8();
    const maxStackSize = r.u8();

    const codeLen = r.intVal(r.intSize);
    const code = [];
    for (let i = 0; i < codeLen; i++) {
      const raw = r.u32();
      const opId = raw & 0x3f;
      const spec = LUA51_OPS[opId] || { name: 'RAW', mode: 'RAW' };
      const a = (raw >>> 6) & 0xff;
      let b = 0;
      let c = 0;
      if (spec.mode === 'ABC') {
        c = (raw >>> 14) & 0x1ff;
        b = (raw >>> 23) & 0x1ff;
      } else if (spec.mode === 'ABx') {
        b = (raw >>> 14) & 0x3ffff;
      } else if (spec.mode === 'AsBx') {
        b = ((raw >>> 14) & 0x3ffff) - 131071;
      }
      code.push({ op: spec.name, opId, mode: spec.mode, a, b, c, raw });
    }

    const constLen = r.intVal(r.intSize);
    const constants = [];
    for (let i = 0; i < constLen; i++) {
      const t = r.u8();
      if (t === 0) constants.push({ type: 'NIL', value: null });
      else if (t === 1) constants.push({ type: 'BOOL', value: r.u8() !== 0 });
      else if (t === 3) constants.push({ type: 'NUM', value: r.f64() });
      else if (t === 4) constants.push({ type: 'STR', value: r.lstring() });
      else throw new Error(`Unknown Lua 5.1 constant tag ${t}`);
    }

    const protoLen = r.intVal(r.intSize);
    const protos = [];
    for (let i = 0; i < protoLen; i++) {
      protos.push(readProto());
    }

    // Strip all debug info (line numbers, local names, upvalue names)
    const lineLen = r.intVal(r.intSize);
    for (let i = 0; i < lineLen; i++) r.intVal(r.intSize);

    const localLen = r.intVal(r.intSize);
    for (let i = 0; i < localLen; i++) {
      r.lstring();
      r.intVal(r.intSize);
      r.intVal(r.intSize);
    }

    const upvalLen = r.intVal(r.intSize);
    for (let i = 0; i < upvalLen; i++) r.lstring();

    return {
      upvalueCount,
      parameterCount,
      isVararg,
      maxStackSize,
      code,
      constants,
      protos,
    };
  }

  return readProto();
}
