(function attachLuaRNVMCompiler(root) {
  'use strict';

  const VERSION = '3.2';
  const ENGINE_REVISION = '3.2.7';

  const ANTI_TAMPER_LUA = String.raw`local AntiTamper = (function()
    local Original = {
        pcall = pcall,
        xpcall = xpcall,
        type = type,
        tostring = tostring,
        error = error,
        assert = assert,
        select = select,
        rawget = rawget,
        rawset = rawset,
        rawequal = rawequal,
        getmetatable = getmetatable,
        setmetatable = setmetatable,
        pairs = pairs,
        ipairs = ipairs,
        next = next,
        string = string,
        table = table,
        math = math,
        coroutine = coroutine,
        concat = table.concat,
        insert = table.insert,
        remove = table.remove,
        sub = string.sub,
        byte = string.byte,
        char = string.char,
        format = string.format,
        floor = math.floor,
        abs = math.abs,
        unpack = (table and table.unpack) or unpack,
        pack = function(...) return { n = select("\035", ...), ... } end
    }

    Original.pack = function(...) return { n = Original.select("\035", ...), ... } end

    local State = {
        initialized = false,
        compromised = false,
        checks = 0,
        failures = 0,
    }

    local function Reject()
        State.compromised = true
        State.failures = State.failures + 1
        return false, "\076\117\097\082\078\032\114\117\110\116\105\109\101\032\105\110\116\101\103\114\105\116\121\032\118\097\108\105\100\097\116\105\111\110\032\102\097\105\108\101\100\046"
    end

    local function CheckEnvironment()
        if Original.type(Original.type) ~= "\102\117\110\099\116\105\111\110" then
            return false
        end

        if Original.type(Original.pcall) ~= "\102\117\110\099\116\105\111\110" then
            return false
        end

        if Original.type(Original.select) ~= "\102\117\110\099\116\105\111\110" then
            return false
        end

        return true
    end

    local function CheckLibraries()
        return Original.type(Original.sub) == "\102\117\110\099\116\105\111\110"
            and Original.type(Original.byte) == "\102\117\110\099\116\105\111\110"
            and Original.type(Original.char) == "\102\117\110\099\116\105\111\110"
            and Original.type(Original.concat) == "\102\117\110\099\116\105\111\110"
            and Original.type(Original.floor) == "\102\117\110\099\116\105\111\110"
            and Original.type(Original.abs) == "\102\117\110\099\116\105\111\110"
            and Original.type(Original.unpack) == "\102\117\110\099\116\105\111\110"
    end

    local function CheckIntegrity(Verifier)
        if State.compromised then
            return false, "\076\117\097\082\078\032\114\117\110\116\105\109\101\032\105\110\116\101\103\114\105\116\121\032\118\097\108\105\100\097\116\105\111\110\032\102\097\105\108\101\100\046"
        end

        if not CheckEnvironment() then
            return Reject()
        end

        if not CheckLibraries() then
            return Reject()
        end

        if Verifier then
            if Original.type(Verifier) ~= "\102\117\110\099\116\105\111\110" then
                return Reject()
            end

            local Success, Result = Original.pcall(Verifier)

            if not Success or Result ~= true then
                return Reject()
            end
        end

        State.checks = State.checks + 1

        return true
    end

    local function Protect(Callback, Verifier)
        if Original.type(Callback) ~= "\102\117\110\099\116\105\111\110" then
            return false, "\073\110\118\097\108\105\100\032\099\097\108\108\098\097\099\107\046"
        end

        local Valid, Message = CheckIntegrity(Verifier)

        if not Valid then
            return false, Message
        end

        local Results = Original.pack(Original.pcall(function()
            local ValidBefore = CheckIntegrity(Verifier)

            if not ValidBefore then
                return false, "\076\117\097\082\078\032\114\117\110\116\105\109\101\032\105\110\116\101\103\114\105\116\121\032\118\097\108\105\100\097\116\105\111\110\032\102\097\105\108\101\100\046"
            end

            local Output = Original.pack(Callback())
            local ValidAfter = CheckIntegrity(Verifier)

            if not ValidAfter then
                return false, "\076\117\097\082\078\032\114\117\110\116\105\109\101\032\105\110\116\101\103\114\105\116\121\032\118\097\108\105\100\097\116\105\111\110\032\102\097\105\108\101\100\046"
            end

            return Original.unpack(Output, 1, Output.n)
        end))

        if not Results[1] then
            return false, Results[2]
        end

        return Original.unpack(Results, 2, Results.n)
    end

    local function GetStatus()
        return {
            initialized = State.initialized,
            compromised = State.compromised,
            checks = State.checks,
            failures = State.failures,
            elapsed = 0
        }
    end

    local function OnDetection()
        if State.compromised then
            return "\076\117\097\082\078\032\114\117\110\116\105\109\101\032\105\110\116\101\103\114\105\116\121\032\118\097\108\105\100\097\116\105\111\110\032\102\097\105\108\101\100\046"
        end

        return nil
    end

    State.initialized = true

    local API = {
        Check = CheckIntegrity,
        Protect = Protect,
        IsCompromised = function()
            return State.compromised
        end,
        OnDetection = OnDetection,
        GetStatus = GetStatus
    }

    return API
end)()`;

  const MAX_TOKENS = 500000;
  const MAX_NESTING = 256;
  const utf8 = new TextEncoder();
  const LONG_BRACKET_OPEN_RE = /\[(=*)\[/y;
  const NUMBER_TOKEN_RE = /(?:0[xX](?:[0-9a-fA-F_]+(?:\.(?!\.)[0-9a-fA-F_]*)?|\.[0-9a-fA-F_]+)(?:[pP][+-]?[\d_]+)?|0[bB][01_]+|\d[\d_]*(?:\.(?!\.)[\d_]*)?(?:[eE][+-]?[\d_]+)?|\.[\d_]+(?:[eE][+-]?[\d_]+)?)/y;

  // Unique per-build entropy is the default. Deterministic output is an
  // explicit opt-in for reproducible builds; it must never be the default
  // for a protection-focused release.
  let entropyStreamWords = null;
  let entropyStreamBuffer = 0;
  let entropyStreamBuffered = 0;

  function hashTextToSeedWords(text) {
    let h0 = 0x243f6a88, h1 = 0x85a308d3, h2 = 0x13198a2e, h3 = 0x03707344;
    for (let i = 0; i < text.length; i += 1) {
      const c = text.charCodeAt(i);
      h0 = Math.imul(h0 ^ c, 2654435761) >>> 0;
      h1 = Math.imul(h1 + c, 1597334677) >>> 0;
      h2 = Math.imul(h2 ^ ((c + i) & 0xffff), 668265263) >>> 0;
      h3 = Math.imul(h3 ^ c, 374761393) >>> 0;
      if ((i & 255) === 255) {
        h0 = (h0 ^ (h1 >>> 13)) >>> 0;
        h1 = (h1 + ((h2 << 3) >>> 0)) >>> 0;
        h2 = (h2 ^ (h3 >>> 7)) >>> 0;
        h3 = (h3 + ((h0 << 5) >>> 0)) >>> 0;
      }
    }
    h0 = (h0 ^ text.length) >>> 0;
    h1 = (h1 + text.length) >>> 0;
    return [h0, h1, h2, h3];
  }

  function seedEntropyStream(seedWords) {
    const state = new Uint32Array(4);
    for (let i = 0; i < 4; i += 1) {
      let z = (seedWords[i] ^ 0x9e3779b9) >>> 0;
      z = Math.imul(z ^ (z >>> 16), 0x21f0aaad) >>> 0;
      z = Math.imul(z ^ (z >>> 15), 0x735a2d97) >>> 0;
      z = (z ^ (z >>> 15)) >>> 0;
      state[i] = z;
    }
    if ((state[0] | state[1] | state[2] | state[3]) === 0) state[0] = 0x9e3779b9;
    entropyStreamWords = state;
    entropyStreamBuffer = 0;
    entropyStreamBuffered = 0;
  }

  function clearEntropyStream() {
    entropyStreamWords = null;
    entropyStreamBuffer = 0;
    entropyStreamBuffered = 0;
  }

  function rotl32(x, k) { return ((x << k) | (x >>> (32 - k))) >>> 0; }

  function nextEntropyWord32() {
    if (!entropyStreamWords) {
      const live = new Uint32Array(1);
      root.crypto.getRandomValues(live);
      return live[0];
    }
    const s = entropyStreamWords;
    const result = Math.imul(rotl32(Math.imul(s[1], 5) >>> 0, 7), 9) >>> 0;
    const t = (s[1] << 9) >>> 0;
    s[2] = (s[2] ^ s[0]) >>> 0;
    s[3] = (s[3] ^ s[1]) >>> 0;
    s[1] = (s[1] ^ s[2]) >>> 0;
    s[0] = (s[0] ^ s[3]) >>> 0;
    s[2] = (s[2] ^ t) >>> 0;
    s[3] = rotl32(s[3], 45);
    return result;
  }

  function fillEntropy(array) {
    if (!entropyStreamWords) {
      root.crypto.getRandomValues(array);
      return array;
    }
    const bytes = new Uint8Array(array.buffer, array.byteOffset, array.byteLength);
    for (let i = 0; i < bytes.length; i += 1) {
      if (entropyStreamBuffered === 0) {
        entropyStreamBuffer = nextEntropyWord32();
        entropyStreamBuffered = 4;
      }
      entropyStreamBuffered -= 1;
      bytes[i] = (entropyStreamBuffer >>> (entropyStreamBuffered * 8)) & 0xff;
    }
    return array;
  }

  function fail(message, position) {
    const suffix = Number.isInteger(position) ? ' at character ' + (position + 1) : '';
    throw new Error('LuaRN VM compiler: ' + message + suffix + '. No VM output was generated.');
  }

  function bytesToBinary(bytes) {
    let result = '';
    const step = 8192;
    for (let i = 0; i < bytes.length; i += step) {
      result += String.fromCharCode(...bytes.slice(i, i + step));
    }
    return result;
  }

  function appendUtf8(bytes, text) {
    const encoded = utf8.encode(text);
    for (let i = 0; i < encoded.length; i += 1) bytes.push(encoded[i]);
  }

  function readQuotedString(source, start) {
    const quote = source[start];
    const bytes = [];
    let cursor = start + 1;
    while (cursor < source.length) {
      const ch = source[cursor];
      if (ch === quote) return { end: cursor + 1, value: bytesToBinary(bytes) };
      if (ch === '\n' || ch === '\r') fail('raw line break in quoted string', cursor);
      if (ch !== '\\') {
        const cp = source.codePointAt(cursor);
        const text = String.fromCodePoint(cp);
        appendUtf8(bytes, text);
        cursor += text.length;
        continue;
      }
      cursor += 1;
      if (cursor >= source.length) fail('unfinished escape sequence', cursor - 1);
      const escaped = source[cursor];
      const simple = { a: 7, b: 8, f: 12, n: 10, r: 13, t: 9, v: 11, '\\': 92, '"': 34, "'": 39 };
      if (Object.prototype.hasOwnProperty.call(simple, escaped)) {
        bytes.push(simple[escaped]);
        cursor += 1;
      } else if (escaped === '\n') {
        bytes.push(10);
        cursor += 1;
      } else if (escaped === '\r') {
        if (source[cursor + 1] === '\n') cursor += 2;
        else cursor += 1;
        bytes.push(10);
      } else if (escaped === 'z') {
        cursor += 1;
        while (cursor < source.length && /[\s\u000b\f]/.test(source[cursor])) cursor += 1;
      } else if (escaped === 'x') {
        const hex = source.slice(cursor + 1, cursor + 3);
        if (!/^[0-9a-fA-F]{2}$/.test(hex)) fail('invalid hexadecimal escape', cursor - 1);
        bytes.push(parseInt(hex, 16));
        cursor += 3;
      } else if (escaped === 'u' && source[cursor + 1] === '{') {
        const end = source.indexOf('}', cursor + 2);
        const hex = end >= 0 ? source.slice(cursor + 2, end) : '';
        if (!/^[0-9a-fA-F]{1,8}$/.test(hex)) fail('invalid Unicode escape', cursor - 1);
        const cp = parseInt(hex, 16);
        if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) fail('Unicode escape is not a valid scalar value', cursor - 1);
        appendUtf8(bytes, String.fromCodePoint(cp));
        cursor = end + 1;
      } else if (/[0-9]/.test(escaped)) {
        let digits = escaped;
        cursor += 1;
        while (digits.length < 3 && cursor < source.length && /[0-9]/.test(source[cursor])) {
          digits += source[cursor++];
        }
        const value = Number(digits);
        if (value > 255) fail('decimal escape exceeds 255', cursor - digits.length - 1);
        bytes.push(value);
      } else {
        fail('unsupported escape sequence \\' + escaped, cursor - 1);
      }
    }
    fail('unterminated quoted string', start);
  }

  function readLongString(source, start, isComment) {
    LONG_BRACKET_OPEN_RE.lastIndex = start;
    const open = LONG_BRACKET_OPEN_RE.exec(source);
    if (!open) return null;
    const close = ']' + open[1] + ']';
    const contentStart = start + open[0].length;
    const closeAt = source.indexOf(close, contentStart);
    if (closeAt < 0) fail(isComment ? 'unterminated long comment' : 'unterminated long string', start);
    if (isComment) return { end: closeAt + close.length };
    let value = source.slice(contentStart, closeAt);
    if (value.startsWith('\r\n')) value = value.slice(2);
    else if (value.startsWith('\n') || value.startsWith('\r')) value = value.slice(1);
    value = value.replace(/\r\n?/g, '\n');
    return { end: closeAt + close.length, value: bytesToBinary(utf8.encode(value)) };
  }

  function normalizeNumber(raw, position) {
    if (raw.includes('_')) {
      for (let i = 0; i < raw.length; i += 1) {
        if (raw[i] === '_' && (!/[0-9a-fA-F]/.test(raw[i - 1] || '') || !/[0-9a-fA-F]/.test(raw[i + 1] || ''))) {
          fail('invalid numeric digit separator', position + i);
        }
      }
    }
    const text = raw.replace(/_/g, '');
    if (/^0[bB]/.test(text)) {
      try { return BigInt('0b' + text.slice(2)).toString(10); }
      catch (_) { fail('invalid binary numeric literal', position); }
    }
    if (/^0[xX]/.test(text) && /\./.test(text) && /[pP]/i.test(text)) {
      fail('hexadecimal floating-point literals are not supported by the mandatory VM compiler; use a decimal literal', position);
    }
    if (/^(?:0[xX][0-9a-fA-F]+|(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)(?:[eE][+-]?\d+)?$/.test(text)) {
      return text;
    }
    if (/^0[xX][0-9a-fA-F]+$/.test(text)) return text;
    fail('malformed numeric literal', position);
  }

  function tokenize(source) {
    const tokens = [];
    const operators = ['...', '..=', '<<=', '>>=', '//=', '==', '~=', '<=', '>=', '::', '//', '..', '<<', '>>', '+=', '-=', '*=', '/=', '%=', '^=', '&=', '|=', '->', '&&', '||', '??', '?.'];
    let cursor = 0;
    const push = (type, value, pos) => {
      tokens.push({ type, value, pos });
      if (tokens.length > MAX_TOKENS) fail('source exceeds the 500,000-token VM processing limit', pos);
    };
    while (cursor < source.length) {
      const ch = source[cursor];
      if (/\s/.test(ch)) { cursor += 1; continue; }
      if (source.startsWith('--', cursor)) {
        const long = source[cursor + 2] === '[' ? readLongString(source, cursor + 2, true) : null;
        if (long) cursor = long.end;
        else {
          cursor += 2;
          while (cursor < source.length && source[cursor] !== '\n' && source[cursor] !== '\r') cursor += 1;
        }
        continue;
      }
      const long = ch === '[' ? readLongString(source, cursor, false) : null;
      if (long) { push('string', long.value, cursor); cursor = long.end; continue; }
      if (ch === '"' || ch === "'") {
        const literal = readQuotedString(source, cursor);
        push('string', literal.value, cursor);
        cursor = literal.end;
        continue;
      }
      if (ch === '`') fail('Luau interpolated strings are not supported by the mandatory VM compiler; no output was generated', cursor);
      if (/[A-Za-z_]/.test(ch)) {
        const start = cursor++;
        while (cursor < source.length && /[A-Za-z0-9_]/.test(source[cursor])) cursor += 1;
        push('id', source.slice(start, cursor), start);
        continue;
      }
      if (/[0-9]/.test(ch) || (ch === '.' && /[0-9]/.test(source[cursor + 1] || ''))) {
        const start = cursor;
        NUMBER_TOKEN_RE.lastIndex = cursor;
        const match = NUMBER_TOKEN_RE.exec(source);
        if (!match) fail('malformed numeric literal', start);
        const raw = match[0];
        const after = source[start + raw.length] || '';
        if (after === '.' && /[0-9]/.test(source[start + raw.length + 1] || '')) fail('malformed numeric literal', start);
        if (/[A-Za-z_]/.test(after)) fail('invalid character following numeric literal', start + raw.length);
        push('number', normalizeNumber(raw, start), start);
        cursor += raw.length;
        continue;
      }
      const op = operators.find((candidate) => source.startsWith(candidate, cursor));
      if (op) { push('sym', op, cursor); cursor += op.length; continue; }
      if ('+-*/%^#&|~<>=(){}[];:,.'.includes(ch)) { push('sym', ch, cursor); cursor += 1; continue; }
      fail('unsupported character ' + JSON.stringify(ch), cursor);
    }
    push('eof', '<eof>', source.length);
    return tokens;
  }

  const BINARY_PRECEDENCE = new Map([
    ['or', 1], ['and', 2],
    ['<', 3], ['>', 3], ['<=', 3], ['>=', 3], ['~=', 3], ['==', 3],
    ['|', 4], ['~', 5], ['&', 6], ['<<', 7], ['>>', 7],
    ['..', 8], ['+', 9], ['-', 9], ['*', 10], ['/', 10], ['%', 10], ['//', 10], ['^', 12]
  ]);

  class Parser {
    constructor(source) {
      this.source = source;
      this.tokens = tokenize(source);
      this.index = 0;
      this.nesting = 0;
      for (let i = 0; i < this.tokens.length; i += 1) {
        const token = this.tokens[i];
        if (token.type === 'sym' && token.value === '::') fail('labels and goto are not supported in VM mode', token.pos);
        if (token.type === 'id' && token.value === 'goto') fail('goto is not supported in VM mode', token.pos);
        if (token.type === 'id' && token.value === 'export' && this.tokens[i + 1]?.value === 'type') fail('Luau type declarations are not supported in VM mode', token.pos);
        if (token.type === 'id' && token.value === 'type' && this.tokens[i + 1]?.type === 'id' && this.tokens[i + 2]?.value === '=') fail('Luau type declarations are not supported in VM mode', token.pos);
      }
      for (const token of this.tokens) {
        if (token.type === 'id' && ['load', 'loadstring', 'dofile'].includes(token.value)) {
          fail('dynamic source loading (' + token.value + ') is not supported because code loaded at runtime would bypass whole-source VM compilation; compile the loaded source separately and call its protected output', token.pos);
        }
      }
    }
    peek(offset = 0) { return this.tokens[Math.min(this.index + offset, this.tokens.length - 1)]; }
    at(value) { return this.peek().value === value; }
    take() { return this.tokens[this.index++]; }
    expect(value) {
      if (!this.at(value)) fail('expected ' + JSON.stringify(value) + ', found ' + JSON.stringify(this.peek().value), this.peek().pos);
      return this.take();
    }
    identifier() {
      const token = this.peek();
      if (token.type !== 'id' || ['and', 'break', 'do', 'else', 'elseif', 'end', 'false', 'for', 'function', 'if', 'in', 'local', 'nil', 'not', 'or', 'repeat', 'return', 'then', 'true', 'until', 'while', 'continue'].includes(token.value)) {
        fail('expected an identifier, found ' + JSON.stringify(token.value), token.pos);
      }
      return this.take().value;
    }
    guard(fn) {
      this.nesting += 1;
      if (this.nesting > MAX_NESTING) fail('syntax nesting exceeds the VM safety limit', this.peek().pos);
      try { return fn(); } finally { this.nesting -= 1; }
    }
    parse() {
      const body = this.block(new Set(['<eof>']));
      this.expect('<eof>');
      return { type: 'Chunk', body };
    }
    block(stoppers) {
      const body = [];
      while (!this.at('<eof>') && !stoppers.has(this.peek().value)) {
        if (this.at(';')) { this.take(); continue; }
        if (this.at('::')) fail('labels and goto are not supported in VM mode', this.peek().pos);
        const statement = this.statement();
        body.push(statement);
        if (statement.type === 'Return') {
          if (this.at(';')) this.take();
          if (!this.at('<eof>') && !stoppers.has(this.peek().value)) {
            fail('return must be the final statement in its block', this.peek().pos);
          }
          break;
        }
      }
      return body;
    }
    statement() {
      return this.guard(() => {
        if (this.at('local')) {
          this.take();
          if (this.at('function')) {
            this.take();
            const name = this.identifier();
            const fn = this.functionBody(false);
            return { type: 'LocalFunction', name, fn };
          }
          const names = [this.identifier()];
          while (this.at(',')) { this.take(); names.push(this.identifier()); }
          if (this.at('<')) fail('local variable attributes/type annotations are not supported in VM mode', this.peek().pos);
          const values = this.at('=') ? (this.take(), this.expressionList()) : [];
          return { type: 'Local', names, values };
        }
        if (this.at('function')) {
          this.take();
          let target = { type: 'Name', name: this.identifier() };
          while (this.at('.') || this.at(':')) {
            const sep = this.take().value;
            const name = this.identifier();
            target = { type: 'Index', base: target, key: { type: 'String', value: name } };
            if (sep === ':') {
              const fn = this.functionBody(true);
              return { type: 'Assign', targets: [target], values: [fn] };
            }
          }
          const fn = this.functionBody(false);
          return { type: 'Assign', targets: [target], values: [fn] };
        }
        if (this.at('if')) {
          this.take();
          const branches = [];
          let condition = this.expression();
          this.expect('then');
          branches.push({ condition, body: this.block(new Set(['elseif', 'else', 'end'])) });
          while (this.at('elseif')) {
            this.take();
            condition = this.expression();
            this.expect('then');
            branches.push({ condition, body: this.block(new Set(['elseif', 'else', 'end'])) });
          }
          const otherwise = this.at('else') ? (this.take(), this.block(new Set(['end']))) : null;
          this.expect('end');
          return { type: 'If', branches, otherwise };
        }
        if (this.at('while')) {
          this.take();
          const condition = this.expression();
          this.expect('do');
          const body = this.block(new Set(['end']));
          this.expect('end');
          return { type: 'While', condition, body };
        }
        if (this.at('repeat')) {
          this.take();
          const body = this.block(new Set(['until']));
          this.expect('until');
          const condition = this.expression();
          return { type: 'Repeat', body, condition };
        }
        if (this.at('do')) {
          this.take();
          const body = this.block(new Set(['end']));
          this.expect('end');
          return { type: 'Do', body };
        }
        if (this.at('for')) {
          this.take();
          const names = [this.identifier()];
          while (this.at(',')) { this.take(); names.push(this.identifier()); }
          if (this.at('=')) {
            if (names.length !== 1) fail('numeric for loops require exactly one control variable', this.peek().pos);
            this.take();
            const initial = this.expression();
            this.expect(',');
            const limit = this.expression();
            const step = this.at(',') ? (this.take(), this.expression()) : { type: 'Number', value: '1' };
            this.expect('do');
            const body = this.block(new Set(['end']));
            this.expect('end');
            return { type: 'NumericFor', name: names[0], initial, limit, step, body };
          }
          this.expect('in');
          const values = this.expressionList();
          this.expect('do');
          const body = this.block(new Set(['end']));
          this.expect('end');
          return { type: 'GenericFor', names, values, body };
        }
        if (this.at('break')) { this.take(); return { type: 'Break' }; }
        if (this.at('continue')) { this.take(); return { type: 'Continue' }; }
        if (this.at('return')) {
          this.take();
          const endTokens = new Set(['<eof>', ';', 'end', 'else', 'elseif', 'until']);
          const values = endTokens.has(this.peek().value) ? [] : this.expressionList();
          return { type: 'Return', values };
        }
        if (this.at('goto')) fail('goto is not supported in VM mode', this.peek().pos);
        if (this.at('export') && this.peek(1).value === 'type') fail('Luau type declarations are not supported in VM mode', this.peek().pos);
        const first = this.prefixExpression();
        const compoundOperators = new Set(['+=', '-=', '*=', '/=', '//=', '%=', '^=', '..=']);
        if (this.at(',') || this.at('=') || compoundOperators.has(this.peek().value) || ['&=', '|=', '<<=', '>>='].includes(this.peek().value)) {
          const targets = [first];
          while (this.at(',')) { this.take(); targets.push(this.prefixExpression()); }
          const assignment = this.take();
          for (const target of targets) if (!['Name', 'Index'].includes(target.type)) fail('assignment target is not a variable', assignment.pos);
          if (assignment.value !== '=') {
            if (!compoundOperators.has(assignment.value)) fail('compound operator ' + JSON.stringify(assignment.value) + ' is not supported by the mandatory VM instruction set; supported operators are +=, -=, *=, /=, //=, %=, ^=, and ..=', assignment.pos);
            if (targets.length !== 1) fail('compound assignment requires exactly one target', assignment.pos);
            return { type: 'CompoundAssign', target: targets[0], op: assignment.value.slice(0, -1), value: this.expression(), pos: assignment.pos };
          }
          const values = this.expressionList();
          return { type: 'Assign', targets, values };
        }
        if (first.type !== 'Call' && first.type !== 'MethodCall') fail('only function calls are valid standalone expressions', this.peek().pos);
        return { type: 'CallStatement', expression: first };
      });
    }
    expressionList() {
      const values = [this.expression()];
      while (this.at(',')) { this.take(); values.push(this.expression()); }
      return values;
    }
    expression(minPrecedence = 0) {
      return this.guard(() => {
        let left;
        const firstToken = this.peek();
        const unary = (firstToken.type === 'id' && firstToken.value === 'not')
          || (firstToken.type === 'sym' && ['-', '#', '~'].includes(firstToken.value));
        if (unary) {
          const op = this.take().value;
          left = { type: 'Unary', op, value: this.expression(11) };
        } else {
          left = this.simpleExpression();
        }
        while (true) {
          const nextToken = this.peek();
          const op = nextToken.value;
          const validOperatorToken = nextToken.type === 'sym' || (nextToken.type === 'id' && (op === 'and' || op === 'or'));
          const precedence = validOperatorToken ? BINARY_PRECEDENCE.get(op) : undefined;
          if (precedence === undefined || precedence < minPrecedence) break;
          const token = this.take();
          const rightAssociative = op === '^' || op === '..';
          const right = this.expression(precedence + (rightAssociative ? 0 : 1));
          left = { type: 'Binary', op, left, right, pos: token.pos };
        }
        return left;
      });
    }
    simpleExpression() {
      const token = this.peek();
      if (token.type === 'number') { this.take(); return { type: 'Number', value: token.value }; }
      if (token.type === 'string') { this.take(); return { type: 'String', value: token.value }; }
      if (this.at('nil')) { this.take(); return { type: 'Nil' }; }
      if (this.at('true') || this.at('false')) return { type: 'Boolean', value: this.take().value === 'true' };
      if (this.at('...')) { this.take(); return { type: 'Vararg', pos: token.pos }; }
      if (this.at('function')) { this.take(); return this.functionBody(false); }
      if (this.at('if')) return this.ifExpression();
      if (this.at('{')) return this.tableConstructor();
      return this.prefixExpression();
    }
    ifExpression() {
      this.expect('if');
      const branches = [];
      let condition = this.expression();
      this.expect('then');
      let value = this.expression();
      branches.push({ condition, value });
      while (this.at('elseif')) {
        this.take();
        condition = this.expression();
        this.expect('then');
        value = this.expression();
        branches.push({ condition, value });
      }
      this.expect('else');
      const otherwise = this.expression();
      return { type: 'IfExpression', branches, otherwise };
    }
    prefixExpression() {
      let node;
      if (this.peek().type === 'id' && !['and', 'break', 'do', 'else', 'elseif', 'end', 'false', 'for', 'function', 'if', 'in', 'local', 'nil', 'not', 'or', 'repeat', 'return', 'then', 'true', 'until', 'while', 'continue'].includes(this.peek().value)) {
        node = { type: 'Name', name: this.take().value };
      } else if (this.at('(')) {
        this.take();
        node = { type: 'Group', value: this.expression() };
        this.expect(')');
      } else {
        fail('expected an expression, found ' + JSON.stringify(this.peek().value), this.peek().pos);
      }
      while (true) {
        if (this.at('[')) {
          this.take(); const key = this.expression(); this.expect(']');
          node = { type: 'Index', base: node, key };
        } else if (this.at('.')) {
          this.take(); const name = this.identifier();
          node = { type: 'Index', base: node, key: { type: 'String', value: name } };
        } else if (this.at(':')) {
          this.take(); const name = this.identifier();
          const args = this.callArguments();
          node = { type: 'MethodCall', base: node, name, args };
        } else if (this.at('(') || this.at('{') || this.peek().type === 'string') {
          const args = this.callArguments();
          node = { type: 'Call', callee: node, args };
        } else if (this.at('::')) {
          fail('Luau type casts are not supported by the mandatory VM compiler; no output was generated', this.peek().pos);
        } else break;
      }
      return node;
    }
    callArguments() {
      if (this.at('(')) {
        this.take();
        const args = this.at(')') ? [] : this.expressionList();
        this.expect(')');
        return args;
      }
      if (this.at('{')) return [this.tableConstructor()];
      if (this.peek().type === 'string') return [{ type: 'String', value: this.take().value }];
      fail('expected function call arguments', this.peek().pos);
    }
    tableConstructor() {
      this.expect('{');
      const fields = [];
      while (!this.at('}')) {
        if (this.at('<eof>')) fail('unterminated table constructor', this.peek().pos);
        if (this.at('[')) {
          this.take(); const key = this.expression(); this.expect(']'); this.expect('=');
          fields.push({ kind: 'keyed', key, value: this.expression() });
        } else if (this.peek().type === 'id' && this.peek(1).value === '=') {
          const key = this.take().value; this.take();
          fields.push({ kind: 'keyed', key: { type: 'String', value: key }, value: this.expression() });
        } else {
          fields.push({ kind: 'list', value: this.expression() });
        }
        if (this.at(',') || this.at(';')) this.take();
        else if (!this.at('}')) fail('expected comma, semicolon, or closing brace in table constructor', this.peek().pos);
      }
      this.expect('}');
      return { type: 'Table', fields };
    }
    functionBody(method) {
      this.expect('(');
      const params = [];
      let vararg = false;
      if (!this.at(')')) {
        if (this.at('...')) { this.take(); vararg = true; }
        else {
          params.push(this.identifier());
          while (this.at(',')) {
            this.take();
            if (this.at('...')) { this.take(); vararg = true; break; }
            params.push(this.identifier());
          }
        }
      }
      this.expect(')');
      if (method) params.unshift('self');
      const body = this.block(new Set(['end']));
      this.expect('end');
      return { type: 'Function', params, vararg, body };
    }
  }

  const OPCODES = [
    'PUSH_CONST', 'PUSH_NIL', 'GET_LOCAL', 'PUSH_LOCAL_REF', 'GET_GLOBAL', 'PUSH_GLOBAL_REF', 'GET_ENV_LOCAL', 'PUSH_ENV_LOCAL_REF', 'GET_INDEX', 'PUSH_INDEX_REF', 'PREP_METHOD',
    'STORE_REF', 'DUP_REF_GET', 'STORE_REFS', 'STORE_LOCALS', 'MAKE_CLOSURE', 'CALL', 'CALL_METHOD', 'PACK', 'VARARG', 'POP', 'FIRST', 'UNARY', 'BINARY',
    'JUMP', 'JUMP_FALSE', 'AND_JUMP', 'OR_JUMP', 'ENTER_SCOPE', 'LEAVE_SCOPE', 'UNWIND', 'RESET_SCOPE', 'NEW_TABLE', 'TABLE_KEY', 'TABLE_LIST', 'RETURN', 'FOR_INIT', 'FOR_NEXT',
    'GENERIC_INIT', 'GENERIC_NEXT'
  ];
  const BINARY_OPS = new Map([['+', 1], ['-', 2], ['*', 3], ['/', 4], ['%', 5], ['^', 6], ['..', 7], ['==', 8], ['~=', 9], ['<', 10], ['<=', 11], ['>', 12], ['>=', 13], ['//', 14]]);
  const UNARY_OPS = new Map([['-', 1], ['not', 2], ['#', 3]]);

  class Scope {
    constructor(parent, owner) { this.parent = parent || null; this.owner = owner; this.names = new Map(); this.nextSlot = 0; }
  }

  class FunctionCompiler {
    constructor(allProtos, parentCompiler, parentScope, node, isChunk = false) {
      this.protos = allProtos;
      this.parentCompiler = parentCompiler;
      this.protoIndex = allProtos.length;
      this.proto = { code: [], constants: [], params: 0, paramSlots: [], vararg: false, slots: 0 };
      allProtos.push(this.proto);
      this.node = node;
      this.isChunk = isChunk;
      this.scope = new Scope(parentScope, this);
      this.loops = [];
      this.constMap = new Map();
      this.nextStateId = 0;
      if (node && !isChunk) {
        this.proto.params = node.params.length;
        this.proto.vararg = !!node.vararg;
        for (const name of node.params) this.proto.paramSlots.push(this.declare(name));
      } else {
        this.proto.params = 0;
        this.proto.vararg = true;
      }
    }
    declare(name) {
      const slot = ++this.scope.nextSlot;
      this.scope.names.set(name, { name, slot, owner: this });
      this.proto.slots += 1;
      return slot;
    }
    resolve(name) {
      let depth = 0;
      for (let scope = this.scope; scope; scope = scope.parent, depth += 1) {
        const binding = scope.names.get(name);
        if (binding) return { kind: 'local', depth, slot: binding.slot };
      }
      if (name !== '_ENV') {
        depth = 0;
        for (let scope = this.scope; scope; scope = scope.parent, depth += 1) {
          const environment = scope.names.get('_ENV');
          if (environment) return { kind: 'environmentLocal', depth, slot: environment.slot, name };
        }
      }
      return { kind: 'global', name };
    }
    scopeDistance(target) {
      let depth = 0;
      for (let scope = this.scope; scope && scope !== target; scope = scope.parent) depth += 1;
      let scope = this.scope;
      while (scope && scope !== target) scope = scope.parent;
      if (!scope) fail('internal compiler error: loop scope is not an ancestor');
      return depth;
    }
    emit(op, ...args) {
      const instruction = { op, args };
      this.proto.code.push(instruction);
      return this.proto.code.length; // 1-based PC after the new instruction
    }
    patch(instructionPc, operandIndex, value) {
      const ins = this.proto.code[instructionPc - 1];
      if (!ins) throw new Error('LuaRN VM internal compiler error: invalid jump patch.');
      ins.args[operandIndex] = value;
    }
    constant(value, type = typeof value) {
      const key = type + ':' + (type === 'string' ? value : String(value));
      const prior = this.constMap.get(key);
      if (prior !== undefined) return prior;
      const index = this.proto.constants.length + 1;
      this.proto.constants.push({ value, type });
      this.constMap.set(key, index);
      return index;
    }
    compileExpression(node, allowMulti = false) {
      switch (node.type) {
        case 'Number': this.emit('PUSH_CONST', this.constant(node.value, 'number')); return;
        case 'String': this.emit('PUSH_CONST', this.constant(node.value, 'string')); return;
        case 'Boolean': this.emit('PUSH_CONST', this.constant(node.value, 'boolean')); return;
        case 'Nil': this.emit('PUSH_NIL'); return;
        case 'Name': {
          const binding = this.resolve(node.name);
          if (binding.kind === 'local') this.emit('GET_LOCAL', binding.depth, binding.slot);
          else if (binding.kind === 'environmentLocal') this.emit('GET_ENV_LOCAL', binding.depth, binding.slot, this.constant(binding.name, 'string'));
          else this.emit('GET_GLOBAL', this.constant(binding.name, 'string'));
          return;
        }
        case 'Group': this.compileExpression(node.value, false); return;
        case 'Index':
          this.compileExpression(node.base, false);
          this.compileExpression(node.key, false);
          this.emit('GET_INDEX');
          return;
        case 'Unary': {
          const op = UNARY_OPS.get(node.op);
          if (!op) fail('unary operator ' + JSON.stringify(node.op) + ' is not supported in VM mode', node.pos);
          this.compileExpression(node.value, false);
          this.emit('UNARY', op);
          return;
        }
        case 'Binary': {
          if (node.op === 'and' || node.op === 'or') {
            this.compileExpression(node.left, false);
            const jump = this.emit(node.op === 'and' ? 'AND_JUMP' : 'OR_JUMP', 0);
            this.compileExpression(node.right, false);
            this.patch(jump, 0, this.proto.code.length + 1);
            return;
          }
          const op = BINARY_OPS.get(node.op);
          if (!op) fail('binary operator ' + JSON.stringify(node.op) + ' is not supported in VM mode', node.pos);
          this.compileExpression(node.left, false);
          this.compileExpression(node.right, false);
          this.emit('BINARY', op);
          return;
        }
        case 'IfExpression': {
          const endJumps = [];
          for (const branch of node.branches) {
            this.compileExpression(branch.condition, false);
            const nextBranch = this.emit('JUMP_FALSE', 0);
            this.compileExpression(branch.value, allowMulti);
            endJumps.push(this.emit('JUMP', 0));
            this.patch(nextBranch, 0, this.proto.code.length + 1);
          }
          this.compileExpression(node.otherwise, allowMulti);
          const end = this.proto.code.length + 1;
          for (const jump of endJumps) this.patch(jump, 0, end);
          return;
        }
        case 'Call':
          this.compileExpression(node.callee, false);
          this.compileArguments(node.args);
          this.emit('CALL');
          if (!allowMulti) this.emit('FIRST');
          return;
        case 'MethodCall':
          // Lua evaluates the method lookup before evaluating the argument list.
          // Preserve the original function even if an argument mutates the field.
          this.compileExpression(node.base, false);
          this.emit('PREP_METHOD', this.constant(node.name, 'string'));
          this.compileArguments(node.args);
          this.emit('CALL_METHOD');
          if (!allowMulti) this.emit('FIRST');
          return;
        case 'Vararg':
          if (!this.proto.vararg) fail('vararg expression used inside a non-vararg function', node.pos);
          this.emit('VARARG');
          if (!allowMulti) this.emit('FIRST');
          return;
        case 'Table': {
          this.emit('NEW_TABLE');
          let listIndex = 0;
          node.fields.forEach((field, index) => {
            if (field.kind === 'keyed') {
              this.compileExpression(field.key, false);
              this.compileExpression(field.value, false);
              this.emit('TABLE_KEY');
            } else {
              listIndex += 1;
              const expand = index === node.fields.length - 1;
              this.compileExpression(field.value, expand);
              this.emit('TABLE_LIST', listIndex, expand ? 1 : 0);
            }
          });
          return;
        }
        case 'Function': {
          const child = new FunctionCompiler(this.protos, this, this.scope, node, false);
          child.compileBody(node.body, false);
          this.emit('MAKE_CLOSURE', child.protoIndex + 1);
          return;
        }
        default: fail('internal compiler received unsupported expression node ' + node.type);
      }
    }
    compileArguments(args) {
      args.forEach((argument, index) => this.compileExpression(argument, index === args.length - 1));
      this.emit('PACK', args.length, args.length ? 1 : 0);
    }
    compileReference(node) {
      if (node.type === 'Name') {
        const binding = this.resolve(node.name);
        if (binding.kind === 'local') this.emit('PUSH_LOCAL_REF', binding.depth, binding.slot);
        else if (binding.kind === 'environmentLocal') this.emit('PUSH_ENV_LOCAL_REF', binding.depth, binding.slot, this.constant(binding.name, 'string'));
        else this.emit('PUSH_GLOBAL_REF', this.constant(binding.name, 'string'));
        return;
      }
      if (node.type === 'Index') {
        this.compileExpression(node.base, false);
        this.compileExpression(node.key, false);
        this.emit('PUSH_INDEX_REF');
        return;
      }
      fail('invalid assignment target in VM mode');
    }
    compileValues(values) {
      values.forEach((value, index) => this.compileExpression(value, index === values.length - 1));
      this.emit('PACK', values.length, values.length ? 1 : 0);
    }
    compileBlock(body, newScope = true) {
      const oldScope = this.scope;
      if (newScope) { this.emit('ENTER_SCOPE'); this.scope = new Scope(oldScope, this); }
      for (const statement of body) this.compileStatement(statement);
      if (newScope) { this.emit('LEAVE_SCOPE'); this.scope = oldScope; }
    }
    compileStatement(node) {
      switch (node.type) {
        case 'Local': {
          // Initializers compile before the new names enter scope, matching Lua's visibility rule.
          this.compileValues(node.values);
          const slots = node.names.map((name) => this.declare(name));
          this.emit('STORE_LOCALS', slots.length, ...slots);
          return;
        }
        case 'LocalFunction': {
          const slot = this.declare(node.name);
          const child = new FunctionCompiler(this.protos, this, this.scope, node.fn, false);
          child.compileBody(node.fn.body, false);
          this.emit('PUSH_LOCAL_REF', 0, slot);
          this.emit('MAKE_CLOSURE', child.protoIndex + 1);
          this.emit('STORE_REF');
          return;
        }
        case 'CompoundAssign': {
          this.compileReference(node.target);
          this.emit('DUP_REF_GET');
          this.compileExpression(node.value, false);
          const op = BINARY_OPS.get(node.op);
          if (!op) fail('compound operator ' + JSON.stringify(node.op) + ' is not supported in VM mode', node.pos);
          this.emit('BINARY', op);
          this.emit('STORE_REF');
          return;
        }
        case 'Assign': {
          for (const target of node.targets) this.compileReference(target);
          this.compileValues(node.values);
          this.emit('STORE_REFS', node.targets.length);
          return;
        }
        case 'CallStatement':
          this.compileExpression(node.expression, true);
          this.emit('POP');
          return;
        case 'Return':
          this.compileValues(node.values);
          this.emit('RETURN');
          return;
        case 'Do': this.compileBlock(node.body, true); return;
        case 'If': {
          const endJumps = [];
          for (const branch of node.branches) {
            this.compileExpression(branch.condition, false);
            const nextBranch = this.emit('JUMP_FALSE', 0);
            this.compileBlock(branch.body, true);
            endJumps.push(this.emit('JUMP', 0));
            this.patch(nextBranch, 0, this.proto.code.length + 1);
          }
          if (node.otherwise) this.compileBlock(node.otherwise, true);
          const end = this.proto.code.length + 1;
          for (const jump of endJumps) this.patch(jump, 0, end);
          return;
        }
        case 'While': {
          const conditionPc = this.proto.code.length + 1;
          this.compileExpression(node.condition, false);
          const leave = this.emit('JUMP_FALSE', 0);
          const loop = { breaks: [], continues: [], continueTarget: conditionPc, breakScope: this.scope, continueScope: this.scope };
          this.loops.push(loop);
          this.compileBlock(node.body, true);
          this.emit('JUMP', conditionPc);
          const end = this.proto.code.length + 1;
          this.patch(leave, 0, end);
          for (const jump of loop.breaks) this.patch(jump, 0, end);
          for (const jump of loop.continues) this.patch(jump, 0, loop.continueTarget);
          this.loops.pop();
          return;
        }
        case 'Repeat': {
          const oldScope = this.scope;
          this.emit('ENTER_SCOPE');
          this.scope = new Scope(oldScope, this);
          const bodyPc = this.proto.code.length + 1;
          const loop = { breaks: [], continues: [], continueTarget: 0, breakScope: oldScope, continueScope: this.scope };
          this.loops.push(loop);
          this.compileBlock(node.body, false);
          const conditionPc = this.proto.code.length + 1;
          loop.continueTarget = conditionPc;
          for (const jump of loop.continues) this.patch(jump, 0, conditionPc);
          this.compileExpression(node.condition, false);
          const repeatAgain = this.emit('JUMP_FALSE', 0);
          this.emit('LEAVE_SCOPE');
          const skipReset = this.emit('JUMP', 0);
          const resetPc = this.proto.code.length + 1;
          this.patch(repeatAgain, 0, resetPc);
          this.emit('RESET_SCOPE');
          this.emit('JUMP', bodyPc);
          const end = this.proto.code.length + 1;
          this.patch(skipReset, 0, end);
          for (const jump of loop.breaks) this.patch(jump, 0, end);
          this.loops.pop();
          this.scope = oldScope;
          return;
        }
        case 'NumericFor': {
          this.compileExpression(node.initial, false);
          this.compileExpression(node.limit, false);
          this.compileExpression(node.step, false);
          this.emit('PACK', 3, 0);
          const oldScope = this.scope;
          this.emit('ENTER_SCOPE');
          this.scope = new Scope(oldScope, this);
          const slot = this.declare(node.name);
          const stateId = ++this.nextStateId;
          const init = this.emit('FOR_INIT', slot, stateId, 0);
          const bodyPc = this.proto.code.length + 1;
          const loop = { breaks: [], continues: [], continueTarget: 0, breakScope: oldScope, continueScope: this.scope };
          this.loops.push(loop);
          this.compileBlock(node.body, true);
          loop.continueTarget = this.proto.code.length + 1;
          for (const jump of loop.continues) this.patch(jump, 0, loop.continueTarget);
          const forNext = this.emit('FOR_NEXT', slot, stateId, bodyPc, 0);
          const cleanupPc = this.proto.code.length + 1;
          this.patch(init, 2, cleanupPc);
          this.patch(forNext, 3, cleanupPc);
          const afterCleanup = cleanupPc + 1;
          for (const jump of loop.breaks) this.patch(jump, 0, afterCleanup);
          this.loops.pop();
          this.emit('LEAVE_SCOPE');
          this.scope = oldScope;
          return;
        }
        case 'GenericFor': {
          this.compileValues(node.values);
          const oldScope = this.scope;
          this.emit('ENTER_SCOPE');
          this.scope = new Scope(oldScope, this);
          const slots = node.names.map((name) => this.declare(name));
          const stateId = ++this.nextStateId;
          const bodyPc = this.proto.code.length + 3;
          const init = this.emit('GENERIC_INIT', stateId, slots.length, ...slots, 0);
          const loop = { breaks: [], continues: [], continueTarget: 0, breakScope: oldScope, continueScope: this.scope };
          this.loops.push(loop);
          const nextPc = this.emit('GENERIC_NEXT', stateId, slots.length, ...slots, bodyPc, 0);
          loop.continueTarget = nextPc;
          this.compileBlock(node.body, true);
          this.emit('JUMP', nextPc);
          const cleanupPc = this.proto.code.length + 1;
          this.patch(init, initArgsTargetIndex(slots.length), cleanupPc);
          this.patch(nextPc, slots.length + 3, cleanupPc);
          const afterCleanup = cleanupPc + 1;
          for (const jump of loop.breaks) this.patch(jump, 0, afterCleanup);
          for (const jump of loop.continues) this.patch(jump, 0, nextPc);
          this.loops.pop();
          this.emit('LEAVE_SCOPE');
          this.scope = oldScope;
          return;
        }
        case 'Break':
          if (!this.loops.length) fail('break used outside a loop');
          { const loop = this.loops[this.loops.length - 1]; this.emit('UNWIND', this.scopeDistance(loop.breakScope)); loop.breaks.push(this.emit('JUMP', 0)); }
          return;
        case 'Continue':
          if (!this.loops.length) fail('continue used outside a loop');
          { const loop = this.loops[this.loops.length - 1]; this.emit('UNWIND', this.scopeDistance(loop.continueScope)); loop.continues.push(this.emit('JUMP', 0)); }
          return;
        default: fail('internal compiler received unsupported statement node ' + node.type);
      }
    }
    compileBody(body, addScope = true) {
      this.compileBlock(body, addScope);
      this.emit('PACK', 0, 0);
      this.emit('RETURN');
    }
  }

  function initArgsTargetIndex(slotCount) {
    return slotCount + 2;
  }

  const FIXED_OPERAND_COUNTS = new Map([
    ['PUSH_CONST', 1], ['PUSH_NIL', 0], ['GET_LOCAL', 2], ['PUSH_LOCAL_REF', 2],
    ['GET_GLOBAL', 1], ['PUSH_GLOBAL_REF', 1], ['GET_ENV_LOCAL', 3], ['PUSH_ENV_LOCAL_REF', 3], ['GET_INDEX', 0], ['PUSH_INDEX_REF', 0],
    ['PREP_METHOD', 1], ['STORE_REF', 0], ['DUP_REF_GET', 0], ['MAKE_CLOSURE', 1],
    ['CALL', 0], ['CALL_METHOD', 0], ['PACK', 2], ['VARARG', 0], ['POP', 0], ['FIRST', 0],
    ['UNARY', 1], ['BINARY', 1], ['JUMP', 1], ['JUMP_FALSE', 1], ['AND_JUMP', 1],
    ['OR_JUMP', 1], ['ENTER_SCOPE', 0], ['LEAVE_SCOPE', 0], ['UNWIND', 1],
    ['RESET_SCOPE', 0], ['NEW_TABLE', 0], ['TABLE_KEY', 0], ['TABLE_LIST', 2],
    ['RETURN', 0], ['FOR_INIT', 3], ['FOR_NEXT', 4]
  ]);

  function validatePrototypes(protos) {
    if (!Array.isArray(protos) || protos.length < 1 || protos.length > 10000) {
      fail('source generates an invalid or excessive VM prototype set');
    }
    let instructionCount = 0;
    let constantCount = 0;
    const maximumSlots = protos.reduce((maximum, proto) => Math.max(maximum, proto && Number.isSafeInteger(proto.slots) ? proto.slots : 0), 0);
    const integer = (value) => Number.isSafeInteger(value);
    const checkTarget = (target, codeLength) => {
      if (!integer(target) || target < 1 || target > codeLength) {
        fail('internal compiler produced an invalid VM control-flow target');
      }
    };

    for (let protoIndex = 0; protoIndex < protos.length; protoIndex += 1) {
      const proto = protos[protoIndex];
      if (!proto || !Array.isArray(proto.code) || !Array.isArray(proto.constants) ||
          !Array.isArray(proto.paramSlots) || !integer(proto.params) || proto.params < 0 ||
          !integer(proto.slots) || proto.slots < 0 || typeof proto.vararg !== 'boolean' ||
          proto.paramSlots.length !== proto.params) {
        fail('internal compiler produced invalid VM prototype metadata');
      }
      const codeLength = proto.code.length;
      if (codeLength < 2 || codeLength > 500000) {
        fail('a VM prototype exceeds the 500,000-instruction safety limit');
      }
      instructionCount += codeLength;
      constantCount += proto.constants.length;
      if (instructionCount > 500000) fail('compiled program exceeds the 500,000-instruction safety limit');
      if (constantCount > 500000) fail('compiled program exceeds the 500,000-constant safety limit');

      for (const slot of proto.paramSlots) {
        if (!integer(slot) || slot < 1 || slot > maximumSlots) {
          fail('internal compiler produced an invalid VM parameter slot');
        }
      }
      for (const constant of proto.constants) {
        if (!constant || !['string', 'number', 'boolean'].includes(constant.type)) {
          fail('internal compiler produced an unsupported VM constant');
        }
        if (constant.type === 'string' && typeof constant.value !== 'string') {
          fail('internal compiler produced an invalid string constant');
        }
        if (constant.type === 'number' && typeof constant.value !== 'string') {
          fail('internal compiler produced an invalid numeric constant');
        }
        if (constant.type === 'boolean' && typeof constant.value !== 'boolean') {
          fail('internal compiler produced an invalid boolean constant');
        }
      }

      for (const instruction of proto.code) {
        if (!instruction || !OPCODES.includes(instruction.op) || !Array.isArray(instruction.args)) {
          fail('internal compiler produced an invalid VM instruction');
        }
        const args = instruction.args;
        const fixedCount = FIXED_OPERAND_COUNTS.get(instruction.op);
        if (fixedCount !== undefined && args.length !== fixedCount) {
          fail('internal compiler produced an invalid VM instruction operand count');
        }
        if (instruction.op === 'STORE_LOCALS' && (args.length < 2 || args[0] !== args.length - 1)) {
          fail('internal compiler produced an invalid local-store instruction');
        }
        if (instruction.op === 'STORE_REFS' && (args.length !== 1 || !integer(args[0]) || args[0] < 1)) {
          fail('internal compiler produced an invalid reference-store instruction');
        }
        if (instruction.op === 'GENERIC_INIT' || instruction.op === 'GENERIC_NEXT') {
          const count = args[1];
          const expected = instruction.op === 'GENERIC_INIT' ? count + 3 : count + 4;
          if (!integer(count) || count < 1 || args.length !== expected) {
            fail('internal compiler produced an invalid generic-loop instruction');
          }
        }
        if (args.some((value) => !integer(value))) {
          fail('internal compiler produced a non-integer VM instruction operand');
        }

        if (instruction.op === 'PUSH_CONST' || instruction.op === 'GET_GLOBAL' ||
            instruction.op === 'PUSH_GLOBAL_REF' || instruction.op === 'PREP_METHOD') {
          const index = args[0];
          if (index < 1 || index > proto.constants.length) {
            fail('internal compiler produced an invalid VM constant reference');
          }
          if (instruction.op !== 'PUSH_CONST' && proto.constants[index - 1].type !== 'string') {
            fail('internal compiler produced a non-string global or method name');
          }
        }
        if (instruction.op === 'GET_ENV_LOCAL' || instruction.op === 'PUSH_ENV_LOCAL_REF') {
          const index = args[2];
          if (index < 1 || index > proto.constants.length || proto.constants[index - 1].type !== 'string') {
            fail('internal compiler produced an invalid lexical environment name');
          }
        }
        if (instruction.op === 'GET_LOCAL' || instruction.op === 'PUSH_LOCAL_REF' ||
            instruction.op === 'GET_ENV_LOCAL' || instruction.op === 'PUSH_ENV_LOCAL_REF') {
          if (args[0] < 0 || args[0] > 256 || args[1] < 1 || args[1] > maximumSlots) {
            fail('internal compiler produced an invalid VM local reference');
          }
        }
        if (instruction.op === 'MAKE_CLOSURE' && (args[0] < 1 || args[0] > protos.length)) {
          fail('internal compiler produced an invalid VM closure reference');
        }
        if (instruction.op === 'JUMP' || instruction.op === 'JUMP_FALSE' ||
            instruction.op === 'AND_JUMP' || instruction.op === 'OR_JUMP') checkTarget(args[0], codeLength);
        if (instruction.op === 'FOR_INIT') {
          if (args[0] < 1 || args[0] > proto.slots || args[1] < 1) fail('internal compiler produced invalid numeric-loop state');
          checkTarget(args[2], codeLength);
        }
        if (instruction.op === 'FOR_NEXT') {
          if (args[0] < 1 || args[0] > proto.slots || args[1] < 1) fail('internal compiler produced invalid numeric-loop state');
          checkTarget(args[2], codeLength);
          checkTarget(args[3], codeLength);
        }
        if (instruction.op === 'GENERIC_INIT' || instruction.op === 'GENERIC_NEXT') {
          const count = args[1];
          if (args[0] < 1) fail('internal compiler produced invalid generic-loop state');
          for (let index = 0; index < count; index += 1) {
            const slot = args[index + 2];
            if (slot < 1 || slot > maximumSlots) fail('internal compiler produced invalid generic-loop local slot');
          }
          if (instruction.op === 'GENERIC_INIT') checkTarget(args[count + 2], codeLength);
          else {
            checkTarget(args[count + 2], codeLength);
            checkTarget(args[count + 3], codeLength);
          }
        }
        if (instruction.op === 'UNWIND' && (args[0] < 0 || args[0] > 256)) {
          fail('internal compiler produced an invalid scope-unwind instruction');
        }
        if (instruction.op === 'PACK' && (args[0] < 0 || (args[1] !== 0 && args[1] !== 1))) {
          fail('internal compiler produced an invalid value-pack instruction');
        }
        if (instruction.op === 'TABLE_LIST' && (args[0] < 1 || (args[1] !== 0 && args[1] !== 1))) {
          fail('internal compiler produced an invalid table-constructor instruction');
        }
      }
    }
    return { instructions: instructionCount, constants: constantCount };
  }

  function luaStringLiteral(binary) {
    if (typeof binary !== 'string') throw new TypeError('LuaRN binary string serializer expects text bytes.');
    const entropy = new Uint8Array(1);
    fillEntropy(entropy);
    const quote = (entropy[0] & 1) === 0 ? '"' : "'";
    const chunks = [quote];
    for (let i = 0; i < binary.length; i += 1) {
      chunks.push('\\' + String(binary.charCodeAt(i)).padStart(3, '0'));
    }
    chunks.push(quote);
    return chunks.join('');
  }

  function luaValueLiteral(item) {
    if (item.type === 'string') return luaStringLiteral(item.value);
    if (item.type === 'number') return item.value;
    if (item.type === 'boolean') return item.value ? 'true' : 'false';
    throw new Error('LuaRN VM internal compiler error: unsupported constant type ' + item.type);
  }

  function randomOpcodeMap() {
    const order = Array.from({ length: OPCODES.length }, (_v, index) => index);
    const entropy = new Uint8Array(OPCODES.length * 4);
    for (let offset = 0; offset < entropy.length; offset += 65536) fillEntropy(entropy.subarray(offset, Math.min(offset + 65536, entropy.length)));
    for (let i = order.length - 1; i > 0; i -= 1) {
      const at = i * 4;
      const word = (((entropy[at] << 24) >>> 0) + (entropy[at + 1] << 16) + (entropy[at + 2] << 8) + entropy[at + 3]) >>> 0;
      const j = word % (i + 1);
      [order[i], order[j]] = [order[j], order[i]];
    }
    const mapping = new Map();
    order.forEach((index, pos) => mapping.set(OPCODES[index], pos + 1));
    return mapping;
  }

  const VM_HASH_MODULUS = 2147483647;
  const VM_HASH_MULTIPLIER = 33;

  function hashNumericStream(values) {
    let hash = 5381;
    let position = 0;
    for (const value of values) {
      position += 1;
      hash = (hash * VM_HASH_MULTIPLIER + Number(value) + position) % VM_HASH_MODULUS;
    }
    return hash;
  }

  function hashBinaryString(value, multiplier, includePosition) {
    let hash = 0;
    for (let i = 0; i < value.length; i += 1) {
      hash = (hash * multiplier + value.charCodeAt(i) + (includePosition ? i + 1 : 1)) % VM_HASH_MODULUS;
    }
    return hash;
  }

  function encryptVMString(value, key, constantIndex, mode, salt, seal) {
    // Per-build cipher variant selection: mixed additive, Lehmer keystream XOR,
    // or reversed quadratic additive. The runtime decoder implements the same
    // three modes keyed by a per-build constant, so no single known-plaintext
    // attack recovers every build's string pool.
    let encrypted = '';
    if (mode === 1) {
      let state = (key * 2654435761 + salt + (seal % 104729) * 19997 + constantIndex * 40503) % 2147483647;
      for (let i = 0; i < value.length; i += 1) {
        state = (state * 48271) % 2147483647;
        encrypted += String.fromCharCode(value.charCodeAt(i) ^ (state % 256));
      }
      return encrypted;
    }
    for (let i = 0; i < value.length; i += 1) {
      const position = i + 1;
      let shift;
      if (mode === 2) {
        shift = (key + salt + (seal % 104729) * 19997 + constantIndex * 7919 + (value.length - position + 1) * 104729 + ((position * constantIndex * position) % 65521)) % 256;
      } else {
        shift = (key + salt + (seal % 104729) * 19997 + constantIndex * 7919 + position * 104729 + ((position * constantIndex) % 65521)) % 256;
      }
      encrypted += String.fromCharCode((value.charCodeAt(i) + shift) % 256);
    }
    return encrypted;
  }

  function renderConstantManifest(item, storedValue) {
    if (item.type === 'string') {
      // Store hashes of the ciphertext and plaintext. This catches accidental or
      // casual modification; it is not a keyed MAC and is not claimed as one.
      return '{1,' + item.value.length + ',' + hashBinaryString(storedValue, 257, false) + ',' + hashBinaryString(storedValue, 263, true) + ',' + hashBinaryString(item.value, 257, false) + ',' + hashBinaryString(item.value, 263, true) + '}';
    }
    if (item.type === 'number') return '{2,' + storedValue + ',' + (typeof storedValue === 'number' ? 1 : 0) + '}';
    if (item.type === 'boolean') return '{3,' + storedValue + '}';
    throw new Error('LuaRN VM internal compiler error: unsupported constant manifest type ' + item.type);
  }

  function manifestDescriptor(item, storedValue) {
    if (item.type === 'string') {
      return [1, item.value.length, hashBinaryString(storedValue, 257, false), hashBinaryString(storedValue, 263, true), hashBinaryString(item.value, 257, false), hashBinaryString(item.value, 263, true)];
    }
    if (item.type === 'number') return [2, storedValue, (typeof storedValue === 'number' ? 1 : 0)];
    if (item.type === 'boolean') return [3, storedValue];
    throw new Error('LuaRN VM internal compiler error: unsupported constant manifest type ' + item.type);
  }

  function secureShuffle(values) {
    const result = values.slice();
    if (result.length < 2) return result;
    const entropy = new Uint32Array(result.length);
    const chunkWords = 16384; // Web Crypto caps each getRandomValues call at 65,536 bytes.
    for (let offset = 0; offset < entropy.length; offset += chunkWords) {
      fillEntropy(entropy.subarray(offset, Math.min(offset + chunkWords, entropy.length)));
    }
    for (let i = result.length - 1; i > 0; i -= 1) {
      const j = entropy[i] % (i + 1);
      [result[i], result[j]] = [result[j], result[i]];
    }
    return result;
  }


  function createGeneratedLuaScanner(source, start = 0) {
    const operators = ['...', '..=', '<<=', '>>=', '==', '~=', '<=', '>=', '//', '::', '+=', '-=', '*=', '/=', '%=', '^=', '..', '<<', '>>', '&=', '|='];
    let cursor = start;
    function longBracketEnd(position) {
      if (source[position] !== '[') return -1;
      let at = position + 1;
      while (source[at] === '=') at += 1;
      if (source[at] !== '[') return -1;
      const close = ']' + '='.repeat(at - position - 1) + ']';
      const closeAt = source.indexOf(close, at + 1);
      return closeAt < 0 ? source.length : closeAt + close.length;
    }
    function next() {
      while (cursor < source.length) {
        const ch = source[cursor];
        if (/\s/.test(ch)) { cursor += 1; continue; }
        if (source.startsWith('--', cursor)) {
          const longEnd = longBracketEnd(cursor + 2);
          if (longEnd >= 0) cursor = longEnd;
          else {
            cursor += 2;
            while (cursor < source.length && source[cursor] !== '\n' && source[cursor] !== '\r') cursor += 1;
          }
          continue;
        }
        if (ch === '"' || ch === "'") {
          const startAt = cursor++;
          while (cursor < source.length) {
            if (source[cursor] === '\\') { cursor = Math.min(source.length, cursor + 2); continue; }
            if (source[cursor++] === ch) break;
          }
          return { type: 'literal', value: '', start: startAt, end: cursor };
        }
        if (ch === '[') {
          const longEnd = longBracketEnd(cursor);
          if (longEnd >= 0) {
            const startAt = cursor;
            cursor = longEnd;
            return { type: 'literal', value: '', start: startAt, end: cursor };
          }
        }
        if (/[A-Za-z_]/.test(ch)) {
          const startAt = cursor++;
          while (/[A-Za-z0-9_]/.test(source[cursor] || '')) cursor += 1;
          return { type: 'id', value: source.slice(startAt, cursor), start: startAt, end: cursor };
        }
        const operator = operators.find((item) => source.startsWith(item, cursor));
        if (operator) {
          const startAt = cursor;
          cursor += operator.length;
          return { type: 'symbol', value: operator, start: startAt, end: cursor };
        }
        const startAt = cursor++;
        return { type: 'symbol', value: ch, start: startAt, end: cursor };
      }
      return null;
    }
    return { next };
  }

  function obfuscateGeneratedIdentifiers(source) {
    const declared = new Set();
    const declarationPositions = new Set();
    const usedIdentifiers = new Set();
    const addDeclaration = (token) => {
      if (token && token.type === 'id') {
        declared.add(token.value);
        declarationPositions.add(token.start);
      }
    };
    const scan = createGeneratedLuaScanner(source);
    let token;
    while ((token = scan.next())) {
      if (token.type !== 'id') continue;
      usedIdentifiers.add(token.value);
      if (token.value === 'local') {
        const look = createGeneratedLuaScanner(source, token.end);
        let candidate = look.next();
        if (candidate?.value === 'function') {
          addDeclaration(look.next());
          continue;
        }
        while (candidate?.type === 'id') {
          addDeclaration(candidate);
          const separator = look.next();
          if (separator?.value !== ',') break;
          candidate = look.next();
        }
      }
      if (token.value === 'function') {
        const look = createGeneratedLuaScanner(source, token.end);
        let candidate;
        while ((candidate = look.next()) && candidate.value !== '(' && candidate.value !== 'do' && candidate.value !== 'end') {}
        if (candidate?.value === '(') {
          let depth = 1;
          while (depth > 0 && (candidate = look.next())) {
            if (candidate.value === '(') depth += 1;
            else if (candidate.value === ')') depth -= 1;
            else if (depth === 1 && candidate.type === 'id') addDeclaration(candidate);
          }
        }
      }
      if (token.value === 'for') {
        const look = createGeneratedLuaScanner(source, token.end);
        let candidate;
        while ((candidate = look.next()) && candidate.type === 'id') {
          addDeclaration(candidate);
          const separator = look.next();
          if (separator?.value !== ',') break;
        }
      }
    }

    const globalNames = new Set([
      '_G', '_ENV', '_VERSION', 'assert', 'collectgarbage', 'dofile', 'error', 'getfenv', 'getmetatable',
      'ipairs', 'load', 'loadfile', 'next', 'pairs', 'pcall', 'print', 'rawequal', 'rawget', 'rawlen',
      'rawset', 'require', 'select', 'setfenv', 'setmetatable', 'tonumber', 'tostring', 'type', 'unpack',
      'warn', 'xpcall', 'bit32', 'coroutine', 'debug', 'io', 'math', 'os', 'package', 'string', 'table',
      'task', 'utf8', 'workspace', 'game', 'script', 'Instance', 'Enum', 'Color3', 'Vector2', 'Vector3',
      'CFrame', 'UDim', 'UDim2', 'BrickColor', 'TweenInfo', 'RaycastParams', 'DateTime', 'Random'
    ]);
    const privateFields = [
      'p', 'ps', 's', 'v', 'ch', 'mh', 'pk', 'rows', 'kValues', 'kh', 'dk', 'c', 'k', 'parent', 'l',
      'args', 'fs', 'gs', 'va', 'lex', 'iter', 'state', 'control', 'slots', 'base', 't', 'f', 'n', 'b'
    ];
    const identifierFirst = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_';
    const identifierRest = identifierFirst + '0123456789';
    const nextPrivateIdentifier = () => {
      for (let attempt = 0; attempt < 256; attempt += 1) {
        const entropy = new Uint8Array(32);
        fillEntropy(entropy);
        const length = 13 + (entropy[0] % 12);
        let name = identifierFirst[entropy[1] % identifierFirst.length];
        for (let index = 1; index < length; index += 1) name += identifierRest[entropy[(index + 1) % entropy.length] % identifierRest.length];
        if (!usedIdentifiers.has(name)) {
          usedIdentifiers.add(name);
          return name;
        }
      }
      throw new Error('LuaRN VM internal compiler error: unable to allocate a unique generated identifier.');
    };
    const privateAliases = new Map();
    for (const name of privateFields) privateAliases.set(name, nextPrivateIdentifier());

    function collectTableFields(localName) {
      const search = createGeneratedLuaScanner(source);
      let current;
      while ((current = search.next())) {
        if (current.value !== 'local') continue;
        const look = createGeneratedLuaScanner(source, current.end);
        const name = look.next();
        if (name?.value !== localName || look.next()?.value !== '=') continue;
        const open = look.next();
        if (open?.value !== '{') continue;
        const tableScan = createGeneratedLuaScanner(source, open.start);
        let item = tableScan.next();
        let previous = null;
        let depth = 0;
        const fields = [];
        while (item) {
          if (item.value === '{') depth += 1;
          else if (item.value === '}') {
            depth -= 1;
            if (depth === 0) break;
          } else if (depth === 1 && item.type === 'id') {
            const after = tableScan.next();
            if (after?.value === '=' && (previous?.value === '{' || previous?.value === ',')) fields.push(item);
            if (after) previous = item;
            item = after;
            continue;
          }
          previous = item;
          item = tableScan.next();
        }
        return fields;
      }
      return [];
    }

    const tableKeyAliases = new Map();
    const receiverAliases = new Map();
    const tableSpecs = [
      { name: 'Original', receivers: ['Original'] },
      { name: 'State', receivers: ['State'] },
      { name: 'API', receivers: ['API', 'AntiTamper'] }
    ];
    for (const spec of tableSpecs) {
      const fields = collectTableFields(spec.name);
      const aliases = new Map();
      for (const field of fields) {
        if (!aliases.has(field.value)) aliases.set(field.value, nextPrivateIdentifier());
        tableKeyAliases.set(field.start, aliases.get(field.value));
      }
      for (const receiver of spec.receivers) receiverAliases.set(receiver, aliases);
      if (spec.name === 'State') aliases.set('elapsed', nextPrivateIdentifier());
    }

    const aliases = new Map();
    for (const name of declared) if (!globalNames.has(name)) aliases.set(name, nextPrivateIdentifier());
    const output = [];
    let lastCopied = 0;
    const stream = createGeneratedLuaScanner(source);
    let previous2 = null;
    let previous = null;
    let current = stream.next();
    let next = stream.next();
    while (current) {
      let replacement = null;
      if (current.type === 'id') {
        replacement = tableKeyAliases.get(current.start) || null;
        if (!replacement && previous?.value === '.' && previous2?.type === 'id') {
          replacement = receiverAliases.get(previous2.value)?.get(current.value) || null;
        }
        if (!replacement && !declarationPositions.has(current.start) && (previous?.value === '{' || previous?.value === ',') && next?.value === '=') {
          replacement = receiverAliases.get('State')?.get(current.value) || null;
          if (!replacement) replacement = privateAliases.get(current.value) || null;
        }
        if (!replacement && (previous?.value === '.' || previous?.value === ':')) replacement = privateAliases.get(current.value) || null;
        if (!replacement && current.value !== 'local' && current.value !== 'function' && current.value !== 'for' && aliases.has(current.value)) {
          const isField = previous?.value === '.' || previous?.value === ':' || previous?.value === '::';
          const isTableKey = !declarationPositions.has(current.start) && next?.value === '=' && (previous?.value === '{' || previous?.value === ',');
          if (!isField && !isTableKey) replacement = aliases.get(current.value);
        }
      }
      if (replacement && replacement !== current.value) {
        output.push(source.slice(lastCopied, current.start), replacement);
        lastCopied = current.end;
      }
      previous2 = previous;
      previous = current;
      current = next;
      next = stream.next();
    }
    output.push(source.slice(lastCopied));
    return output.join('');
  }

  function randomizeGeneratedNumerals(source) {
    const output = [];
    let cursor = 0;
    let lastCopied = 0;
    const entropy = new Uint8Array(8192);
    fillEntropy(entropy);
    let entropyIndex = 0;
    const takeEntropy = () => {
      if (entropyIndex >= entropy.length) {
        fillEntropy(entropy);
        entropyIndex = 0;
      }
      return entropy[entropyIndex++];
    };
    const longBracketEnd = (start) => {
      if (source[start] !== '[') return -1;
      let at = start + 1;
      while (source[at] === '=') at += 1;
      if (source[at] !== '[') return -1;
      const close = ']' + '='.repeat(at - start - 1) + ']';
      const closeAt = source.indexOf(close, at + 1);
      return closeAt < 0 ? source.length : closeAt + close.length;
    };
    const randomizeHexCase = (hex) => {
      let result = (takeEntropy() & 1) ? '0X' : '0x';
      for (const character of hex) {
        if (/[a-f]/i.test(character) && (takeEntropy() & 1)) result += character.toUpperCase();
        else result += character.toLowerCase();
      }
      return result;
    };
    const fixedHexInteger = (value) => {
      const hex = Math.trunc(value).toString(16);
      const width = Number.isSafeInteger(value) && value >= 0 ? 14 : hex.length;
      return randomizeHexCase(hex.padStart(width, '0'));
    };
    while (cursor < source.length) {
      const character = source[cursor];
      if (character === '"' || character === "'") {
        const quote = character;
        cursor += 1;
        while (cursor < source.length) {
          if (source[cursor] === '\\') cursor = Math.min(source.length, cursor + 2);
          else if (source[cursor++] === quote) break;
        }
        continue;
      }
      if (character === '-' && source[cursor + 1] === '-') {
        const bracketEnd = longBracketEnd(cursor + 2);
        if (bracketEnd >= 0) cursor = bracketEnd;
        else while (cursor < source.length && source[cursor] !== '\n' && source[cursor] !== '\r') cursor += 1;
        continue;
      }
      if (character === '[') {
        const bracketEnd = longBracketEnd(cursor);
        if (bracketEnd >= 0) { cursor = bracketEnd; continue; }
      }
      if (/[A-Za-z_]/.test(character)) {
        cursor += 1;
        while (/[A-Za-z0-9_]/.test(source[cursor] || '')) cursor += 1;
        continue;
      }
      if (/[0-9]/.test(character)) {
        NUMBER_TOKEN_RE.lastIndex = cursor;
        const match = NUMBER_TOKEN_RE.exec(source);
        if (match && match[0]) {
          const token = match[0];
          let replacement = null;
          if (/^0[xX][0-9a-fA-F]+$/.test(token)) {
            const value = Number.parseInt(token.slice(2), 16);
            replacement = Number.isSafeInteger(value) && value >= 0 ? fixedHexInteger(value) : randomizeHexCase(token.slice(2));
          } else if (/^\d+$/.test(token)) {
            const value = Number(token);
            if (Number.isSafeInteger(value) && value >= 0) replacement = fixedHexInteger(value);
          }
          if (replacement !== null) {
            output.push(source.slice(lastCopied, cursor), replacement);
            lastCopied = cursor + token.length;
          }
          cursor += token.length;
          continue;
        }
      }
      cursor += 1;
    }
    output.push(source.slice(lastCopied));
    return output.join('');
  }

  function renderVM(protos, compileOptions) {
    const renderOptions = (compileOptions && typeof compileOptions === 'object' && !Array.isArray(compileOptions)) ? compileOptions : {};
    const protection = renderOptions.protection === undefined ? 2 : renderOptions.protection;
    const opcodeMap = randomOpcodeMap();
    const opcodeLiteral = (op) => opcodeMap.get(op);
    const operandEntropy = new Uint32Array(1);
    fillEntropy(operandEntropy);
    // Keep encoded operands below the hash modulus while making jump targets,
    // slots, constant indexes, and loop-state indexes non-obvious in the dump.
    const operandKey = 100000 + (operandEntropy[0] % 800000000);
    const OPC_PUSH_CONST = opcodeLiteral('PUSH_CONST');
    const OPC_JUMP = opcodeLiteral('JUMP');
    const OPC_JUMP_FALSE = opcodeLiteral('JUMP_FALSE');
    const OPC_BINARY = opcodeLiteral('BINARY');
    const OPC_POP = opcodeLiteral('POP');
    const OPC_MAKE_CLOSURE = opcodeLiteral('MAKE_CLOSURE');
    // Jump-target cell indexes (raw row arrays are [opcode, arg0, arg1, ...]).
    // GENERIC_INIT/GENERIC_NEXT carry variable-arity slot lists, so their
    // target cells are computed per row from the slot count.
    const opcodeTargetCells = new Map();
    const setTargetCells = (name, cells) => opcodeTargetCells.set(opcodeMap.get(name), cells);
    setTargetCells('JUMP', [1]);
    setTargetCells('JUMP_FALSE', [1]);
    setTargetCells('AND_JUMP', [1]);
    setTargetCells('OR_JUMP', [1]);
    setTargetCells('FOR_INIT', [3]);
    setTargetCells('FOR_NEXT', [3, 4]);
    setTargetCells('GENERIC_INIT', 'dynamic');
    setTargetCells('GENERIC_NEXT', 'dynamic');
    const stringKeyBytes = new Uint32Array(1);
    fillEntropy(stringKeyBytes);
    const stringKey = 19 + (stringKeyBytes[0] % 219);
    const stringModeEntropy = new Uint32Array(2);
    fillEntropy(stringModeEntropy);
    const stringMode = protection === 1 ? 0 : stringModeEntropy[0] % 3;
    const stringSalt = stringModeEntropy[1] % 1000003;
    const stageEntropy = new Uint32Array(6);
    fillEntropy(stageEntropy);
    const rowKey = 1 + (stageEntropy[0] % 4095);
    const slotKey = 1 + (stageEntropy[1] % 255);
    const constNumberKey = 17 + (stageEntropy[2] % 4079);
    const constRowKey = 1 + (stageEntropy[5] % 9973);
    const sealEntropy = new Uint32Array(2);
    fillEntropy(sealEntropy);
    const constSealStep = 3 + (sealEntropy[0] % 104000);
    const constSealSalt = sealEntropy[1] % 2147483647;
    const opcodeKey = 100000 + (stageEntropy[3] % 800000000);
    const opcodeRowKey = 1 + (stageEntropy[4] % 4095);
    // Two-stage operand encoding: the per-build additive key plus a row-indexed
    // multiplier and a slot-indexed offset, both decoded once per instruction on
    // first execution. Row position is part of the key, so moving an instruction
    // without re-encoding breaks it.
    const encodeOperand = (value, position, rowIndex) => {
      const raw = Number(value === undefined ? 0 : value) + operandKey + position * slotKey + rowIndex * rowKey;
      const wrapped = raw % VM_HASH_MODULUS;
      return wrapped < 0 ? wrapped + VM_HASH_MODULUS : wrapped;
    };
    // Integer numeric constants are stored shifted by a per-build key so neither
    // the constant pool nor the integrity manifest reveals them directly. The
    // pool keeps numeric literals as their source lexemes, so the shift parses
    // the lexeme first. Values that cannot round-trip exactly through double
    // arithmetic (non-integers, beyond safe range) stay raw, and the manifest
    // flags whether a numeric constant is shifted so the runtime decodes it
    // only when it must.
    const protoNumberKey = (seal) => (constNumberKey + (seal * constSealStep) % 104729) % VM_HASH_MODULUS;
    const encodeConstantValue = (raw, constantIndex, seal) => {
      const numeric = Number(raw);
      if (Number.isFinite(numeric) && Number.isInteger(numeric) && Math.abs(numeric) < 4.5e15) {
        const pkNum = protoNumberKey(seal);
        const pkRow = (constRowKey + seal) % 104729;
        const addend = (constantIndex * pkRow) % 104729;
        const stored = numeric + pkNum + addend;
        if (Number.isSafeInteger(stored) && stored - pkNum - addend === numeric) return stored;
      }
      return raw;
    };

    // The root chunk remains prototype 1; all nested function prototypes are
    // shuffled and closure references are remapped for every generated build.
    const prototypeOrder = protos.length > 2
      ? [0, ...secureShuffle(Array.from({ length: protos.length - 1 }, (_v, i) => i + 1))]
      : Array.from({ length: protos.length }, (_v, i) => i);
    const prototypeRemap = new Map();
    prototypeOrder.forEach((originalIndex, newIndex) => prototypeRemap.set(originalIndex + 1, newIndex + 1));
    const constantIndexOps = new Set(['PUSH_CONST', 'GET_GLOBAL', 'PUSH_GLOBAL_REF', 'GET_ENV_LOCAL', 'PUSH_ENV_LOCAL_REF', 'PREP_METHOD']);
    const prototypeManifestPairs = [];
    const prototypeStrings = prototypeOrder.map((originalIndex, ordinal) => {
      const proto = protos[originalIndex];
      const protoSeal = (hashNumericStream([proto.params, proto.slots, proto.vararg ? 1 : 0, ...proto.paramSlots]) + (ordinal + 1) * 40503 + constSealSalt) % VM_HASH_MODULUS;
      const constantOrder = secureShuffle(Array.from({ length: proto.constants.length }, (_v, i) => i + 1));
      const constantRemap = new Map();
      constantOrder.forEach((oldIndex, newIndex) => constantRemap.set(oldIndex, newIndex + 1));
      const shuffledConstants = constantOrder.map((oldIndex) => proto.constants[oldIndex - 1]);
      const storedValues = shuffledConstants.map((item, index) => {
        if (item.type === 'string') return encryptVMString(item.value, stringKey, index + 1, stringMode, stringSalt, protoSeal);
        if (item.type === 'number') return encodeConstantValue(item.value, index + 1, protoSeal);
        if (item.type === 'boolean') return (item.value ? 1 : 0) + protoNumberKey(protoSeal);
        return item.value;
      });
      // Junk-row support constants: one always-false boolean for opaque
      // predicates and one nonzero number for decoy arithmetic. Appended to the
      // shuffled pool after remapping, so no real instruction can reference them
      // by accident; the integrity manifest covers them like every other entry.
      let junkFalseIndex = -1;
      let junkNumberIndex = -1;
      for (let ci = 0; ci < shuffledConstants.length; ci += 1) {
        const item = shuffledConstants[ci];
        if (junkFalseIndex < 0 && item.type === 'boolean' && item.value === false) junkFalseIndex = ci + 1;
        if (junkNumberIndex < 0 && item.type === 'number') junkNumberIndex = ci + 1;
      }
      const junkEntropy = new Uint32Array(8);
      fillEntropy(junkEntropy);
      if (junkFalseIndex < 0) {
        junkFalseIndex = shuffledConstants.length + 1;
        shuffledConstants.push({ type: 'boolean', value: false });
        storedValues.push(0 + protoNumberKey(protoSeal));
      }
      if (junkNumberIndex < 0) {
        const junkNumberValue = 137 + (junkEntropy[6] % 900000);
        junkNumberIndex = shuffledConstants.length + 1;
        shuffledConstants.push({ type: 'number', value: junkNumberValue });
        storedValues.push(encodeConstantValue(junkNumberValue, junkNumberIndex, protoSeal));
      }
      const constants = shuffledConstants.map((item, index) => item.type === 'string' ? luaStringLiteral(storedValues[index]) : String(storedValues[index])).join(',');
      const realRowCount = proto.code.length;
      const junkBudget = protection === 1 ? 0 : Math.min(protection === 3 ? 48 : 24, Math.floor(realRowCount * (protection === 3 ? 0.24 : 0.12)) + 1);
      const rowsPerInsertion = 3;
      const insertionLimit = Math.floor(junkBudget / rowsPerInsertion);
      const insertionTarget = realRowCount < 8 || insertionLimit < 1
        ? 0
        : Math.min(insertionLimit, Math.max(1, Math.floor(realRowCount * (protection === 3 ? 0.04 : 0.02))));
      const insertions = [];
      for (let insertionIndex = 0; insertionIndex < insertionTarget; insertionIndex += 1) {
        const afterRow = Math.min(realRowCount - 1,
          5 + Math.floor((insertionIndex + 1) * (realRowCount - 6) / (insertionTarget + 1)));
        insertions.push(afterRow);
      }
      const applyTargetShift = (target) => {
        let shifted = target;
        for (const afterRow of insertions) if (afterRow < target) shifted += rowsPerInsertion;
        return shifted;
      };
      const instructionStrings = [];
      let instructionHash = 5381;
      let instructionPosition = 0;
      let emittedRows = 0;
      const appendEncodedRow = (row) => {
        const rowIndex = emittedRows;
        const opcodeCell = (row[0] + opcodeKey + (rowIndex + 1) * opcodeRowKey) % VM_HASH_MODULUS;
        instructionPosition += 1;
        instructionHash = (instructionHash * VM_HASH_MULTIPLIER + opcodeCell + instructionPosition) % VM_HASH_MODULUS;
        let encodedRow = '{' + String(opcodeCell);
        for (let cellIndex = 1; cellIndex < row.length; cellIndex += 1) {
          const encoded = encodeOperand(row[cellIndex], cellIndex + 1, rowIndex + 1);
          instructionPosition += 1;
          instructionHash = (instructionHash * VM_HASH_MULTIPLIER + encoded + instructionPosition) % VM_HASH_MODULUS;
          encodedRow += ',' + String(encoded);
        }
        instructionStrings.push(encodedRow + '}');
        emittedRows += 1;
      };
      let insertionCursor = 0;
      for (let rowIndex = 0; rowIndex < proto.code.length; rowIndex += 1) {
        const instruction = proto.code[rowIndex];
        const name = instruction.op;
        const args = instruction.args.map((value) => value === undefined ? 0 : value);
        if (constantIndexOps.has(name) && args.length) {
          const constantOperand = name === 'GET_ENV_LOCAL' || name === 'PUSH_ENV_LOCAL_REF' ? 2 : 0;
          args[constantOperand] = constantRemap.get(args[constantOperand]);
        }
        if (name === 'MAKE_CLOSURE' && args.length) args[0] = prototypeRemap.get(args[0]);
        const row = [opcodeLiteral(name), ...args];
        let targetCells = opcodeTargetCells.get(row[0]);
        if (targetCells === 'dynamic') {
          const slotCount = row[2];
          targetCells = name === 'GENERIC_NEXT' ? [3 + slotCount, 4 + slotCount] : [3 + slotCount];
        }
        if (targetCells) for (const cell of targetCells) row[cell] = applyTargetShift(row[cell]);
        appendEncodedRow(row);
        if (insertions[insertionCursor] === rowIndex + 1) {
          const nextRealFinal = emittedRows + rowsPerInsertion + 1;
          appendEncodedRow([OPC_PUSH_CONST, junkFalseIndex]);
          appendEncodedRow([OPC_JUMP_FALSE, nextRealFinal]);
          appendEncodedRow([0, 0]);
          insertionCursor += 1;
        }
      }
      const tailCount = protection === 1 ? 0 : protection === 3 ? 8 : 4;
      for (let tail = 0; tail < tailCount; tail += 1) appendEncodedRow([0, 0]);
      const instructions = instructionStrings.join(',');
      const constantDescriptors = shuffledConstants.map((item, index) => manifestDescriptor(item, storedValues[index]));
      const manifestData = constantDescriptors.flat();
      const metadata = [proto.params, proto.slots, proto.vararg ? 1 : 0, ...proto.paramSlots, protoSeal, ...manifestData];
      const metadataHash = hashNumericStream(metadata);
      const constantManifest = shuffledConstants.map((item, index) => renderConstantManifest(item, storedValues[index])).join(',');
      prototypeManifestPairs.push(instructionHash, metadataHash);
      return '{k={' + constants + '},c={' + instructions + '},p=' + proto.params + ',ps={' + proto.paramSlots.join(',') + '},v=' + (proto.vararg ? 'true' : 'false') + ',s=' + proto.slots + ',ch=' + instructionHash + ',mh=' + metadataHash + ',pk=' + protoSeal + ',kh={' + constantManifest + '}}';
    });
    // v3.1 decoy prototypes: fully valid prototypes with correct integrity
    // manifests that no instruction ever references. Static analysis has to
    // separate them from the live call graph; the validator treats them exactly
    // like real prototypes, so a corrupted decoy also fails closed.
    const decoyEntropy = new Uint32Array(8);
    fillEntropy(decoyEntropy);
    const decoyProtos = [];
    const decoyManifestPairs = [];
    const decoyCount = protection === 1 ? 1 : protection === 3 ? 6 : 3;
    for (let decoyIndex = 0; decoyIndex < decoyCount; decoyIndex += 1) {
      const decoyRows = [];
      const decoyFlat = [];
      const rowCount = protection === 3 ? 100 : protection === 2 ? 72 : 48;
      for (let row = 0; row < rowCount; row += 1) {
        const cells = [];
        for (let arg = 0; arg < 3; arg += 1) {
          const value = Math.floor((decoyEntropy[(row + arg + 3) % 8] * 104729 + row * 65537 + arg * 257 + decoyIndex * 911) % VM_HASH_MODULUS);
          cells.push(value);
          decoyFlat.push(value);
        }
        decoyRows.push('{' + cells.join(',') + '}');
      }
      const decoyInstructionHash = hashNumericStream(decoyFlat);
      const decoySeal = (decoyInstructionHash + (decoyIndex + 1) * 40503 + constSealSalt) % VM_HASH_MODULUS;
      const decoyConstants = [];
      const decoyManifests = [];
      const decoyManifestDescriptors = [];
      const constantCount = 4;
      for (let constantIndex = 0; constantIndex < constantCount; constantIndex += 1) {
        const kind = [0, 1, 2, 0][constantIndex];
        if (kind === 0) {
          const textLength = 12;
          let text = '';
          for (let k = 0; k < textLength; k += 1) text += String.fromCharCode(97 + ((decoyEntropy[(k + constantIndex + decoyIndex) % 8] + k * 31) % 26));
          const stored = encryptVMString(text, stringKey, constantIndex + 1, stringMode, stringSalt, decoySeal);
          decoyConstants.push(luaStringLiteral(stored));
          decoyManifests.push(renderConstantManifest({ type: 'string', value: text }, stored));
          decoyManifestDescriptors.push(manifestDescriptor({ type: 'string', value: text }, stored));
        } else if (kind === 1) {
          const number = Math.floor((decoyEntropy[(constantIndex + 6) % 8] * 99991 + constantIndex * 17 + decoyIndex * 3) % 100000);
          const stored = encodeConstantValue(number, constantIndex + 1, decoySeal);
          decoyConstants.push(String(stored));
          decoyManifests.push(renderConstantManifest({ type: 'number', value: number }, stored));
          decoyManifestDescriptors.push(manifestDescriptor({ type: 'number', value: number }, stored));
        } else {
          const flag = (constantIndex + decoyIndex) % 2 === 0;
          const stored = (flag ? 1 : 0) + protoNumberKey(decoySeal);
          decoyConstants.push(String(stored));
          decoyManifests.push(renderConstantManifest({ type: 'boolean', value: flag }, stored));
          decoyManifestDescriptors.push(manifestDescriptor({ type: 'boolean', value: flag }, stored));
        }
      }
      const decoyParams = 2;
      const decoyParamSlots = [1, 2];
      const decoySlots = 4;
      const decoyVararg = false;
      const decoyMetadata = [decoyParams, decoySlots, 0, ...decoyParamSlots, decoySeal, ...decoyManifestDescriptors.flat()];
      const decoyMetadataHash = hashNumericStream(decoyMetadata);
      decoyManifestPairs.push(decoyInstructionHash, decoyMetadataHash);
      decoyProtos.push('{k={' + decoyConstants.join(',') + '},c={' + decoyRows.join(',') + '},p=' + decoyParams + ',ps={' + decoyParamSlots.join(',') + '},v=false,s=' + decoySlots + ',ch=' + decoyInstructionHash + ',mh=' + decoyMetadataHash + ',pk=' + decoySeal + ',kh={' + decoyManifests.join(',') + '}}');
    }
    const prototypes = prototypeStrings.concat(decoyProtos).join(',');
    let chainHash = 0;
    const chainManifests = prototypeManifestPairs.concat(decoyManifestPairs);
    for (let chainIndex = 0; chainIndex < chainManifests.length / 2; chainIndex += 1) {
      chainHash = (chainHash * 33 + chainManifests[chainIndex * 2] * 7 + chainManifests[chainIndex * 2 + 1] * 13 + chainIndex + 1) % VM_HASH_MODULUS;
    }

    const op = Object.fromEntries(OPCODES.map((name) => [name, opcodeLiteral(name)]));
    const runtime = `
${ANTI_TAMPER_LUA}
local __rnAntiTamperOk,__rnAntiTamperMessage=AntiTamper.Check()
if not __rnAntiTamperOk then error(__rnAntiTamperMessage or "LuaRN runtime integrity validation failed.",0) end
local __rnAntiTamperMarker=${luaStringLiteral('LuaRN AntiTamper v3.2')}
local __vmBuildRevision = ${luaStringLiteral('LuaRN Engine Revision ' + ENGINE_REVISION)}
local __vmP = {${prototypes}}
local __vmOperandKey = ${operandKey}
local __vmRowMul = ${rowKey}
local __vmSlotStep = ${slotKey}
local __vmOpcodeKey = ${opcodeKey}
local __vmOpcodeRowMul = ${opcodeRowKey}
local __vmConstKey = ${constNumberKey}
local __vmConstSealStep = ${constSealStep}
local __vmConstRowKey = ${constRowKey}
local __vmStringKey = ${stringKey}
local __vmStringMode = ${stringMode}
local __vmStringSalt = ${stringSalt}
local __vmEnv = ((_VERSION ~= "Lua 5.1") and type(_ENV) == "table" and _ENV) or ((type(getfenv) == "function" and getfenv(1)) or _G)
local __vmHostGetfenv = __vmEnv.getfenv or getfenv
local __vmHostSetfenv = __vmEnv.setfenv or setfenv
local __vmFunctionEnvs = setmetatable({}, {__mode="k"})
local __vmUnpack = (table and table.unpack) or unpack
local __vmSelect = select
local __vmPack = function(...) return {n=__vmSelect("#",...), ...} end
local __vmTag = {}
local __vmRawget = rawget
local __vmType = type
local __vmFloor = math.floor
local __vmError = error
local __vmSet = setmetatable
local __vmGetMeta = getmetatable
local __vmPairs = pairs
local __vmNext = next
local __vmOriginalPcall = pcall
local __vmOriginalRawset = rawset
local __vmOriginalTostring = tostring
local __vmOriginalStringByte = string.byte
local __vmOriginalStringChar = string.char
local __vmOriginalStringSub = string.sub
local __vmOriginalStringRep = string.rep
local __vmOriginalStringFind = string.find
local __vmOriginalTableConcat = table.concat
local __vmOriginalFloor = math.floor
local __vmOriginalAbs = math.abs
local __vmOriginalMax = math.max
local __vmOriginalUnpack = __vmUnpack
local __vmRuntimeMarker = ${luaStringLiteral('LuaRN Runtime Integrity v3.2')}
local __vmAntiTamperMarker = ${luaStringLiteral('LuaRN AntiTamper v3.2')}
local __vmIntegrityFail = function() __vmError("Execution stopped.",0) end
local __vmAntiTamperOk,__vmAntiTamperMessage = AntiTamper.Check()
if not __vmAntiTamperOk then __vmError(__vmAntiTamperMessage or "LuaRN runtime integrity validation failed.",0) end
local __vmIsMulti = function(v) return __vmType(v) == "table" and __vmRawget(v, __vmTag) == true end
local __vmMark = function(v) v[__vmTag] = true; return v end
local __vmByte = string.byte
local __vmBxor=function(a,b) local r,bit=0,1 for _=0,7 do local ab,kb=a%2,b%2 if ab~=kb then r=r+bit end a=(a-ab)/2 b=(b-kb)/2 bit=bit*2 end return r end
local __vmHashNumbers = function(values)
  local h=5381; local position=0
  for i=1,#values do position=position+1; h=(h*33+values[i]+position)%2147483647 end
  return h
end
local __vmHashCode = function(code)
  local h=5381; local position=0
  for i=1,#code do
    local ins=code[i]
    for j=1,#ins do
      local value=ins[j]
      if ins[0] then
        if j==1 then value=(value+__vmOpcodeKey+i*__vmOpcodeRowMul)%2147483647
        else value=(value+__vmOperandKey+i*__vmRowMul+j*__vmSlotStep)%2147483647 end
      end
      position=position+1; h=(h*33+value+position)%2147483647
    end
  end
  return h
end
local __vmHashString = function(value,multiplier,withPosition)
  local h=0
  for i=1,#value do h=(h*multiplier+__vmByte(value,i)+(withPosition and i or 1))%2147483647 end
  return h
end
local __vmValidatePrototypes = function()
  for pi=1,#__vmP do
    local proto=__vmP[pi]
    if __vmType(proto.c)~="table" or __vmType(proto.k)~="table" or __vmHashCode(proto.c)~=proto.ch then __vmIntegrityFail() end
    local metadata={proto.p,proto.s,proto.v and 1 or 0}
    for j=1,#proto.ps do metadata[#metadata+1]=proto.ps[j] end
    metadata[#metadata+1]=proto.pk
    for ci=1,#proto.kh do
      local descriptor=proto.kh[ci]
      if __vmType(descriptor)~="table" then __vmIntegrityFail() end
      for dj=1,#descriptor do metadata[#metadata+1]=descriptor[dj] end
    end
    if __vmHashNumbers(metadata)~=proto.mh then __vmIntegrityFail() end
    if #proto.k~=#proto.kh then __vmIntegrityFail() end
    for ci=1,#proto.k do
      local value=proto.k[ci]; local descriptor=proto.kh[ci]
      if descriptor[1]==1 then
        if __vmType(value)~="string" or #value~=descriptor[2] or __vmHashString(value,257,false)~=descriptor[3] or __vmHashString(value,263,true)~=descriptor[4] then __vmIntegrityFail() end
      elseif descriptor[1]==2 then
        if __vmType(value)~="number" or value~=descriptor[2] then __vmIntegrityFail() end
      elseif descriptor[1]==3 then
        if __vmType(value)~="number" or value~=descriptor[2] then __vmIntegrityFail() end
      else __vmIntegrityFail() end
    end
  end
  return true
end
local __vmValidateRuntime = function()
  __vmValidatePrototypes()
  local chain=0
  for i=1,#__vmP do
    local proto=__vmP[i]
    chain=(chain*33+proto.ch*7+proto.mh*13+i)%2147483647
  end
  if chain~=${chainHash} then __vmIntegrityFail() end
  return true
end
__vmValidateRuntime()
local __vmChar = string.char
local __vmConcat = table.concat
local __vmSub = string.sub
local __vmRep = string.rep
local __vmFind = string.find
local __vmTostring = tostring
local __vmAbs = math.abs
local __vmMax = math.max
local __vmRawset = rawset
local __vmGetConst = function(proto,index)
  local descriptor=proto.kh[index]
  local value=proto.k[index]
  if not descriptor then __vmIntegrityFail() end
  local pk=proto.pk
  local pkNum=(__vmConstKey+(pk*__vmConstSealStep)%104729)%2147483647
  if descriptor[1]~=1 then
    proto.dk=proto.dk or {}
    local cached=proto.dk[index]
    if descriptor[1]==3 then
      local decoded=(value-pkNum)~=0
      if cached~=nil then if cached~=decoded then __vmIntegrityFail() end; return cached end
      proto.dk[index]=decoded
      return decoded
    end
    if descriptor[1]~=2 then __vmIntegrityFail() end
    local decoded
    if descriptor[3]==1 then decoded=value-pkNum-((index*((__vmConstRowKey+pk)%104729))%104729) else decoded=value end
    if cached~=nil then if cached~=decoded+pkNum then __vmIntegrityFail() end; return cached-pkNum end
    proto.dk[index]=decoded+pkNum
    return decoded
  end
  proto.dk=proto.dk or {}
  local cached=proto.dk[index]
  if cached~=nil then
    if __vmType(cached)~="string" or #cached~=descriptor[2] or
       __vmHashString(cached,257,false)~=descriptor[5] or
       __vmHashString(cached,263,true)~=descriptor[6] then
      __vmIntegrityFail()
    end
    return cached
  end
  local bytes={}
  if __vmStringMode==1 then
    local state=(__vmStringKey*2654435761+__vmStringSalt+(pk%104729)*19997+index*40503)%2147483647
    for i=1,#value do
      state=(state*48271)%2147483647
      bytes[i]=__vmChar(__vmBxor(__vmByte(value,i),state%256))
    end
  elseif __vmStringMode==2 then
    for i=1,#value do
      local shift=(__vmStringKey+__vmStringSalt+(pk%104729)*19997+index*7919+(#value-i+1)*104729+((i*index*i)%65521))%256
      bytes[i]=__vmChar((__vmByte(value,i)-shift)%256)
    end
  else
    for i=1,#value do
      local shift=(__vmStringKey+__vmStringSalt+(pk%104729)*19997+index*7919+i*104729+((i*index)%65521))%256
      bytes[i]=__vmChar((__vmByte(value,i)-shift)%256)
    end
  end
  local decoded=__vmConcat(bytes)
  if #decoded~=descriptor[2] or __vmHashString(decoded,257,false)~=descriptor[5] or __vmHashString(decoded,263,true)~=descriptor[6] then __vmIntegrityFail() end
  proto.dk[index]=decoded
  return decoded
end

local __vmBinary = function(op,a,b)
  if op == 1 then return a+b elseif op == 2 then return a-b elseif op == 3 then return a*b elseif op == 4 then return a/b elseif op == 5 then return a%b elseif op == 6 then return a^b elseif op == 7 then return a..b elseif op == 8 then return a==b elseif op == 9 then return a~=b elseif op == 10 then return a<b elseif op == 11 then return a<=b elseif op == 12 then return a>b elseif op == 13 then return a>=b elseif op == 14 then
    if __vmType(a)=="number" and __vmType(b)=="number" then return __vmFloor(a/b) end
    local ma = (__vmGetMeta and __vmGetMeta(a)); local mb = (__vmGetMeta and __vmGetMeta(b)); local f = (ma and ma.__idiv) or (mb and mb.__idiv); if f then return f(a,b) end; __vmError("attempt to perform floor division on unsupported values",0)
  end
  __vmIntegrityFail()
end
local __vmUnary = function(op,a)
  if op == 1 then return -a elseif op == 2 then return not a elseif op == 3 then return #a end
  __vmIntegrityFail()
end
local __vmGetLocal = function(env,depth,slot) while depth > 0 do env=env.parent; depth=depth-1 end; return env.l[slot] end
local __vmRefLocal = function(env,depth,slot) while depth > 0 do env=env.parent; depth=depth-1 end; return {t=1,f=env,s=slot} end
local __vmIntegrityTicks=0
local __vmIntegrityInterval=1024
local __vmRun
__vmRun = function(id,parentEnv,environmentCell,...)
  local __atValid,__atMessage = AntiTamper.Check()
  if not __atValid then __vmError(__atMessage or "LuaRN runtime integrity validation failed.",0) end
  local proto=__vmP[id]; local args=__vmPack(...); local lex={l={},parent=parentEnv,envCell=environmentCell or (parentEnv and parentEnv.envCell) or {value=__vmEnv}}; local frame={lex=lex,args=args,fs={},gs={}}
  for i=1,proto.p do lex.l[proto.ps[i]]=args[i] end
  local varargs={n=0}; if proto.v then for i=proto.p+1,args.n do varargs.n=varargs.n+1; varargs[varargs.n]=args[i] end end; frame.va=varargs
  local stack={}; local sp=0; local pc=1; local code=proto.c; local constants=proto.k
  local push=function(v) if sp>=1000000 then __vmError("VM operand stack limit exceeded",0) end; sp=sp+1; stack[sp]=v end
  local pop=function() if sp<=0 then __vmError("VM operand stack underflow",0) end; local v=stack[sp]; stack[sp]=nil; sp=sp-1; return v end
  while true do
    __vmIntegrityTicks=__vmIntegrityTicks+1
    if __vmIntegrityTicks>=__vmIntegrityInterval then
      __vmIntegrityTicks=0
      local __guardOk,__guardMessage=AntiTamper.Check(__vmValidateRuntime)
      if not __guardOk then __vmError(__guardMessage or "LuaRN runtime integrity validation failed.",0) end
    end
    local ins=code[pc]; if not ins then __vmIntegrityFail() end; pc=pc+1
    if not ins[0] then local __vmRow=pc-1; ins[1]=(ins[1]-__vmOpcodeKey-__vmRow*__vmOpcodeRowMul)%2147483647; for operandIndex=2,#ins do ins[operandIndex]=(ins[operandIndex]-__vmOperandKey-__vmRow*__vmRowMul-operandIndex*__vmSlotStep)%2147483647 end; ins[0]=true end

    local op=ins[1]
    if op==${op.PUSH_CONST} then push(__vmGetConst(proto,ins[2]))
    elseif op==${op.PUSH_NIL} then push(nil)
    elseif op==${op.GET_LOCAL} then push(__vmGetLocal(lex,ins[2],ins[3]))
    elseif op==${op.PUSH_LOCAL_REF} then push(__vmRefLocal(lex,ins[2],ins[3]))
    elseif op==${op.GET_GLOBAL} then
      local __globalName=__vmGetConst(proto,ins[2]); local __globalEnv=lex.envCell
      if __globalName=="_ENV" and _VERSION~="Lua 5.1" then push(__globalEnv.value)
      elseif __globalName=="getfenv" and __globalEnv.value.getfenv==__vmHostGetfenv then
        push(function(target) if __vmType(target)=="function" then local cell=__vmFunctionEnvs[target]; if cell then return cell.value end; if __vmType(__vmHostGetfenv)=="function" then return __vmHostGetfenv(target) end; return nil end; return __globalEnv.value end)
      elseif __globalName=="setfenv" and __globalEnv.value.setfenv==__vmHostSetfenv then
        push(function(target,environment) if __vmType(environment)~="table" then __vmError("bad argument #2 to 'setfenv' (table expected)",0) end; if __vmType(target)=="function" then local cell=__vmFunctionEnvs[target]; if cell then cell.value=environment; return target end; if __vmType(__vmHostSetfenv)=="function" then return __vmHostSetfenv(target,environment) end; __vmError("setfenv is not available in this Lua runtime",0) end; if __vmType(target)=="number" then __globalEnv.value=environment; return environment end; __vmError("bad argument #1 to 'setfenv' (function or level expected)",0) end)
      else push(__globalEnv.value[__globalName]) end
    elseif op==${op.PUSH_GLOBAL_REF} then local __globalName=__vmGetConst(proto,ins[2]); if __globalName=="_ENV" and _VERSION~="Lua 5.1" then push({t=4,e=lex.envCell}) else push({t=2,e=lex.envCell,n=__globalName}) end
    elseif op==${op.GET_ENV_LOCAL} then local __globalName=__vmGetConst(proto,ins[4]); if _VERSION=="Lua 5.1" then push(lex.envCell.value[__globalName]) else push(__vmGetLocal(lex,ins[2],ins[3])[__globalName]) end
    elseif op==${op.PUSH_ENV_LOCAL_REF} then local __globalName=__vmGetConst(proto,ins[4]); if _VERSION=="Lua 5.1" then push({t=2,e=lex.envCell,n=__globalName}) else push({t=3,b=__vmGetLocal(lex,ins[2],ins[3]),k=__globalName}) end
    elseif op==${op.GET_INDEX} then local k=pop(); local b=pop(); push(b[k])
    elseif op==${op.PUSH_INDEX_REF} then local k=pop(); local b=pop(); push({t=3,b=b,k=k})
    elseif op==${op.DUP_REF_GET} then local r=stack[sp]; if not r then __vmError("VM reference stack underflow",0) end; local v; if r.t==1 then v=r.f.l[r.s] elseif r.t==2 then v=r.e.value[r.n] elseif r.t==4 then v=r.e.value else v=r.b[r.k] end; push(v)
    elseif op==${op.PREP_METHOD} then local base=pop(); local fn=base[__vmGetConst(proto,ins[2])]; push(fn); push(base)
    elseif op==${op.STORE_REF} then local v=pop(); local r=pop(); if r.t==1 then r.f.l[r.s]=v elseif r.t==2 then r.e.value[r.n]=v elseif r.t==4 then r.e.value=v else r.b[r.k]=v end
    elseif op==${op.STORE_LOCALS} then local n=ins[2]; local values=pop(); for i=1,n do lex.l[ins[i+2]]=values[i] end
    elseif op==${op.STORE_REFS} then local n=ins[2]; local values=pop(); local refs={}; for i=n,1,-1 do refs[i]=pop() end; for i=1,n do local r=refs[i]; local v=values[i]; if r.t==1 then r.f.l[r.s]=v elseif r.t==2 then r.e.value[r.n]=v elseif r.t==4 then r.e.value=v else r.b[r.k]=v end end
    elseif op==${op.MAKE_CLOSURE} then local protoId=ins[2]; local captured=lex; local capturedEnvCell=(_VERSION=="Lua 5.1" and {value=lex.envCell.value}) or lex.envCell; local closure=function(...) return __vmRun(protoId,captured,capturedEnvCell,...) end; __vmFunctionEnvs[closure]=capturedEnvCell; push(closure)
    elseif op==${op.CALL} then local av=pop(); local fn=pop(); push(__vmMark(__vmPack(fn(__vmUnpack(av,1,av.n)))))
    elseif op==${op.CALL_METHOD} then local av=pop(); local base=pop(); local fn=pop(); local callArgs={n=av.n+1}; callArgs[1]=base; for i=1,av.n do callArgs[i+1]=av[i] end; push(__vmMark(__vmPack(fn(__vmUnpack(callArgs,1,callArgs.n)))))
    elseif op==${op.PACK} then local n=ins[2]; local expand=ins[3]~=0; local items={}; for i=n,1,-1 do items[i]=pop() end; local out={n=0}; local function append(v) out.n=out.n+1; out[out.n]=v end; for i=1,n do local v=items[i]; if expand and i==n and __vmIsMulti(v) then for j=1,v.n do append(v[j]) end else append(v) end end; push(__vmMark(out))
    elseif op==${op.VARARG} then local values={n=frame.va.n}; for i=1,frame.va.n do values[i]=frame.va[i] end; push(__vmMark(values))
    elseif op==${op.POP} then pop()
    elseif op==${op.FIRST} then local v=pop(); if __vmIsMulti(v) then push(v[1]) else push(v) end
    elseif op==${op.UNARY} then local a=pop(); push(__vmUnary(ins[2],a))
    elseif op==${op.BINARY} then local b=pop(); local a=pop(); push(__vmBinary(ins[2],a,b))
    elseif op==${op.JUMP} then pc=ins[2]
    elseif op==${op.JUMP_FALSE} then local v=pop(); if not v then pc=ins[2] end
    elseif op==${op.AND_JUMP} then if not stack[sp] then pc=ins[2] else pop() end
    elseif op==${op.OR_JUMP} then if stack[sp] then pc=ins[2] else pop() end
    elseif op==${op.ENTER_SCOPE} then lex={l={},parent=lex,envCell=lex.envCell}
    elseif op==${op.LEAVE_SCOPE} then lex=lex.parent
    elseif op==${op.UNWIND} then for i=1,ins[2] do lex=lex.parent end
    elseif op==${op.RESET_SCOPE} then lex={l={},parent=lex.parent,envCell=lex.envCell}
    elseif op==${op.NEW_TABLE} then push({})
    elseif op==${op.TABLE_KEY} then local v=pop(); local k=pop(); stack[sp][k]=v
    elseif op==${op.TABLE_LIST} then local v=pop(); local tbl=stack[sp]; local first=ins[2]; if ins[3]~=0 and __vmIsMulti(v) then for j=1,v.n do tbl[first+j-1]=v[j] end else tbl[first]=v end
    elseif op==${op.RETURN} then local values=pop(); return __vmUnpack(values,1,values.n)
    elseif op==${op.FOR_INIT} then local values=pop(); local initial=values[1]; local limit=values[2]; local step=values[3]; if step==nil then __vmError("numeric for step is nil",0) end; if __vmType(initial)~="number" or __vmType(limit)~="number" or __vmType(step)~="number" then __vmError("numeric for values must be numbers",0) end; local state={i=initial,limit=limit,step=step,base=lex,parent=lex.parent,slot=ins[2]}; frame.fs[ins[3]]=state; if (step>=0 and initial>limit) or (step<0 and initial<limit) then frame.fs[ins[3]]=nil; lex=state.base; pc=ins[4] else lex={l={},parent=state.parent,envCell=state.base.envCell}; lex.l[state.slot]=initial end
    elseif op==${op.FOR_NEXT} then local state=frame.fs[ins[3]]; local value=state.i+state.step; if (state.step>=0 and value<=state.limit) or (state.step<0 and value>=state.limit) then state.i=value; lex={l={},parent=state.parent,envCell=state.base.envCell}; lex.l[state.slot]=value; pc=ins[4] else frame.fs[ins[3]]=nil; lex=state.base; pc=ins[5] end
    elseif op==${op.GENERIC_INIT} then local values=pop(); local stateId=ins[2]; local n=ins[3]; local slots={}; for i=1,n do slots[i]=ins[i+3] end; frame.gs[stateId]={iter=values[1],state=values[2],control=values[3],slots=slots,base=lex,parent=lex.parent}; if __vmType(values[1])~="function" then __vmError("generic for iterator must be a function",0) end
    elseif op==${op.GENERIC_NEXT} then local stateId=ins[2]; local state=frame.gs[stateId]; local values=__vmPack(state.iter(state.state,state.control)); if values[1]==nil then frame.gs[stateId]=nil; lex=state.base; pc=ins[ins[3]+5] else state.control=values[1]; lex={l={},parent=state.parent,envCell=state.base.envCell}; for i=1,ins[3] do lex.l[state.slots[i]]=values[i] end; pc=ins[ins[3]+4] end
    else __vmIntegrityFail() end
  end
end
local __rnResults={n=0}; local function __rnCapture(...) __rnResults.n=__vmSelect('#',...); for i=1,__rnResults.n do __rnResults[i]=__vmSelect(i,...) end end; local __rnStartOk,__rnStartMessage=AntiTamper.Check(__vmValidateRuntime); if not __rnStartOk then __vmError(__rnStartMessage or 'LuaRN runtime integrity validation failed.',0) end; __rnCapture(__vmRun(1,nil,nil,...)); local __rnFinalOk,__rnFinalMessage=AntiTamper.Check(__vmValidateRuntime); if not __rnFinalOk then __vmError(__rnFinalMessage or 'LuaRN runtime integrity validation failed.',0) end; return __vmUnpack(__rnResults,1,__rnResults.n)
`;
    const output = runtime.replace(/\s+/g, ' ').trim();
    const renamed = obfuscateGeneratedIdentifiers(output);
    return randomizeGeneratedNumerals(renamed);
  }


  // Control-flow obfuscation (v3.1): statement runs are wrapped in
  // opaque-predicate branches. The predicate is provably true at compile time,
  // but folding it requires constant propagation through two chained synthetic
  // locals, which generic AST-level analyzers do not perform. The dead branch
  // carries a mutated copy of the original statements: never executes, but is
  // plausible enough that CFG analysis cannot dismiss it without solving the
  // predicate. Protection level 1 skips the pass entirely.
  function obfuscateControlFlow(ast, protection, source) {
    const STATEMENT_TYPES = { Local: true, LocalFunction: true, Assign: true, CompoundAssign: true, CallStatement: true, Return: true, If: true, While: true, Repeat: true, NumericFor: true, GenericFor: true, Do: true, Break: true, Continue: true };
    const entropy = new Uint32Array(4);
    fillEntropy(entropy);
    let prefix = '__lro' + entropy[0].toString(16).padStart(8, '0') + '_';
    while (source.indexOf(prefix) >= 0) {
      fillEntropy(entropy);
      prefix = '__lro' + entropy[0].toString(16).padStart(8, '0') + '_';
    }
    let wrapCount = 0;
    const WRAP_LIMIT = protection === 3 ? 500 : 250;
    const chance = protection === 3 ? 70 : 35;
    let stableDecisionState = 2166136261;
    for (let sourceIndex = 0; sourceIndex < source.length; sourceIndex += 1) {
      stableDecisionState = Math.imul(stableDecisionState ^ source.charCodeAt(sourceIndex), 16777619) >>> 0;
    }
    let decisionCounter = 0;
    function shouldWrap(runLength) {
      decisionCounter += 1;
      const decision = (stableDecisionState ^
        Math.imul(decisionCounter, 0x9e3779b1) ^
        Math.imul(runLength, 0x85ebca6b)) >>> 0;
      return (decision % 100) < chance;
    }
    function rand32() {
      const single = new Uint32Array(1);
      fillEntropy(single);
      return single[0];
    }
    function isWrappable(stmt) {
      return stmt.type === 'CallStatement' || stmt.type === 'Assign' || stmt.type === 'CompoundAssign';
    }
    function cloneNode(node) { return JSON.parse(JSON.stringify(node)); }
    function mutateNumbers(node) {
      if (!node || typeof node !== 'object') return;
      if (Array.isArray(node)) { node.forEach(mutateNumbers); return; }
      if (node.type === 'Number' && typeof node.value === 'string') {
        const parsed = Number(node.value);
        if (Number.isSafeInteger(parsed) && parsed >= 0 && (rand32() % 2) === 0) {
          node.value = String(parsed + 1 + (rand32() % 9999));
        }
      }
      for (const key of Object.keys(node)) {
        const value = node[key];
        if (value && typeof value === 'object') mutateNumbers(value);
      }
    }
    function mkName(name) { return { type: 'Name', name }; }
    function mkNumber(value) { return { type: 'Number', value: String(value) }; }
    function wrapRun(run) {
      run.forEach((stmt) => visitAny(stmt));
      const s1 = 1 + (rand32() % 4999999);
      const s2 = 1 + (rand32() % 4999999);
      const c = 1 + (rand32() % 999999);
      const t = s1 * 3 + c;
      const r = (((t * t - t + s2) % 2147483647) + 2147483647) % 2147483647;
      const name1 = prefix + (wrapCount * 2 + 1);
      const name2 = prefix + (wrapCount * 2 + 2);
      wrapCount += 1;
      const preamble = [
        { type: 'Local', names: [name1], values: [mkNumber(s1)] },
        { type: 'Assign', targets: [mkName(name1)], values: [{ type: 'Binary', op: '+', left: { type: 'Binary', op: '*', left: mkName(name1), right: mkNumber(3) }, right: mkNumber(c) }] },
        { type: 'Local', names: [name2], values: [mkNumber(s2)] }
      ];
      const condition = {
        type: 'Binary', op: '==',
        left: { type: 'Binary', op: '%', left: { type: 'Binary', op: '+', left: { type: 'Binary', op: '-', left: { type: 'Binary', op: '*', left: mkName(name1), right: mkName(name1) }, right: mkName(name1) }, right: mkName(name2) }, right: mkNumber(2147483647) }, right: mkNumber(r)
      };
      const deadBody = run.map((stmt) => cloneNode(stmt));
      deadBody.forEach(mutateNumbers);
      const wrapper = { type: 'If', branches: [{ condition, body: run }], otherwise: deadBody };
      wrapper.__lroWrapped = true;
      return preamble.concat([wrapper]);
    }
    function visitBody(list) {
      const out = [];
      let i = 0;
      while (i < list.length) {
        const stmt = list[i];
        if (stmt && typeof stmt === 'object' && isWrappable(stmt) && !stmt.__lroWrapped) {
          let j = i;
          while (j < list.length && isWrappable(list[j]) && !list[j].__lroWrapped) j += 1;
          const len = j - i;
          if (len >= 2 && len <= 40 && shouldWrap(len) && wrapCount < WRAP_LIMIT) {
            out.push(...wrapRun(list.slice(i, j)));
          } else {
            for (let k = i; k < j; k += 1) { out.push(list[k]); visitAny(list[k]); }
          }
          i = j;
        } else {
          out.push(stmt);
          if (!(stmt && stmt.__lroWrapped)) visitAny(stmt);
          i += 1;
        }
      }
      list.length = 0;
      for (const item of out) list.push(item);
    }
    function visitAny(node) {
      if (!node || typeof node !== 'object') return;
      if (Array.isArray(node)) {
        if (node.length && node.every((item) => item && typeof item === 'object' && STATEMENT_TYPES[item.type])) visitBody(node);
        else node.forEach(visitAny);
        return;
      }
      for (const key of Object.keys(node)) {
        const value = node[key];
        if (value && typeof value === 'object') visitAny(value);
      }
    }
    visitAny(ast);
      return wrapCount;
  }

  const PROTECTION_LEVEL_NAMES = { light: 1, standard: 2, maximum: 3 };
  // Accepts the numeric level (1/2/3), a numeral string ("1"/"2"/"3"), or the
  // case-insensitive tier name ("light"/"standard"/"maximum") so API callers can
  // send either form shown in the product UI. Returns null for an invalid value.
  function normalizeProtectionLevel(value) {
    if (value === undefined) return 2;
    if (typeof value === 'number' && Number.isInteger(value) && value >= 1 && value <= 3) return value;
    if (typeof value === 'string') {
      const trimmed = value.trim();
      if (/^[123]$/.test(trimmed)) return Number(trimmed);
      const named = PROTECTION_LEVEL_NAMES[trimmed.toLowerCase()];
      if (named !== undefined) return named;
    }
    return null;
  }

  function compile(source, options) {
    if (typeof source !== 'string') throw new TypeError('LuaRN VM compiler expects source text.');
    const compileOptions = (options && typeof options === 'object' && !Array.isArray(options)) ? options : {};
    const deterministic = compileOptions.uniqueOutput === false;
    if (deterministic) seedEntropyStream(hashTextToSeedWords(source + '|LuaRN-vm|' + VERSION));
    else clearEntropyStream();
    try {
      if (!source.trim()) fail('source is empty');
      const protection = normalizeProtectionLevel(compileOptions.protection);
      if (protection === null) fail('protection must be 1 (light), 2 (standard), or 3 (maximum)');
      const parser = new Parser(source);
      const ast = parser.parse();
      parser.tokens = null;
      parser.source = '';
      if (protection >= 2) obfuscateControlFlow(ast, protection >= 3 ? 3 : 2, source);
      const protos = [];
      const rootCompiler = new FunctionCompiler(protos, null, null, null, true);
      rootCompiler.compileBody(ast.body, false);
      ast.body = null;
      validatePrototypes(protos);
      return renderVM(protos, { protection });
    } finally {
      clearEntropyStream();
    }
  }

  Object.defineProperty(root, 'LuaRNVMCompiler', {
    value: Object.freeze({ version: VERSION, revision: ENGINE_REVISION, compile }),
    configurable: true,
    writable: true
  });
})(typeof globalThis !== 'undefined' ? globalThis : window);
