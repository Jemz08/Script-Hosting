-- v2driver.lua -- browser-side entry point for the layer 12 pipeline.
--
-- The page defines __ACTION ("build" | "run" | "fix"), __SRC, __CODE,
-- __PRESET, __SEED (-1 = auto), __MAXSTEPS and __SECONDS, mounts the v2
-- modules under their `src.*` names and then runs this chunk in the Lua VM.
--
-- Result framing (fields separated by \1):
--
--   status \1 jsonLength \1 json \1 code
--
-- `json` is pure ASCII (its string values are percent-encoded), so its byte
-- length is also its JavaScript string length and the header can be sliced
-- safely. `code` is whatever remains of the frame: raw UTF-8, never
-- length-sliced, so multi-byte symbols in the payload survive transport.
--
-- Large sources are built in pieces (src.split + src.big). Each finished
-- piece is handed to the host right away through __PUSH, so no single string
-- ever holds the whole artifact and the page can assemble a blob. Streamed
-- builds leave `code` empty and set "streamed": true in the JSON.

local function pct(s)
  s = tostring(s)
  local out = {}
  for i = 1, #s do
    local b = s:byte(i)
    if (b >= 48 and b <= 57) or (b >= 65 and b <= 90) or
       (b >= 97 and b <= 122) or b == 32 or b == 46 or b == 95 or
       b == 45 or b == 47 or b == 58 or b == 44 then
      out[#out + 1] = string.char(b)
    else
      out[#out + 1] = string.format("%%%02X", b)
    end
  end
  return table.concat(out)
end

local function q(s) return '"' .. pct(s) .. '"' end
local function num(v) return string.format("%.0f", math.floor(tonumber(v) or 0)) end
local function bool(v) return v and "true" or "false" end

local function finish(status, json, code)
  json = json or ""
  return table.concat({ status, tostring(#json), json, code or "" },
    string.char(1))
end

local function errorsJson(errs)
  local parts = {}
  local count = #(errs or {})
  if count > 20 then count = 20 end
  for i = 1, count do
    local e = errs[i]
    parts[#parts + 1] = '{"line":' .. num(e.line) .. ',"col":' .. num(e.col) ..
      ',"msg":' .. q(e.msg or "") .. '}'
  end
  return "[" .. table.concat(parts, ",") .. "]"
end

local function statsJson(stats)
  if not stats then return "null" end
  return "{" ..
    '"bytes":' .. num(stats.bytes) ..
    ',"protos":' .. num(stats.protos) ..
    ',"instructions":' .. num(stats.instructions) ..
    ',"opcodes":' .. num(stats.opcodes) ..
    ',"aliases":' .. num(stats.aliases) ..
    ',"decoys":' .. num(stats.decoys) ..
    ',"payload":' .. num(stats.payloadBytes) ..
    ',"intPeriod":' .. num(stats.integrityPeriod) ..
    ',"smBlocks":' .. num(stats.selfmodBlocks) ..
    ',"smProtos":' .. num(stats.selfmodProtos) ..
    ',"adProbes":' .. num(stats.antidebugProbes) ..
    "}"
end

local RUN_LIMIT = 24000

local function runJson(run)
  if not run then return "null" end
  local output = run.output or ""
  local truncated = false
  if #output > RUN_LIMIT then
    output = output:sub(1, RUN_LIMIT) ..
      "\n... [" .. tostring(#run.output - RUN_LIMIT) .. " B kirpildi]"
    truncated = true
  end
  return "{" ..
    '"ok":' .. bool(run.ok) ..
    ',"stage":' .. q(run.stage or "") ..
    ',"output":' .. q(output) ..
    ',"truncated":' .. bool(truncated) ..
    ',"error":' .. q(run.error or "") ..
    ',"steps":' .. num(run.steps) ..
    ',"elapsed":' .. num(run.elapsed) ..
    "}"
end

local function attemptsJson(list)
  local parts = {}
  for i = 1, #(list or {}) do
    local a = list[i]
    parts[#parts + 1] = "{" ..
      '"index":' .. num(a.index) ..
      ',"label":' .. q(a.label or "") ..
      ',"preset":' .. q(a.preset or "") ..
      ',"ok":' .. bool(a.ok) ..
      ',"match":' .. bool(a.match) ..
      ',"reason":' .. q(a.reason or a.stage or "") ..
      ',"ms":' .. num(a.ms) ..
      "}"
  end
  return "[" .. table.concat(parts, ",") .. "]"
end

local NUM_STATS = {
  "bytes", "protos", "instructions", "opcodes", "aliases", "decoys",
  "payloadBytes", "integrityPeriod", "selfmodBlocks", "selfmodProtos",
  "antidebugProbes",
}

local function addStats(acc, stats)
  if not stats then return acc end
  for i = 1, #NUM_STATS do
    local key = NUM_STATS[i]
    acc[key] = (acc[key] or 0) + (tonumber(stats[key]) or 0)
  end
  return acc
end

local function buildJson(result, ms, extra)
  return "{" ..
    '"kind":"build",' ..
    '"ok":' .. bool(result.ok) ..
    ',"stage":' .. q(result.stage or "") ..
    ',"seed":' .. num(result.seed) ..
    ',"preset":' .. q(result.preset or "") ..
    ',"errors":' .. errorsJson(result.errors) ..
    ',"stats":' .. statsJson(result.stats) ..
    ',"selfmod":' .. bool(result.selfmod) ..
    ',"antidebug":' .. bool(result.antidebug) ..
    ',"integrity":' .. bool(result.integrity) ..
    (extra or "") ..
    ',"ms":' .. num(ms) ..
    "}"
end

local function checkJson(check)
  return "{" ..
    '"kind":"run",' ..
    '"ok":' .. bool(check.ok) ..
    ',"verified":' .. bool(check.verified) ..
    ',"reason":' .. q(check.reason or "") ..
    ',"note":' .. q(check.note or "") ..
    ',"source":' .. runJson(check.reference) ..
    ',"obfuscated":' .. runJson(check.candidate) ..
    "}"
end

local function fixJson(result)
  return "{" ..
    '"kind":"fix",' ..
    '"ok":' .. bool(result.ok) ..
    ',"stage":' .. q(result.stage or "") ..
    ',"verified":' .. bool(result.verified) ..
    ',"note":' .. q(result.note or "") ..
    ',"seed":' .. num(result.seed) ..
    ',"preset":' .. q(result.preset or "") ..
    ',"stats":' .. statsJson(result.stats) ..
    ',"selfmod":' .. bool(result.selfmod) ..
    ',"antidebug":' .. bool(result.antidebug) ..
    ',"integrity":' .. bool(result.integrity) ..
    ',"attempts":' .. attemptsJson(result.attempts) ..
    ',"source":' .. runJson(result.reference) ..
    ',"obfuscated":' .. runJson(result.run) ..
    ',"errors":' .. errorsJson(result.errors) ..
    ',"ms":' .. num(result.ms) ..
    "}"
end

local function buildOptions(base, override)
  local o = {
    preset = base.preset, seed = base.seed,
    flatten = base.flatten, opaque = base.opaque,
    selfmod = base.selfmod, antidebug = base.antidebug,
    integrity = base.integrity, executor = base.executor,
    gethui = base.gethui, antiwebhook = base.antiwebhook,
  }
  if override then
    o.flatten = override.flatten
    o.opaque = override.opaque
  end
  return o
end

-- The compact engine only exists so a trivial snippet (`print("h")`) does not
-- carry the full randomized runtime. Everything that is an actual script goes
-- through the VM pipeline for the strongest result.
local COMPACT_MAX = 2048
-- If the strong front end rejects a small file, the compact parser still gets
-- a chance before the build is reported as failed.
local COMPACT_FALLBACK_MAX = 327680

-- --------------------------------------------------------------- compact seal
-- The compact engine is a source-to-source emitter, so its output is a readable
-- Lua VM body: dumps expose every local and every `end`. The seal runs after
-- emission: the finished chunk is LZSS-packed, XOR-scrambled with a per-build
-- key, re-encoded over a 91-symbol alphabet and padded with noise, leaving one
-- bracket string plus a decoder. The decoder stops at the stored length, so the
-- padding is indistinguishable from payload. The decoder itself is a state
-- machine keyed by seed-chosen numbers: every stage is a value in a dispatch
-- table, each stage returns the next state, every identifier is random per
-- build, and the stub never declares a single `local`.
local SEAL_MAX = 1024 * 1024
local SEAL_WINDOW = 2048
local SEAL_MIN = 3
local SEAL_MAXLEN = 18

local function sealStep(base)
  local st = math.floor(tonumber(base) or 0) % 4294967296
  return function()
    st = (st * 1664525 + 1013904223) % 4294967296
    return math.floor(st / 65536) % 65536
  end
end

local SEAL_NIBBLE
do
  SEAL_NIBBLE = {}
  for i = 0, 15 do
    local row = {}
    for j = 0, 15 do
      local r, bit, a, b = 0, 1, i, j
      for _ = 1, 4 do
        if a % 2 ~= b % 2 then r = r + bit end
        a = (a - a % 2) / 2
        b = (b - b % 2) / 2
        bit = bit * 2
      end
      row[j] = r
    end
    SEAL_NIBBLE[i] = row
  end
end

local function sealXor(a, b)
  return SEAL_NIBBLE[(a - a % 16) / 16][(b - b % 16) / 16] * 16 +
    SEAL_NIBBLE[a % 16][b % 16]
end

-- 33..126 minus `"`, `\` and `]` keeps the blob embeddable in a long bracket
-- without escapes and makes a stray quote or bracket harmless.
local function sealAlphabet(step)
  local bytes = {}
  for b = 33, 126 do
    if b ~= 34 and b ~= 92 and b ~= 93 then bytes[#bytes + 1] = b end
  end
  for i = #bytes, 2, -1 do
    local j = step() % i + 1
    bytes[i], bytes[j] = bytes[j], bytes[i]
  end
  local out = {}
  for i = 1, #bytes do out[i] = string.char(bytes[i]) end
  return table.concat(out)
end

-- LZSS: 1 bit flag, literals are 8 bits, matches are 11-bit distance (1-based)
-- plus 4-bit length offset from SEAL_MIN. The original byte length is the
-- first four bytes (little endian) so the decoder knows where to stop.
local function sealPack(s)
  local n = #s
  local out, on = {}, 0
  local acc, nbits = 0, 0
  local function put(v, k)
    acc = acc + v * 2 ^ nbits
    nbits = nbits + k
    while nbits >= 8 do
      on = on + 1
      out[on] = string.char(acc % 256)
      acc = (acc - acc % 256) / 256
      nbits = nbits - 8
    end
  end
  on = on + 1; out[on] = string.char(n % 256)
  on = on + 1; out[on] = string.char(math.floor(n / 256) % 256)
  on = on + 1; out[on] = string.char(math.floor(n / 65536) % 256)
  on = on + 1; out[on] = string.char(math.floor(n / 16777216) % 256)

  local byte = string.byte
  local head, prev = {}, {}
  local i = 1
  while i <= n do
    local bestLen, bestOff = 0, 0
    local maxLen = SEAL_MAXLEN
    if maxLen > n - i + 1 then maxLen = n - i + 1 end
    if maxLen >= SEAL_MIN then
      local h = (byte(s, i) * 257 + byte(s, i + 1)) * 257 + byte(s, i + 2)
      h = h % 4096
      local cand = head[h]
      local tries = 0
      while cand and tries < 48 do
        local dist = i - cand
        if dist > SEAL_WINDOW then break end
        local l = 0
        while l < maxLen and byte(s, cand + l) == byte(s, i + l) do
          l = l + 1
        end
        if l > bestLen then
          bestLen, bestOff = l, dist
          if l >= maxLen then break end
        end
        cand = prev[cand]
        tries = tries + 1
      end
      prev[i] = head[h]
      head[h] = i
    end
    if bestLen >= SEAL_MIN then
      put(1, 1)
      put(bestOff - 1, 11)
      put(bestLen - SEAL_MIN, 4)
      for k = i + 1, i + bestLen - 1 do
        if k + SEAL_MIN - 1 <= n then
          local h = (byte(s, k) * 257 + byte(s, k + 1)) * 257 + byte(s, k + 2)
          h = h % 4096
          prev[k] = head[h]
          head[h] = k
        end
      end
      i = i + bestLen
    else
      put(0, 1)
      put(byte(s, i), 8)
      i = i + 1
    end
  end
  if nbits > 0 then
    on = on + 1
    out[on] = string.char(acc % 256)
  end
  return table.concat(out)
end

-- 13 bits per symbol pair over 91 symbols; the tail is always a full pair so
-- the decoder never sees an odd count.
local function sealEncode(data, alpha)
  local sym = {}
  for i = 1, #alpha do sym[i] = alpha:sub(i, i) end
  local out, on = {}, 0
  local b, n = 0, 0
  local byte = string.byte
  for i = 1, #data do
    b = b + byte(data, i) * 2 ^ n
    n = n + 8
    while n >= 13 do
      local q = b % 8192
      b = (b - q) / 8192
      n = n - 13
      on = on + 1; out[on] = sym[q % 91 + 1]
      on = on + 1; out[on] = sym[math.floor(q / 91) + 1]
    end
  end
  if n > 0 then
    on = on + 1; out[on] = sym[b % 91 + 1]
    on = on + 1; out[on] = sym[math.floor(b / 91) + 1]
  end
  return table.concat(out)
end

local SEAL_ROLES = {
  "blob", "alpha", "key", "disp", "state", "chaff", "gl", "str", "chf", "tbl", "mth",
  "mthMin", "tblConcat", "typ", "sel", "pcall", "setenv", "loadf", "loads",
  "dbgt", "dumpf", "hookf", "map", "xtab", "xfn", "dec", "decN", "v", "b", "n", "q",
  "c", "kk", "chunks", "tmp", "text", "len", "bp", "bb", "bn", "reader", "rq",
  "mv", "out", "outN", "off", "ml", "fn", "bad", "s", "prev", "h", "ks", "x",
  "tk",
}
local SEAL_RESERVED = { ["do"] = true, ["if"] = true, ["in"] = true, ["or"] = true }

-- Every identifier and state number is drawn from the seed, so two builds of
-- the same file share no stub name. Two-letter names cover ~55 roles and the
-- four two-letter Lua keywords are excluded.
local function sealPlan(step)
  local used, names = {}, {}
  local letters = "abcdefghijklmnopqrstuvwxyz"
  local function pick()
    while true do
      local a, b = step() % 26 + 1, step() % 26 + 1
      local name = letters:sub(a, a) .. letters:sub(b, b)
      if not used[name] and not SEAL_RESERVED[name] then
        used[name] = true
        return name
      end
    end
  end
  for i = 1, #SEAL_ROLES do names[SEAL_ROLES[i]] = pick() end
  local seen, ids = {}, {}
  for i = 1, 16 do
    local v
    repeat v = 1000 + step() % 90000 until not seen[v]
    seen[v] = true
    ids[i] = v
  end
  local order = {}
  for i = 1, 16 do order[i] = i end
  for i = 16, 2, -1 do
    local j = step() % i + 1
    order[i], order[j] = order[j], order[i]
  end
  -- Any odd multiplier walks all 16 key slots, so the key is read out of
  -- order by a seed-chosen step instead of the obvious 1..16 cycle. The
  -- keystream tap (high or low half) and the re-check period vary per build.
  return {
    n = names, id = ids, order = order, mul = step() % 8 * 2 + 1,
    tap = step() % 2, tick = 2 + step() % 2,
  }
end

local function sealStub(alpha, blob, key, plan)
  local n, id = plan.n, plan.id
  local function f(role) return "P." .. n[role] end
  -- Environment keys are assembled from byte codes at runtime, so the stub
  -- never spells `dump`, `gethook` or `debug` in plain text, and every byte
  -- built during decode goes through the snapshotted char function.
  local function K(word)
    local b = {}
    for i = 1, #word do b[i] = tostring(string.byte(word, i)) end
    return f("chf") .. "(" .. table.concat(b, ",") .. ")"
  end
  local B = f("blob")
  -- Nothing here calls getfenv: the one table handle is `_ENV` on 5.2+ and
  -- `_G` everywhere else, so an environment logger records a single global
  -- read instead of a getfenv/getgenv walk. Luau is detected twice (version
  -- string plus the Luau-only `table.clone`) so no legacy branch can fire on
  -- an executor where `_VERSION` is missing.
  local luau = "(" .. f("str") .. "[" .. K("find") .. "](_VERSION or \"\"," .. K("Luau") .. ")" ..
    " or " .. f("tbl") .. "[" .. K("clone") .. "])"
  local notLuau = "not " .. luau
  local dbg = f("dbgt")
  local ksStmt = plan.tap == 0
    and (f("ks") .. "=(" .. f("s") .. "-" .. f("s") .. "%256)/256%256 ")
    or (f("ks") .. "=" .. f("s") .. "%256 ")

  local snap = table.concat({
    f("gl") .. "=_ENV or _G",
    f("str") .. "=string",
    f("chf") .. "=" .. f("str") .. "[" .. f("str") .. ".char(99,104,97,114)]",
    f("tbl") .. "=" .. f("gl") .. "[" .. K("table") .. "] or table",
    f("mth") .. "=" .. f("gl") .. "[" .. K("math") .. "] or math",
    f("mthMin") .. "=" .. f("mth") .. "[" .. K("min") .. "]",
    f("tblConcat") .. "=" .. f("tbl") .. "[" .. K("concat") .. "]",
    f("typ") .. "=" .. f("gl") .. "[" .. K("type") .. "] or type",
    f("sel") .. "=" .. f("gl") .. "[" .. K("select") .. "] or select",
    f("pcall") .. "=" .. f("gl") .. "[" .. K("pcall") .. "] or pcall",
    f("setenv") .. "=" .. f("gl") .. "[" .. K("setfenv") .. "] or setfenv",
    f("loads") .. "=" .. f("gl") .. "[" .. K("loadstring") .. "] or loadstring",
    f("loadf") .. "=" .. f("loads") .. " or " .. f("gl") .. "[" .. K("load") .. "]",
    f("dbgt") .. "=" .. f("gl") .. "[" .. K("debug") .. "] or debug or {}",
    f("dumpf") .. "=" .. f("str") .. " and " .. f("str") .. "[" .. K("dump") .. "]",
    f("hookf") .. "=" .. notLuau .. " and " .. dbg .. "[" .. K("gethook") .. "]",
    f("chaff") .. "={print,pairs,ipairs,tostring,tonumber,rawget,rawset,next,os," ..
      "coroutine,utf8}",
  }, " ")

  local nib = f("xfn") .. "=function(a,b) if a==0 then return b end if b==0 then return a end " ..
    "return 2*" .. f("xfn") .. "((a-a%2)/2,(b-b%2)/2)+((a%2)~=(b%2) and 1 or 0) end"
  local tab = f("xtab") .. "={} for i=0,15 do " .. f("xtab") .. "[i]={} for j=0,15 do " ..
    f("xtab") .. "[i][j]=" .. f("xfn") .. "(i,j) end end"
  local map = f("map") .. "={} for i=1,#" .. f("alpha") .. " do " .. f("map") .. "[" ..
    f("alpha") .. ":byte(i)]=i-1 end"

  -- Stream cipher: the state advances with the key symbol and the byte index,
  -- the keystream byte is folded in through the nibble table, and every byte
  -- is chained onto the previous plaintext byte. The four bytes after the
  -- length header carry a checksum of the decompressed payload.
  local dec = "if #" .. B .. "<8 then " .. f("bad") .. "[1]=0 end " ..
    f("dec") .. "={} " .. f("decN") .. "=0 " .. f("v") .. "=-1 " .. f("b") .. "=0 " ..
    f("n") .. "=0 " .. f("s") .. "=2166136261 " .. f("prev") .. "=0 for i=1,#" ..
    B .. " do " .. f("q") .. "=" .. f("map") .. "[" ..
    B .. ":byte(i)] if " .. f("v") .. "<0 then " .. f("v") .. "=" .. f("q") .. " else " ..
    f("q") .. "=" .. f("v") .. "+" .. f("q") .. "*91 " .. f("b") .. "=" .. f("b") .. "+" ..
    f("q") .. "*2^" .. f("n") .. " " .. f("n") .. "=" .. f("n") .. "+13 " .. f("v") ..
    "=-1 while " .. f("n") .. ">=8 do " .. f("decN") .. "=" .. f("decN") .. "+1 " ..
    f("c") .. "=" .. f("b") .. "%256 " .. f("kk") .. "=" .. f("map") .. "[" .. f("key") ..
    ":byte((" .. f("decN") .. "-1)*" .. plan.mul .. "%16+1)] " .. f("s") .. "=(" .. f("s") .. "*1664525+" ..
    f("kk") .. "*131+" .. f("decN") .. ")%4294967296 " .. ksStmt .. f("x") .. "=" .. f("xtab") .. "[(" .. f("c") ..
    "-" .. f("c") .. "%16)/16][(" .. f("ks") .. "-" .. f("ks") .. "%16)/16]*16+" ..
    f("xtab") .. "[" .. f("c") .. "%16][" .. f("ks") .. "%16] " .. f("dec") .. "[" ..
    f("decN") .. "]=(" .. f("x") .. "-" .. f("prev") .. ")%256 " .. f("prev") .. "=" ..
    f("dec") .. "[" .. f("decN") .. "] " .. f("b") ..
    "=(" .. f("b") .. "-" .. f("c") .. ")/256 " .. f("n") .. "=" .. f("n") .. "-8 end end end"

  local str1 = f("chunks") .. "={} for i=1," .. f("decN") .. ",512 do " .. f("tmp") ..
    "={} for j=i," .. f("mthMin") .. "(i+511," .. f("decN") .. ") do " .. f("tmp") ..
    "[#" .. f("tmp") .. "+1]=" .. f("chf") .. "(" .. f("dec") .. "[j]) end " ..
    f("chunks") .. "[#" .. f("chunks") .. "+1]=" .. f("tblConcat") .. "(" .. f("tmp") ..
    ") end " .. f("dec") .. "=nil " .. f("text") .. "=" .. f("tblConcat") .. "(" ..
    f("chunks") .. ")"

  local len = f("len") .. "=" .. f("text") .. ":byte(1)+" .. f("text") .. ":byte(2)*256+" ..
    f("text") .. ":byte(3)*65536+" .. f("text") .. ":byte(4)*16777216 " .. f("bp") ..
    "=9 " .. f("bb") .. "=0 " .. f("bn") .. "=0 " .. f("h") .. "=2166136261"

  local read = f("reader") .. "=function(k) while " .. f("bn") .. "<k do " .. f("bb") ..
    "=" .. f("bb") .. "+(" .. f("text") .. ":byte(" .. f("bp") .. ") or 0)*2^" ..
    f("bn") .. " " .. f("bp") .. "=" .. f("bp") .. "+1 " .. f("bn") .. "=" .. f("bn") ..
    "+8 end " .. f("rq") .. "=2^k " .. f("mv") .. "=" .. f("bb") .. "%" .. f("rq") ..
    " " .. f("bb") .. "=(" .. f("bb") .. "-" .. f("mv") .. ")/" .. f("rq") .. " " ..
    f("bn") .. "=" .. f("bn") .. "-k return " .. f("mv") .. " end"

  local lz = f("out") .. "={} " .. f("outN") .. "=0 while " .. f("outN") .. "<" ..
    f("len") .. " do if " .. f("reader") .. "(1)==1 then " .. f("off") .. "=" ..
    f("reader") .. "(11)+1 " .. f("ml") .. "=" .. f("reader") .. "(4)+3 for j=1," ..
    f("ml") .. " do " .. f("outN") .. "=" .. f("outN") .. "+1 " .. f("out") .. "[" ..
    f("outN") .. "]=" .. f("out") .. "[" .. f("outN") .. "-" .. f("off") .. "] " ..
    f("h") .. "=(" .. f("h") .. "*31+" .. f("out") .. "[" .. f("outN") ..
    "])%4294967296 end else " .. f("outN") .. "=" .. f("outN") .. "+1 " .. f("out") ..
    "[" .. f("outN") .. "]=" .. f("reader") .. "(8) " .. f("h") .. "=(" .. f("h") ..
    "*31+" .. f("out") .. "[" .. f("outN") .. "])%4294967296 end end " ..
    "if " .. f("text") .. ":byte(5)+" .. f("text") .. ":byte(6)*256+" .. f("text") ..
    ":byte(7)*65536+" .. f("text") .. ":byte(8)*16777216~=" .. f("h") .. " then " ..
    f("bad") .. "[1]=0 end"

  local str2 = f("chunks") .. "={} for i=1," .. f("outN") .. ",512 do " .. f("tmp") ..
    "={} for j=i," .. f("mthMin") .. "(i+511," .. f("outN") .. ") do " .. f("tmp") ..
    "[#" .. f("tmp") .. "+1]=" .. f("chf") .. "(" .. f("out") .. "[j]) end " ..
    f("chunks") .. "[#" .. f("chunks") .. "+1]=" .. f("tblConcat") .. "(" .. f("tmp") ..
    ") end " .. f("out") .. "=nil " .. f("text") .. "=" .. f("tblConcat") .. "(" ..
    f("chunks") .. ")"

  local ld = "if _ENV then " .. f("fn") .. "=" .. f("sel") .. "(2," .. f("pcall") ..
    "(" .. f("loadf") .. "," .. f("text") .. ',"=s","t",_ENV)) if ' .. f("typ") .. "(" ..
    f("fn") .. ')~="function" then ' .. f("fn") .. "=" .. f("loadf") .. "(" .. f("text") ..
    ") end elseif " .. luau .. " then " .. f("fn") .. "=" .. f("loadf") .. "(" ..
    f("text") .. ") else " .. f("fn") .. "=" .. f("loadf") .. "(" .. f("text") ..
    ',"=s") if ' .. f("fn") .. " and " .. f("setenv") .. " then " .. f("pcall") .. "(" ..
    f("setenv") .. "," .. f("fn") .. "," .. f("gl") .. ") end end"

  local check = "if " .. f("typ") .. "(" .. f("fn") .. ')~="function" then ' .. f("bad") ..
    "[1]=0 end if " .. f("dumpf") .. " and " .. f("str") .. "[" .. K("dump") .. "]~=" ..
    f("dumpf") .. " then " .. f("bad") .. "[1]=0 end if " .. f("hookf") .. " and " ..
    f("hookf") .. "~=" .. dbg .. "[" .. K("gethook") .. "] then " .. f("bad") .. "[1]=0 end"

  local decoyA = f("q") .. "=(" .. f("q") .. " or 0)+1 " .. f("b") .. "=(" .. f("b") .. " or 0)*2"
  local decoyB = f("n") .. "=(" .. f("n") .. " or 0)+(" .. f("q") .. " or 0)"
  local decoyC = f("v") .. "=(" .. f("v") .. " or 0)-1"
  local decoyD = f("c") .. "=(" .. f("c") .. " or 0)+3"

  local stages = {
    { id[1], snap, id[2] }, { id[2], nib, id[3] }, { id[3], tab, id[4] },
    { id[4], map, id[5] }, { id[5], dec, id[6] }, { id[6], str1, id[7] },
    { id[7], len, id[8] }, { id[8], read, id[9] }, { id[9], lz, id[10] },
    { id[10], str2, id[11] }, { id[11], ld, id[12] }, { id[12], check, false },
    { id[13], decoyA, id[14] }, { id[14], decoyB, id[13] },
    { id[15], decoyC, id[16] }, { id[16], decoyD, id[15] },
  }
  local parts = {}
  for i = 1, #plan.order do
    local s = stages[plan.order[i]]
    parts[i] = "[" .. s[1] .. "]=function(P) " .. s[2] ..
      (s[3] and (" return " .. s[3]) or " return nil") .. " end"
  end
  local disp = f("disp") .. "={" .. table.concat(parts, ",") .. "}"
  local state = f("state")
  -- The loop re-arms the identity checks on every other dispatch, so a hook or
  -- dump override installed mid-decode is caught before load sees the payload.
  local tick = f("tk") .. "=(" .. f("tk") .. " or 0)+1 if " .. f("tk") .. "%" ..
    plan.tick .. "==0 and((" ..
    f("hookf") .. " and " .. f("hookf") .. "~=" .. dbg .. "[" .. K("gethook") .. "])or(" ..
    f("dumpf") .. " and " .. f("str") .. "[" .. K("dump") .. "]~=" .. f("dumpf") .. ")or(" ..
    f("chf") .. "~=" .. f("str") .. "[" .. f("str") .. ".char(99,104,97,114)])or #" ..
    B .. "<8)then " .. f("bad") .. "[1]=0 end"
  local loop = state .. "=" .. id[1] .. " while " .. state .. " do " .. state .. "=" ..
    f("disp") .. "[" .. state .. "](P) " .. tick .. " end"
  local wipeParts = {}
  for i = 1, #SEAL_ROLES do
    if SEAL_ROLES[i] ~= "fn" then wipeParts[#wipeParts + 1] = f(SEAL_ROLES[i]) .. "=nil" end
  end
  local wipe = table.concat(wipeParts, " ")
  -- The blob, alphabet and key are assigned inside __call so the outer
  -- setmetatable call receives an empty table: an environment logger records
  -- call arguments, and there is nothing left for it to serialize. Once the
  -- payload is loaded, every decoder field is dropped before the call runs.
  return "return setmetatable({},{__call=function(P,...)\n" ..
    f("blob") .. "=[==[" .. blob .. "]==] " ..
    f("alpha") .. '="' .. alpha .. '" ' ..
    f("key") .. '="' .. key .. '"\n' ..
    disp .. "\n" .. loop .. "\n" .. wipe ..
    "\nreturn " .. f("fn") .. "(...)\nend})(...)"
end

-- Returns the sealed chunk, or nil when the code is too large to seal (the
-- build then ships the plain compact output rather than spending seconds).
local function sealWrap(code, seed)
  if type(code) ~= "string" or code == "" then return nil end
  if #code > SEAL_MAX then return nil end
  local ok, sealed = pcall(function()
    local step = sealStep(seed)
    local alpha = sealAlphabet(step)
    local plan = sealPlan(step)
    local key = {}
    for i = 1, 16 do key[i] = step() % 91 end
    local packed = sealPack(code)
    local h = 2166136261
    for i = 1, #code do
      h = (h * 31 + string.byte(code, i)) % 4294967296
    end
    local plain = packed:sub(1, 4) ..
      string.char(h % 256, math.floor(h / 256) % 256,
        math.floor(h / 65536) % 256, math.floor(h / 16777216) % 256) ..
      packed:sub(5)
    local enc, s, prev = {}, 2166136261, 0
    for i = 1, #plain do
      local kk = key[((i - 1) * plan.mul) % 16 + 1]
      s = (s * 1664525 + kk * 131 + i) % 4294967296
      local ks = plan.tap == 0 and (s - s % 256) / 256 % 256 or s % 256
      local p = string.byte(plain, i)
      enc[i] = string.char(sealXor((p + prev) % 256, ks))
      prev = p
    end
    local blob = sealEncode(table.concat(enc), alpha)
    local keystr = {}
    for i = 1, 16 do keystr[i] = alpha:sub(key[i] + 1, key[i] + 1) end
    keystr = table.concat(keystr)
    local base = #sealStub(alpha, blob, keystr, plan)
    local target = 11800 + step() % 4200
    if base < target then
      local pad = {}
      local count = target - base
      if count % 2 == 1 then count = count - 1 end
      for i = 1, count do
        local at = step() % 91 + 1
        pad[i] = alpha:sub(at, at)
      end
      blob = blob .. table.concat(pad)
    end
    return sealStub(alpha, blob, keystr, plan)
  end)
  if ok and type(sealed) == "string" then return sealed end
  return nil
end

local function compactBuild(src, seed)
  local Parser = require("v1.src.parser")
  local T = require("v1.src.transforms")
  local Resolver = require("v1.src.resolver")
  local Compiler = require("v1.src.compiler")
  local VMGen = require("v1.src.vmgen")
  local U = require("v1.src.util")
  local result = {
    ok = false, stage = "parse", seed = seed, preset = "compact",
    code = "", errors = {}, selfmod = false, antidebug = false,
    integrity = false,
  }
  U.seed(seed)
  local ast, parseErrors = Parser.parse(src, "input.lua")
  if not ast or #parseErrors > 0 then
    result.errors = parseErrors
    return result
  end
  T.deadcode(ast, { density = 3 })
  local resolved = Resolver.resolve(ast)
  if #resolved.errors > 0 then
    result.stage, result.errors = "scope", resolved.errors
    return result
  end
  local compiled = Compiler.compile(resolved, {})
  if #compiled.errors > 0 then
    result.stage, result.errors = "compile", compiled.errors
    return result
  end
  local ok, code, stats = pcall(VMGen.generate, compiled,
    { seed = seed, decoys = 64 })
  if not ok then
    result.stage = "emit"
    result.errors = { { line = 0, col = 0, msg = tostring(code) } }
    return result
  end
  local sealed = sealWrap(code, seed)
  if sealed then code = sealed end
  result.ok, result.stage, result.code, result.stats = true, "done", code, stats
  return result
end

local ok, frame = pcall(function()
  local Obfuscate = require("src.obfuscate")
  local Big = require("src.big")
  local Split = require("src.split")

  -- Drop the two source-level multipliers when they would make the build crawl.
  local function tuneCost(opts, text)
    if opts.flatten == false then return opts end
    local lines = 1
    for _ in text:gmatch("\n") do lines = lines + 1 end
    if #text > Big.FLATTEN_MAX or
       (#text > Big.DENSE_BYTES and lines < Big.DENSE_LINES) then
      opts.flatten = false
      opts.opaque = false
    end
    return opts
  end

  local maxSteps = tonumber(__MAXSTEPS) or 400000000
  local seconds = tonumber(__SECONDS) or 12
  local stepChunk = tonumber(__STEPCHUNK) or 250000
  local seed = tonumber(__SEED)
  if seed ~= nil and seed < 0 then seed = nil end
  -- A split build derives every piece seed from this base, so leaving it nil
  -- would make each piece fall back to 0 + index and repeat the same opcode
  -- keys on every build of the same file.
  if seed == nil then seed = math.floor(math.random() * 4294967296) % 4294967296 end
  local sandbox = { maxSteps = maxSteps, seconds = seconds, stepChunk = stepChunk }

  local action = tostring(__ACTION or "")
  if action == "build" then
    local bopts = { preset = __PRESET, seed = seed }
    if __FLATTEN ~= nil then bopts.flatten = __FLATTEN == 1 end
    if __OPAQUE ~= nil then bopts.opaque = __OPAQUE == 1 end
    if __SELFMOD ~= nil then bopts.selfmod = __SELFMOD == 1 end
    if __ANTIDEBUG ~= nil then bopts.antidebug = __ANTIDEBUG == 1 end
    if __INTEGRITY ~= nil then bopts.integrity = __INTEGRITY == 1 end
    if __EXECUTOR ~= nil then bopts.executor = __EXECUTOR == 1 end
    if __GETHUI ~= nil then bopts.gethui = __GETHUI == 1 end
    if __ANTIWEBHOOK ~= nil then bopts.antiwebhook = __ANTIWEBHOOK == 1 end

    local src = tostring(__SRC or "")
    local t0 = os.clock()
    local engine = tostring(__ENGINE or "auto")
    if engine ~= "vm" and #src <= COMPACT_MAX then
      local result = compactBuild(src, seed)
      if result.ok then
        local ms = math.floor((os.clock() - t0) * 1000 + 0.5)
        return finish("OK", buildJson(result, ms, ',"engine":"compact"'),
          result.code)
      end
      -- A construct the compact parser cannot read still deserves a build; the
      -- VM pipeline below has the wider front end and reports its own errors.
    end
    local plan = Big.choose(#src)
    local splitPlan = nil
    if plan then
      local attempt = Split.run(src, { chunkBytes = plan.chunkBytes })
      if not attempt.unsafe and #attempt.chunks > 1 then splitPlan = attempt end
    end

    if not splitPlan then
      -- One piece: either it fits the budget or the file uses constructs that
      -- forbid piecewise rewriting (top-level goto/labels, attributed locals).
      local opts = tuneCost(buildOptions(bopts, plan), src)
      local result = Obfuscate.run(src, opts)
      if not result.ok and engine ~= "vm" and #src <= COMPACT_FALLBACK_MAX then
        local fallback = compactBuild(src, seed)
        if fallback.ok then
          local ms = math.floor((os.clock() - t0) * 1000 + 0.5)
          return finish("OK", buildJson(fallback, ms,
            ',"engine":"compact","fallback":true'), fallback.code)
        end
      end
      local ms = math.floor((os.clock() - t0) * 1000 + 0.5)
      return finish(result.ok and "OK" or "FAIL",
        buildJson(result, ms, ',"engine":"vm"'), result.code)
    end

    local total = #splitPlan.chunks
    local bytes = 0
    local push = __PUSH
    if push == nil then push = function() end end
    local step = __STEP
    if step == nil then step = function() end end

    push(Big.header())
    local stats = {}
    local last = nil
    for i = 1, total do
      step(i, total)
      local piece = splitPlan.chunks[i]
      local opts = tuneCost(buildOptions(bopts, plan), piece.text)
      opts.seed = Big.seedFor(bopts.seed or 0, i)
      local result = Obfuscate.run(piece.text, opts)
      if not result.ok then
        -- Chunk-relative line numbers become file lines for the error panel.
        local offset = (piece.line or 1) - 1
        for k = 1, #(result.errors or {}) do
          local e = result.errors[k]
          e.line = (tonumber(e.line) or 0) + offset
        end
        result.chunk = i
        result.chunks = total
        local ms = math.floor((os.clock() - t0) * 1000 + 0.5)
        return finish("FAIL", buildJson(result, ms), "")
      end
      local open = Big.open()
      local close = Big.close(i == total, piece.returns)
      push(open)
      push(result.code)
      push(close)
      bytes = bytes + #result.code + #open + #close
      addStats(stats, result.stats)
      last = result
      result = nil
      piece.text = nil
      splitPlan.chunks[i] = nil
      collectgarbage("collect")
    end
    push(Big.footer())
    bytes = bytes + #Big.header() + #Big.footer()
    local ms = math.floor((os.clock() - t0) * 1000 + 0.5)
    local extra = ',"streamed":true' ..
      ',"bytes":' .. num(bytes) ..
      ',"chunks":' .. num(total) ..
      ',"engine":"vm"'
    local result = {
      ok = true, stage = "done", seed = bopts.seed or 0,
      preset = bopts.preset, code = "",
      errors = {}, stats = stats,
      selfmod = last and last.selfmod, antidebug = last and last.antidebug,
      integrity = last and last.integrity,
    }
    return finish("OK", buildJson(result, ms, extra), "")
  end

  if action == "run" then
    if tostring(__CODE or "") == "" then
      return finish("EMPTY", '{"kind":"run","ok":false,"reason":"no-code"}')
    end
    local Autofix = require("src.autofix")
    local check = Autofix.verify(__SRC, __CODE, sandbox)
    return finish("OK", checkJson(check))
  end

  if action == "fix" then
    local Autofix = require("src.autofix")
    local result = Autofix.run(__SRC, {
      preset = __PRESET, seed = seed,
      maxSteps = maxSteps, seconds = seconds, stepChunk = stepChunk,
    })
    return finish(result.ok and "OK" or "FAIL", fixJson(result), result.code)
  end

  return finish("BAD", '{"kind":"error","msg":' .. q("unknown action") .. "}")
end)

if not ok then
  return finish("CRASH", '{"kind":"error","msg":' .. q(tostring(frame)) .. "}")
end
return frame
