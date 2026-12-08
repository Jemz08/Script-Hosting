-- antidebug.lua -- layer 11: silent anti-debug deviation.
--
-- Pipeline position:
--   vmgen.emit(plan, { antidebug = cfg })
--
-- Detecting a debugger or an instrumentation layer must never stop the chunk:
-- a hard failure (error, os.exit, infinite loop) is easy to spot and to patch
-- out. Instead this layer removes the plaintext constants from under the
-- runtime: when a probe fires, every value-only string constant has its
-- letters rotated in place before execution starts (case preserved, z/Z wraps
-- to a/A). Instruction words, numbers, booleans, nil, global names and field
-- names are untouched, so control flow keeps advancing and nothing structural
-- can break; a hooked session simply computes on wrong data and silently
-- diverges. The entry call is additionally wrapped in a swallow-all pcall so
-- even a program error caused by the deviated constants cannot escape.
--
-- Probes (all pcall-guarded, read-only, never raise):
--   hook      active debug hook (debug.gethook/sethook instrumentation)
--   what      a fresh Lua function reports `what == "Lua"` and `linedefined >= 0`
--   func      debug.getinfo(fn, "f").func is the very same function object
--   dump      string.dump(fn) is stable and non-empty across two calls
--
-- The hook probe weighs 2 and the trip threshold is 2, so a live hook always
-- fires while a single weak probe never does on its own. Which weak probes are
-- compiled, their weights and their order are derived from the build seed; the
-- reference implementation in `Antidebug.probe` mirrors the emitted code so
-- acceptance tests can compare build and runtime decisions exactly.
local Antidebug = {}

local floor = math.floor
local concat = table.concat

Antidebug.PROBES = {
  "hook", "what", "func", "dump", "byte", "concat", "pcall", "select", "reload",
  "type", "upv", "reg", "char", "tonum", "nextp", "raw", "sm", "envid",
  "load", "mathl", "raweq", "tablel", "dump2", "format", "find",
}
Antidebug.HOOK_WEIGHT = 2
Antidebug.THRESHOLD = 2
Antidebug.TRIP = 0

-- Executor hosts legitimately install their own debug hooks and may wrap
-- string.dump/load for their sandbox. Those probes must not deviate a normal
-- executor session, or the protected program silently computes on garbage. In
-- an executor host they carry zero weight; only the library-integrity probes
-- (string.byte/concat, pcall, select) can trip, and those are never altered by
-- a healthy executor.
Antidebug.AMBIGUOUS = {
  hook = true, what = true, func = true, dump = true, reload = true, type = true,
  upv = true, reg = true, load = true, dump2 = true,
}

-- Every known executor API surface. Detection must not depend on a single
-- function: mobile and serverside executors drop some of these (some hide
-- getgenv, some only expose request/http_request). A false negative here
-- demotes nothing, so the executor's own debug hooks and dump wrappers would
-- trip the ambiguous probes and silently deviate a healthy session -- the
-- "works on some executors, not others" failure. Any one hit is enough.
Antidebug.EXECUTOR_KEYS = {
  "getgenv", "gethui", "identifyexecutor", "hookfunction", "request",
  "http_request", "syn", "getrawmetatable", "setreadonly", "cloneref",
  "getconnections", "firetouchinterest", "fireclickdetector", "queue_on_teleport",
  "getscriptbytecode", "decompile", "saveinstance", "checkcaller",
}

-- Second demotion class: pure library-behaviour probes. Healthy executors keep
-- these functions untouched, but a few sandboxes wrap one of them lazily, so a
-- single hit there weighs 1 instead of 2: two independent library swaps still
-- trip, a lone sandbox wrapper never deviates the session on its own.
Antidebug.SOFT = {
  char = true, tonum = true, nextp = true, raw = true, sm = true, envid = true,
  mathl = true, raweq = true, tablel = true, format = true, find = true,
}

function Antidebug.isExecutorHost(env)
  if type(env) ~= "table" then return false end
  local keys = Antidebug.EXECUTOR_KEYS
  for i = 1, #keys do
    if type(env[keys[i]]) == "function" then return true end
  end
  return false
end

local probeFn = function() return 1 end

local function makeRng(seed)
  local state = floor(tonumber(seed) or 0) % 4294967296
  if state < 0 then state = state + 4294967296 end
  return function(n)
    state = (state * 1664525 + 1013904223) % 4294967296
    -- The LCG's low bit alternates every step, so draw from the high half.
    return floor(state / 65536) % n + 1
  end
end

-- --------------------------------------------------------------------- plan
function Antidebug.plan(opts)
  opts = opts or {}
  local seed = floor(tonumber(opts.seed) or 0) % 4294967296
  if seed < 0 then seed = seed + 4294967296 end
  local rng = makeRng(seed + 0xA11D)
  local mask = 1
  local weak = 0
  for bit = 1, #Antidebug.PROBES - 1 do
    if rng(2) == 1 then
      mask = mask + 2 ^ bit
      weak = weak + 1
    end
  end
  if weak == 0 then mask = mask + 2 end
  -- Anti-dump is a headline guarantee: the reload probe is compiled into every
  -- build rather than left to the seed lottery. Look its bit up by name so
  -- appending probes never silently moves the guarantee onto a different one.
  local ridx = 1
  for i = 1, #Antidebug.PROBES do
    if Antidebug.PROBES[i] == "reload" then ridx = i end
  end
  local rbit = 2 ^ (ridx - 1)
  if mask % (rbit * 2) < rbit then mask = mask + rbit end
  local weights = { hook = Antidebug.HOOK_WEIGHT }
  for i = 2, #Antidebug.PROBES do
    -- The library-integrity probes are the only ones that can fire on a
    -- host without a debug library, so each of them trips alone.
    weights[Antidebug.PROBES[i]] = i >= 5 and 2 or rng(2)
  end
  -- Fill uncovered families without discarding any seed-selected probes.
  local families = {
    { byte = true, concat = true, pcall = true, select = true },
    { char = true, mathl = true, tablel = true },
    { tonum = true, nextp = true, raw = true, sm = true, raweq = true },
  }
  for i = 1, #families do
    local bits, covered = {}, false
    for j = 1, #Antidebug.PROBES do
      if families[i][Antidebug.PROBES[j]] then
        local bit = 2 ^ (j - 1)
        bits[#bits + 1] = bit
        if mask % (bit * 2) >= bit then covered = true end
      end
    end
    if not covered then mask = mask + bits[rng(#bits)] end
  end
  local probes = {}
  for i = 1, #Antidebug.PROBES do
    local bit = 2 ^ (i - 1)
    if mask % (bit * 2) >= bit then probes[#probes + 1] = Antidebug.PROBES[i] end
  end
  for i = #probes, 2, -1 do
    local j = rng(i)
    probes[i], probes[j] = probes[j], probes[i]
  end
  return {
    seed = seed, mask = mask, probes = probes, weights = weights,
    threshold = Antidebug.THRESHOLD,
    -- Per-build rotation offset for the silent deviation. Without it every
    -- build of every script rotated a given string by the same amount, so a
    -- harness could learn the mapping once and invert it offline.
    salt = rng(192),
  }
end

-- Reference implementation of the emitted probes. `opts.env` must provide the
-- `debug` and `string` tables the runtime will see; it defaults to the host.
function Antidebug.probe(cfg, opts)
  opts = opts or {}
  local env = opts.env or _G
  local dbg = env.debug
  local str = env.string
  local exHost = Antidebug.isExecutorHost(env)
  local threshold = cfg.threshold
  local out = { score = 0, hits = {}, probe = probeFn, threshold = threshold }
  local function weigh(name)
    local w = cfg.weights[name] or 0
    if exHost and Antidebug.AMBIGUOUS[name] then return 0 end
    if exHost and Antidebug.SOFT[name] and w > 1 then return 1 end
    return w
  end
  local function enabled(name)
    for i = 1, #cfg.probes do
      if cfg.probes[i] == name then return true end
    end
    return false
  end
  if enabled("hook") and dbg and type(dbg.gethook) == "function" then
    local ok, hook = pcall(dbg.gethook)
    if ok and hook ~= nil then
      out.hits.hook = true
      out.score = out.score + weigh("hook")
    end
  end
  if enabled("what") and dbg and type(dbg.getinfo) == "function" then
    local ok, info = pcall(dbg.getinfo, probeFn, "S")
    if not ok or type(info) ~= "table" or info.what ~= "Lua" or
       (info.linedefined or -1) < 0 then
      out.hits.what = true
      out.score = out.score + weigh("what")
    end
  end
  if enabled("func") and dbg and type(dbg.getinfo) == "function" then
    local ok, info = pcall(dbg.getinfo, probeFn, "f")
    if not ok or type(info) ~= "table" or info.func ~= probeFn then
      out.hits.func = true
      out.score = out.score + weigh("func")
    end
  end
  if enabled("byte") and str and type(str.byte) == "function" then
    local ok, v = pcall(str.byte, "A")
    if not ok or v ~= 65 then
      out.hits.byte = true
      out.score = out.score + weigh("byte")
    end
  end
  -- Behavioural library checks. Each one is skipped when the host simply does
  -- not expose the library, so a minimal environment never trips on absence.
  if enabled("char") and str and type(str.char) == "function" and
     type(str.sub) == "function" and type(str.rep) == "function" then
    local ok, v = pcall(function()
      return str.char(65, 66) == "AB" and str.sub("abc", 2, 2) == "b" and
        str.rep("xy", 2) == "xyxy"
    end)
    if not ok or v ~= true then
      out.hits.char = true
      out.score = out.score + weigh("char")
    end
  end
  if enabled("tonum") and type(env.tonumber) == "function" and
     type(env.tostring) == "function" then
    local ok, v = pcall(function()
      return env.tonumber("0x10") == 16 and env.tostring(42) == "42"
    end)
    if not ok or v ~= true then
      out.hits.tonum = true
      out.score = out.score + weigh("tonum")
    end
  end
  if enabled("nextp") and type(env.next) == "function" and
     type(env.pairs) == "function" and type(env.ipairs) == "function" then
    local ok, v = pcall(function()
      local t = { 10, 20, x = 5 }
      local s = 0
      for i, x in env.ipairs(t) do s = s + i * x end
      local c = 0
      for _ in env.pairs(t) do c = c + 1 end
      return s == 50 and c == 3 and env.next({ z = 1 }) == "z"
    end)
    if not ok or v ~= true then
      out.hits.nextp = true
      out.score = out.score + weigh("nextp")
    end
  end
  if enabled("raw") and type(env.rawget) == "function" and
     type(env.rawset) == "function" and type(env.setmetatable) == "function" then
    local ok, v = pcall(function()
      local t = env.setmetatable({}, { __index = function() return 9 end })
      env.rawset(t, "y", 4)
      return env.rawget(t, "x") == nil and t.x == 9 and t.y == 4
    end)
    if not ok or v ~= true then
      out.hits.raw = true
      out.score = out.score + weigh("raw")
    end
  end
  if enabled("sm") and type(env.setmetatable) == "function" and
     type(env.getmetatable) == "function" then
    local ok, v = pcall(function()
      local t = env.setmetatable({}, { __metatable = "K" })
      return env.getmetatable(t) == "K"
    end)
    if not ok or v ~= true then
      out.hits.sm = true
      out.score = out.score + weigh("sm")
    end
  end
  -- Environment-table sanity: the `_G` mirror must still expose intact core
  -- libraries. A host that nulls or replaces the global table's entries (a
  -- classic devirt prep step) breaks this; sandboxes that merely inherit `_G`
  -- through a metatable do not.
  if enabled("envid") and type(env._G) == "table" then
    local g = env._G
    local ok, v = pcall(function()
      return type(g.string) == "table" and type(g.string.byte) == "function" and
        type(g.pcall) == "function" and type(g.type) == "function"
    end)
    if not ok or v ~= true then
      out.hits.envid = true
      out.score = out.score + weigh("envid")
    end
  end
  if enabled("concat") and env.table and type(env.table.concat) ==
     "function" then
    local ok, v = pcall(env.table.concat, { "a", "b" })
    if not ok or v ~= "ab" then
      out.hits.concat = true
      out.score = out.score + weigh("concat")
    end
  end
  if enabled("pcall") and type(env.pcall) == "function" and
     type(env.error) == "function" then
    local CP, ER = env.pcall, env.error
    local ok, v = pcall(function()
      local s, a, b, c = CP(function() return nil, false, 7 end)
      if s ~= true or a ~= nil or b ~= false or c ~= 7 then return false end
      local f, msg = CP(function() return ER("zq") end)
      if f ~= false or type(msg) ~= "string" then return false end
      local SF = str and str.find
      if type(SF) == "function" and SF(msg, "zq", 1, true) == nil then
        return false
      end
      local marker = {}
      local e, obj = CP(function() return ER(marker) end)
      return e == false and obj == marker
    end)
    if not ok or v ~= true then
      out.hits.pcall = true
      out.score = out.score + weigh("pcall")
    end
  end
  if enabled("select") and type(env.select) == "function" then
    local SL = env.select
    local ok, v = pcall(function()
      if SL("#", 1, nil, 3) ~= 3 or SL("#") ~= 0 then return false end
      local a, b, c, d = SL(2, 1, nil, false, "tail")
      local x, y, z, w = SL(-3, 1, nil, false, "tail")
      return a == nil and b == false and c == "tail" and d == nil and
        x == nil and y == false and z == "tail" and w == nil and
        SL(-1, 1, nil, false, "tail") == "tail"
    end)
    if not ok or v ~= true then
      out.hits.select = true
      out.score = out.score + weigh("select")
    end
  end
  -- The host's own `type` is the cheapest tamper oracle: every Lua sandbox and
  -- every injector leaves it in place, so a wrapped/monkeypatched `type` (one
  -- that reports "table" for numbers, or raises on a primitive) is a reliable
  -- sign the global environment is being watched. Skipped when the host has no
  -- callable `type` at all, so a minimal env never trips on absence.
  if enabled("type") and type(env.type) == "function" then
    local ok, v = pcall(function()
      return env.type(1) == "number" and env.type("x") == "string" and
        env.type({}) == "table" and env.type(nil) == "nil" and
        env.type(true) == "boolean"
    end)
    if not ok or v ~= true then
      out.hits.type = true
      out.score = out.score + weigh("type")
    end
  end
  -- Debug-library integrity, deeper than a hook check: `getupvalue` must still
  -- report the captured table, and the registry's _LOADED table must still hold
  -- the very `string` table the environment runs on. A devirt harness that
  -- swaps libraries or lies through the debug library changes one of them.
  if enabled("upv") and dbg and type(dbg.getupvalue) == "function" then
    local box = { 0x51AD + (cfg.seed % 251) }
    local f = function() return box[1] end
    local ok, _, val = pcall(dbg.getupvalue, f, 1)
    if not ok or val ~= box then
      out.hits.upv = true
      out.score = out.score + weigh("upv")
    end
  end
  if enabled("reg") and dbg and type(dbg.getregistry) == "function" then
    local ok, reg = pcall(dbg.getregistry)
    local bad = not ok or type(reg) ~= "table"
    if not bad then
      local loaded = reg["_LOADED"]
      if type(loaded) == "table" then
        bad = type(loaded["string"]) ~= "table"
      end
    end
    if bad then
      out.hits.reg = true
      out.score = out.score + weigh("reg")
    end
  end
  if enabled("dump") and str and type(str.dump) == "function" then
    local ok1, a = pcall(str.dump, probeFn)
    local ok2, b = pcall(str.dump, probeFn)
    if not ok1 or not ok2 or type(a) ~= "string" or #a == 0 or a ~= b then
      out.hits.dump = true
      out.score = out.score + weigh("dump")
    end
  end
  -- Anti-dump: a genuine string.dump never carries a closure's captured upvalue
  -- across a reload, so the reloaded function returns nil (5.2+) or a global
  -- lookup (5.1). If the marker survives, dump/load has been instrumented to
  -- preserve state -- exactly what a dump-and-replay bot does.
  if enabled("reload") and str and type(str.dump) == "function" then
    local loader = env.load or env.loadstring
    if type(loader) == "function" then
      local uv = 733191
      local f = function() return uv end
      local ok, d = pcall(str.dump, f)
      if ok and type(d) == "string" and #d > 0 then
        local ok2, g = pcall(loader, d)
        if ok2 and type(g) == "function" then
          local ok3, v = pcall(g)
          if ok3 and v == uv then
            out.hits.reload = true
            out.score = out.score + weigh("reload")
          end
        end
      end
    end
  end
  -- Anti-bytecode shape: a genuine dump grows with the function body and
  -- round-trips through the loader back to its result. A dump-replay wrapper
  -- that returns canned/constant bytecode, truncates it, or instruments the
  -- loader violates one of those without ever needing the debug library.
  if enabled("dump2") and str and type(str.dump) == "function" then
    local f1 = function() return 11 end
    local f2 = function() return 11 end
    local f3 = function() return 11, 22, 33, 44, 55, 66, 77, 88 end
    local ok1, a = pcall(str.dump, f1)
    local ok2, b = pcall(str.dump, f2)
    local ok3, c = pcall(str.dump, f3)
    local bad = not (ok1 and ok2 and ok3) or type(a) ~= "string" or
      type(b) ~= "string" or type(c) ~= "string" or #a == 0 or #b == 0 or
      #c <= #a
    if not bad then
      local loader, direct = env.loadstring, true
      if type(loader) ~= "function" then
        loader, direct = env.load, false
      end
      if type(loader) == "function" then
        local ok4, g
        if direct then
          ok4, g = pcall(loader, a)
        else
          local once = true
          ok4, g = pcall(loader, function()
            if once then once = false return a end
          end)
        end
        if ok4 and type(g) == "function" then
          local ok5, v = pcall(g)
          if not ok5 or v ~= 11 then bad = true end
        end
      end
    end
    if bad then
      out.hits.dump2 = true
      out.score = out.score + weigh("dump2")
    end
  end
  -- Loader integrity: a real load/loadstring round-trips a trivial chunk. A
  -- sandbox that wraps the loader (dump-and-replay tooling) either refuses the
  -- chunk or returns a function that does not compute it.
  if enabled("load") then
    local loader, source = env.loadstring, "return 5"
    if type(loader) ~= "function" then
      loader = env.load
      local text = source
      source = function()
        local part = text
        text = nil
        return part
      end
    end
    if type(loader) == "function" then
      local ok, g = pcall(loader, source)
      local bad = not ok or type(g) ~= "function"
      if not bad then
        local ok2, v = pcall(g)
        bad = not ok2 or v ~= 5
      end
      if bad then
        out.hits.load = true
        out.score = out.score + weigh("load")
      end
    end
  end
  -- Arithmetic library behaviour: a patched math table (rounded results, a
  -- replaced floor) silently changes program output, so it must trip.
  if enabled("mathl") and type(env.math) == "table" and
     type(env.math.floor) == "function" and type(env.math.abs) == "function" and
     type(env.math.max) == "function" then
    local ok, v = pcall(function()
      return env.math.floor(3.7) == 3 and env.math.floor(-0.5) == -1 and
        env.math.abs(-4) == 4 and env.math.max(1, 2) == 2
    end)
    if not ok or v ~= true then
      out.hits.mathl = true
      out.score = out.score + weigh("mathl")
    end
  end
  -- Identity semantics: raw equality must still be raw (no __eq trampoline).
  if enabled("raweq") and type(env.rawequal) == "function" then
    local ok, v = pcall(function()
      local t = {}
      return env.rawequal(t, t) == true and env.rawequal({}, {}) == false and
        env.rawequal(t, {}) == false
    end)
    if not ok or v ~= true then
      out.hits.raweq = true
      out.score = out.score + weigh("raweq")
    end
  end
  -- Table library behaviour: insert/remove/sort must stay positional.
  if enabled("tablel") and type(env.table) == "table" and
     type(env.table.insert) == "function" and
     type(env.table.remove) == "function" and
     type(env.table.sort) == "function" then
    local ok, v = pcall(function()
      local t = { 3, 1, 2 }
      env.table.sort(t)
      env.table.insert(t, 4)
      local r = env.table.remove(t)
      return t[1] == 1 and t[2] == 2 and t[3] == 3 and #t == 3 and r == 4
    end)
    if not ok or v ~= true then
      out.hits.tablel = true
      out.score = out.score + weigh("tablel")
    end
  end
  -- Format-library behaviour: a patched format silently rewrites every string
  -- a program builds from data, so it must trip.
  if enabled("format") and str and type(str.format) == "function" then
    local ok, v = pcall(function()
      return str.format("%d|%s", 7, "q") == "7|q" and
        str.format("%.2f", 1.5) == "1.50"
    end)
    if not ok or v ~= true then
      out.hits.format = true
      out.score = out.score + weigh("format")
    end
  end
  -- Pattern-library behaviour: find must honour the plain flag and positions.
  if enabled("find") and str and type(str.find) == "function" then
    local ok, v = pcall(function()
      return str.find("abc", "b", 1, true) == 2 and
        str.find("a.c", ".", 1, true) == 2 and
        str.find("abc", "z", 1, true) == nil
    end)
    if not ok or v ~= true then
      out.hits.find = true
      out.score = out.score + weigh("find")
    end
  end
  out.trip = out.score >= threshold and 1 or 0
  return out
end

-- ------------------------------------------------------------------- codegen
-- Field names are shipped as byte codes and rebuilt at load, so the probe
-- sites carry no grep-able `gethook` / `linedefined` marker.
local function codes(text)
  local out = {}
  for i = 1, #text do out[i] = string.byte(text, i) end
  return table.concat(out, ",")
end

-- Hardcoded-globals handles used by the emitted probes: `type`/`pcall` come
-- from the locals vmgen captured at load, so a global swap cannot redirect the
-- probes themselves. Fallbacks keep the module usable standalone.
local function tyOf(names) return names.G4 or "type" end
local function pcOf(names) return names.G3 or "pcall" end
local function keyOf(names, text) return names.DM .. "(" .. codes(text) .. ")" end

local function hookLine(names, weight)
  local TY, PC = tyOf(names), pcOf(names)
  return "if " .. names.ADB .. " and " .. TY .. "(" .. names.ADB ..
    "[" .. names.AGH .. "])==\"function\" then local ok,r=" .. PC .. "(" .. names.ADB ..
    "[" .. names.AGH .. "]) if ok and r~=nil then " .. names.ADT ..
    "=" .. names.ADT .. "+" .. weight .. " end end"
end

local function whatLine(names, weight)
  local TY, PC = tyOf(names), pcOf(names)
  return "if " .. names.ADB .. " and " .. TY .. "(" .. names.ADB ..
    "[" .. names.AGI .. "])==\"function\" then local ok,r=" .. PC .. "(" .. names.ADB ..
    "[" .. names.AGI .. "]," .. names.ADX .. ",\"S\") if not ok or " .. TY ..
    "(r)~=\"table\" or " ..
    "r[" .. names.AGW .. "]~=\"Lua\" or (r[" .. names.AGL .. "] or -1)<0 then " ..
    names.ADT .. "=" .. names.ADT .. "+" .. weight .. " end end"
end

local function funcLine(names, weight)
  local TY, PC = tyOf(names), pcOf(names)
  return "if " .. names.ADB .. " and " .. TY .. "(" .. names.ADB ..
    "[" .. names.AGI .. "])==\"function\" then local ok,r=" .. PC .. "(" .. names.ADB ..
    "[" .. names.AGI .. "]," .. names.ADX .. ",\"f\") if not ok or " .. TY ..
    "(r)~=\"table\" or " ..
    "r[" .. names.AGF .. "]~=" .. names.ADX .. " then " .. names.ADT .. "=" .. names.ADT ..
    "+" .. weight .. " end end"
end

local function byteLine(names, weight)
  return "if " .. names.ADS .. " and " .. names.ADS .. ".byte and " ..
    names.ADS .. ".byte(\"A\")~=65 then " .. names.ADT .. "=" .. names.ADT ..
    "+" .. weight .. " end"
end

local function concatLine(names, weight)
  local TBL, CN = keyOf(names, "table"), keyOf(names, "concat")
  return "local TB=" .. names.E .. "[" .. TBL .. "] if TB and TB[" .. CN ..
    "] and TB[" .. CN .. "]({\"a\",\"b\"})~=\"ab\" then " .. names.ADT ..
    "=" .. names.ADT .. "+" .. weight .. " end"
end

local function pcallLine(names, weight)
  local TY, PC = tyOf(names), pcOf(names)
  return "do local CP=" .. names.E .. "[" .. keyOf(names, "pcall") ..
    "] local ER=" .. names.E .. "[" .. keyOf(names, "error") .. "] if " ..
    TY .. "(CP)==\"function\" and " .. TY .. "(ER)==\"function\" then " ..
    "local ok,v=" .. PC .. "(function() local s,a,b,c=CP(function() " ..
    "return nil,false,7 end) if s~=true or a~=nil or b~=false or c~=7 then " ..
    "return false end local f,m=CP(function() return ER(\"zq\") end) " ..
    "if f~=false or " .. TY .. "(m)~=\"string\" then return false end " ..
    "local SF=" .. names.ADS .. " and " .. names.ADS .. "[" ..
    keyOf(names, "find") .. "] if " .. TY .. "(SF)==\"function\" and " ..
    "SF(m,\"zq\",1,true)==nil then return false end local marker={} " ..
    "local e,obj=CP(function() return ER(marker) end) return e==false " ..
    "and obj==marker end) if not ok or v~=true then " .. names.ADT .. "=" ..
    names.ADT .. "+" .. weight .. " end end end"
end

local function selectLine(names, weight)
  local TY, PC = tyOf(names), pcOf(names)
  return "do local SL=" .. names.E .. "[" .. keyOf(names, "select") .. "] if " ..
    TY .. "(SL)==\"function\" then local ok,v=" .. PC .. "(function() " ..
    "if SL(\"#\",1,nil,3)~=3 or SL(\"#\")~=0 then return false end " ..
    "local a,b,c,d=SL(2,1,nil,false,\"tail\") " ..
    "local x,y,z,w=SL(-3,1,nil,false,\"tail\") " ..
    "return a==nil and b==false and c==\"tail\" and d==nil and " ..
    "x==nil and y==false and z==\"tail\" and w==nil and " ..
    "SL(-1,1,nil,false,\"tail\")==\"tail\" end) if not ok or v~=true then " ..
    names.ADT .. "=" .. names.ADT .. "+" .. weight .. " end end end"
end

-- Hardcoded-globals probes: the emitted code reaches `type`/`pcall` through
-- the locals captured at load, so these checks keep working even when the
-- globals themselves were swapped before the probe runs.
local function charLine(names, weight)
  local S, TY, PC, k = names.ADS, tyOf(names), pcOf(names), keyOf(names, "char")
  return "if " .. S .. " and " .. TY .. "(" .. S .. "[" .. k ..
    "])==\"function\" and " .. TY .. "(" .. S .. "[" .. keyOf(names, "sub") ..
    "])==\"function\" and " .. TY .. "(" .. S .. "[" .. keyOf(names, "rep") ..
    "])==\"function\" then local ok,v=" .. PC .. "(function() return " ..
    S .. "[" .. k .. "](65,66)==\"AB\" and " .. S .. "[" ..
    keyOf(names, "sub") .. "](\"abc\",2,2)==\"b\" and " .. S .. "[" ..
    keyOf(names, "rep") .. "](\"xy\",2)==\"xyxy\" end) if not ok or v~=true then " ..
    names.ADT .. "=" .. names.ADT .. "+" .. weight .. " end end"
end

local function tonumLine(names, weight)
  local E, TY, PC = names.E, tyOf(names), pcOf(names)
  local nk, sk = keyOf(names, "tonumber"), keyOf(names, "tostring")
  return "if " .. TY .. "(" .. E .. "[" .. nk .. "])==\"function\" and " ..
    TY .. "(" .. E .. "[" .. sk .. "])==\"function\" then local ok,v=" .. PC ..
    "(function() return " .. E .. "[" .. nk .. "](\"0x10\")==16 and " ..
    E .. "[" .. sk .. "](42)==\"42\" end) if not ok or v~=true then " ..
    names.ADT .. "=" .. names.ADT .. "+" .. weight .. " end end"
end

local function nextpLine(names, weight)
  local E, TY, PC = names.E, tyOf(names), pcOf(names)
  local pk, ik, nk = keyOf(names, "pairs"), keyOf(names, "ipairs"),
    keyOf(names, "next")
  return "if " .. TY .. "(" .. E .. "[" .. pk .. "])==\"function\" and " ..
    TY .. "(" .. E .. "[" .. ik .. "])==\"function\" and " ..
    TY .. "(" .. E .. "[" .. nk .. "])==\"function\" then local ok,v=" .. PC ..
    "(function() local t={10,20,x=5} local s=0 for i,x in " .. E .. "[" .. ik ..
    "](t) do s=s+i*x end local c=0 for _ in " .. E .. "[" .. pk ..
    "](t) do c=c+1 end return s==50 and c==3 and " .. E .. "[" .. nk ..
    "]({z=1})==\"z\" end) if not ok or v~=true then " .. names.ADT .. "=" ..
    names.ADT .. "+" .. weight .. " end end"
end

local function rawLine(names, weight)
  local E, TY, PC = names.E, tyOf(names), pcOf(names)
  local rg, rs, sm = keyOf(names, "rawget"), keyOf(names, "rawset"),
    keyOf(names, "setmetatable")
  return "if " .. TY .. "(" .. E .. "[" .. rg .. "])==\"function\" and " ..
    TY .. "(" .. E .. "[" .. rs .. "])==\"function\" and " ..
    TY .. "(" .. E .. "[" .. sm .. "])==\"function\" then local ok,v=" .. PC ..
    "(function() local t=" .. E .. "[" .. sm .. "]({},{__index=function() " ..
    "return 9 end}) " .. E .. "[" .. rs .. "](t,\"y\",4) return " ..
    E .. "[" .. rg .. "](t,\"x\")==nil and t.x==9 and t.y==4 end) " ..
    "if not ok or v~=true then " .. names.ADT .. "=" .. names.ADT .. "+" ..
    weight .. " end end"
end

local function smLine(names, weight)
  local E, TY, PC = names.E, tyOf(names), pcOf(names)
  local sm, gm = keyOf(names, "setmetatable"), keyOf(names, "getmetatable")
  return "if " .. TY .. "(" .. E .. "[" .. sm .. "])==\"function\" and " ..
    TY .. "(" .. E .. "[" .. gm .. "])==\"function\" then local ok,v=" .. PC ..
    "(function() local t=" .. E .. "[" .. sm .. "]({},{__metatable=\"K\"}) " ..
    "return " .. E .. "[" .. gm .. "](t)==\"K\" end) if not ok or v~=true then " ..
    names.ADT .. "=" .. names.ADT .. "+" .. weight .. " end end"
end

-- The runtime only needs the `_G` mirror to still carry intact core
-- libraries; a host that blanks the global table (a classic devirt prep step)
-- loses one of them. Sandboxes that inherit `_G` through a metatable pass.
local function envidLine(names, weight)
  local E, TY, PC = names.E, tyOf(names), pcOf(names)
  local GG = keyOf(names, "_G")
  local sk, pk, tk, bk = keyOf(names, "string"), keyOf(names, "pcall"),
    keyOf(names, "type"), keyOf(names, "byte")
  return "if " .. TY .. "(" .. E .. "[" .. GG .. "])==\"table\" then local ok,v=" ..
    PC .. "(function() local g=" .. E .. "[" .. GG .. "] return " .. TY ..
    "(g[" .. sk .. "])==\"table\" and " .. TY .. "(g[" .. sk .. "][" .. bk ..
    "])==\"function\" and " .. TY .. "(g[" .. pk .. "])==\"function\" and " ..
    TY .. "(g[" .. tk .. "])==\"function\" end) " ..
    "if not ok or v~=true then " .. names.ADT .. "=" .. names.ADT .. "+" ..
    weight .. " end end"
end

-- Loader behaviour, wrapped in a block so its locals stay off the chunk scope.
local function loadLine(names, weight)
  local E, TY, PC = names.E, tyOf(names), pcOf(names)
  local lsk, lk = keyOf(names, "loadstring"), keyOf(names, "load")
  return "do local LD=" .. E .. "[" .. lsk .. "] local SC=\"return 5\" if " ..
    TY .. "(LD)~=\"function\" then LD=" .. E .. "[" .. lk ..
    "] local text=SC SC=function() local part=text text=nil return part end end " ..
    "if " .. TY .. "(LD)==\"function\" then local ok,g=" .. PC ..
    "(LD,SC) local bad=(not ok) or " .. TY .. "(g)~=\"function\" " ..
    "if not bad then local ok2,v=" .. PC .. "(g) bad=(not ok2) or v~=5 end " ..
    "if bad then " .. names.ADT .. "=" .. names.ADT .. "+" .. weight ..
    " end end end"
end

local function mathLine(names, weight)
  local E, TY, PC = names.E, tyOf(names), pcOf(names)
  local mk, fk, ak, xk = keyOf(names, "math"), keyOf(names, "floor"),
    keyOf(names, "abs"), keyOf(names, "max")
  return "do local MT=" .. E .. "[" .. mk .. "] if " .. TY ..
    "(MT)==\"table\" and " .. TY .. "(MT[" .. fk .. "])==\"function\" and " .. TY .. "(MT[" .. ak ..
    "])==\"function\" and " .. TY .. "(MT[" .. xk .. "])==\"function\" " ..
    "then local ok,v=" .. PC .. "(function() return MT[" .. fk ..
    "](3.7)==3 and MT[" .. fk .. "](-0.5)==-1 and MT[" .. ak ..
    "](-4)==4 and MT[" .. xk .. "](1,2)==2 end) if not ok or v~=true then " ..
    names.ADT .. "=" .. names.ADT .. "+" .. weight .. " end end end"
end

local function raweqLine(names, weight)
  local E, TY, PC = names.E, tyOf(names), pcOf(names)
  local rk = keyOf(names, "rawequal")
  return "do local RQ=" .. E .. "[" .. rk .. "] if " .. TY .. "(RQ)==\"function\" " ..
    "then local ok,v=" .. PC .. "(function() local t={} return RQ(t,t)==true " ..
    "and RQ({},{})==false and RQ(t,{})==false end) if not ok or v~=true then " ..
    names.ADT .. "=" .. names.ADT .. "+" .. weight .. " end end end"
end

local function tableLine(names, weight)
  local E, TY, PC = names.E, tyOf(names), pcOf(names)
  local tk, ik = keyOf(names, "table"), keyOf(names, "insert")
  local rk, sk = keyOf(names, "remove"), keyOf(names, "sort")
  return "do local TB=" .. E .. "[" .. tk .. "] if " .. TY ..
    "(TB)==\"table\" and " .. TY .. "(TB[" .. ik .. "])==\"function\" and " .. TY .. "(TB[" .. rk ..
    "])==\"function\" and " .. TY .. "(TB[" .. sk .. "])==\"function\" " ..
    "then local ok,v=" .. PC .. "(function() local t={3,1,2} TB[" .. sk ..
    "](t) TB[" .. ik .. "](t,4) local r=TB[" .. rk .. "](t) return t[1]==1 " ..
    "and t[2]==2 and t[3]==3 and #t==3 and r==4 end) if not ok or v~=true then " ..
    names.ADT .. "=" .. names.ADT .. "+" .. weight .. " end end end"
end

-- Format and pattern-matching integrity: a patched `string.format` rewrites
-- every value a program prints, and a patched `find` would mis-handle the
-- plain flag the runtime itself relies on.
local function formatLine(names, weight)
  local S, TY, PC, k = names.ADS, tyOf(names), pcOf(names), keyOf(names, "format")
  return "if " .. S .. " and " .. TY .. "(" .. S .. "[" .. k ..
    "])==\"function\" then local ok,v=" .. PC .. "(function() return " ..
    S .. "[" .. k .. "](\"%d|%s\",7,\"q\")==\"7|q\" and " ..
    S .. "[" .. k .. "](\"%.2f\",1.5)==\"1.50\" end) " ..
    "if not ok or v~=true then " .. names.ADT .. "=" .. names.ADT .. "+" ..
    weight .. " end end"
end

local function findLine(names, weight)
  local S, TY, PC, k = names.ADS, tyOf(names), pcOf(names), keyOf(names, "find")
  return "if " .. S .. " and " .. TY .. "(" .. S .. "[" .. k ..
    "])==\"function\" then local ok,v=" .. PC .. "(function() return " ..
    S .. "[" .. k .. "](\"abc\",\"b\",1,true)==2 and " ..
    S .. "[" .. k .. "](\"a.c\",\".\",1,true)==2 and " ..
    S .. "[" .. k .. "](\"abc\",\"z\",1,true)==nil end) " ..
    "if not ok or v~=true then " .. names.ADT .. "=" .. names.ADT .. "+" ..
    weight .. " end end"
end

-- Global `type` tamper check. The name is decoded from byte codes like the
-- other probe keys, so the site has no grep-able "type" marker.
local function typeLine(names, weight)
  local TY, PC = tyOf(names), pcOf(names)
  return "local GK=" .. names.E .. "[" .. names.DM .. "(" .. codes("type") ..
    ")] if GK~=nil then local ok,v=" .. PC .. "(function() return GK(1)==\"number\" " ..
    "and GK(\"x\")==\"string\" and GK({})==\"table\" and GK(nil)==\"nil\" " ..
    "and GK(true)==\"boolean\" end) if not ok or v~=true then " .. names.ADT ..
    "=" .. names.ADT .. "+" .. weight .. " end end"
end

local function dumpLine(names, weight)
  local TY, PC = tyOf(names), pcOf(names)
  return "if " .. names.ADS .. " and " .. TY .. "(" .. names.ADS ..
    "[" .. names.AGD .. "])==\"function\" then local ok,a=" .. PC .. "(" .. names.ADS ..
    "[" .. names.AGD .. "]," ..
    names.ADX .. ") local ok2,b=" .. PC .. "(" .. names.ADS .. "[" .. names.AGD .. "]," ..
    names.ADX .. ") if not ok or not ok2 or " .. TY .. "(a)~=\"string\" or #a==0 or " ..
    "a~=b then " .. names.ADT .. "=" .. names.ADT .. "+" .. weight ..
    " end end"
end

-- Deeper debug-library checks. `getupvalue` must still report the captured
-- table, and the registry must still expose a string library under _LOADED; a
-- lying debug API or a wiped registry breaks one of those.
local function upvLine(names, weight)
  local TY, PC = tyOf(names), pcOf(names)
  return "if " .. names.ADB .. " and " .. TY .. "(" .. names.ADB .. "[" .. names.ADU ..
    "])==\"function\" then local bx={1} local f=function() return bx[1] end " ..
    "local ok,nm,v=" .. PC .. "(" .. names.ADB .. "[" .. names.ADU .. "],f,1) " ..
    "if not ok or v~=bx then " .. names.ADT .. "=" .. names.ADT .. "+" ..
    weight .. " end end"
end

local function regLine(names, weight)
  local TY, PC = tyOf(names), pcOf(names)
  return "if " .. names.ADB .. " and " .. TY .. "(" .. names.ADB .. "[" .. names.AGR ..
    "])==\"function\" then local ok,r=" .. PC .. "(" .. names.ADB .. "[" .. names.AGR ..
    "]) local bad=(not ok or " .. TY .. "(r)~=\"table\") if not bad then local L=r[" ..
    names.ADLD .. "] if " .. TY .. "(L)==\"table\" then bad=(" .. TY .. "(L[" .. names.ADR ..
    "])~=\"table\") end end if bad then " .. names.ADT .. "=" .. names.ADT ..
    "+" .. weight .. " end end"
end

local function reloadLine(names, weight, marker)
  local TY, PC = tyOf(names), pcOf(names)
  return "if " .. names.ADS .. " and " .. TY .. "(" .. names.ADS .. "[" .. names.AGD ..
    "])==\"function\" then local LD=" .. names.E .. "[" .. names.ADL .. "] or " ..
    names.E .. "[" .. names.ALS .. "] if " .. TY .. "(LD)==\"function\" then local uv=" ..
    marker .. " local f=function() return uv end local ok,d=" .. PC .. "(" .. names.ADS ..
    "[" .. names.AGD .. "],f) if ok and " .. TY .. "(d)==\"string\" and #d>0 then " ..
    "local ok2,g=" .. PC .. "(LD,d) if ok2 and " .. TY .. "(g)==\"function\" then local ok3,v=" .. PC .. "(g)" ..
    " if ok3 and v==uv then " .. names.ADT .. "=" .. names.ADT .. "+" .. weight ..
    " end end end end end"
end

-- Dump shape + loader round-trip. A real string.dump produces a strictly
-- larger chunk for a bigger body and loads back to the same result; a
-- dump-replay wrapper (canned bytecode, truncation, instrumented loader)
-- breaks one of those without needing the debug library at all.
local function dump2Line(names, weight)
  local TY, PC = tyOf(names), pcOf(names)
  local DUMP = names.ADS .. "[" .. names.AGD .. "]"
  return "do local S2=" .. names.ADS .. " if S2 and " .. TY .. "(" .. DUMP ..
    ")==\"function\" then local f1=function() return 11 end " ..
    "local f2=function() return 11 end " ..
    "local f3=function() return 11,22,33,44,55,66,77,88 end " ..
    "local o1,a=" .. PC .. "(" .. DUMP .. ",f1) " ..
    "local o2,b=" .. PC .. "(" .. DUMP .. ",f2) " ..
    "local o3,c=" .. PC .. "(" .. DUMP .. ",f3) " ..
    "local bad=(not (o1 and o2 and o3)) or " .. TY .. "(a)~=\"string\" or " ..
    TY .. "(b)~=\"string\" or " .. TY .. "(c)~=\"string\" or #a==0 or #b==0 or " ..
    "#c<=#a if not bad then local LD=" .. names.E .. "[" .. keyOf(names, "loadstring") ..
    "] local md=1 if " .. TY .. "(LD)~=\"function\" then LD=" .. names.E .. "[" ..
    keyOf(names, "load") .. "] md=2 end if " .. TY .. "(LD)==\"function\" then " ..
    "local o4,g if md==1 then o4,g=" .. PC .. "(LD,a) else local once=true " ..
    "o4,g=" .. PC .. "(LD,function() if once then once=false return a end end) end " ..
    "if o4 and " .. TY .. "(g)==\"function\" then local o5,v=" .. PC .. "(g) " ..
    "if not o5 or v~=11 then bad=true end end end end " ..
    "if bad then " .. names.ADT .. "=" .. names.ADT .. "+" .. weight ..
    " end end end"
end

-- Emits the probe block. `names` carries ADT/ADB/ADX/ADS from vmgen.
function Antidebug.prologue(names, cfg)
  local keys = {
    { names.ADG, "debug" }, { names.ADR, "string" },
    { names.AGH, "gethook" }, { names.AGI, "getinfo" },
    { names.AGW, "what" }, { names.AGL, "linedefined" },
    { names.AGF, "func" }, { names.AGD, "dump" },
    { names.ADL, "load" }, { names.ALS, "loadstring" },
    { names.ADU, "getupvalue" }, { names.AGR, "getregistry" },
    { names.ADLD, "_LOADED" },
  }
  local lines = {
    "local " .. names.ADT .. "=0",
    "local " .. names.ADX .. "=function() return 1 end",
  }
  if names.ADH then lines[#lines + 1] = "local " .. names.ADH .. "=0" end
  for i = 1, #keys do
    if keys[i][1] then
      lines[#lines + 1] = "local " .. keys[i][1] .. "=" .. names.DM .. "(" ..
        codes(keys[i][2]) .. ")"
    end
  end
  lines[#lines + 1] = "local " .. names.ADB .. "=" .. names.E ..
    "[" .. names.ADG .. "]"
  lines[#lines + 1] = "local " .. names.ADS .. "=" .. names.E ..
    "[" .. names.ADR .. "]"
  -- Executor hosts run their own debug hooks and may wrap dump/load, so the
  -- ambiguous probes are demoted to weight 1 there and the threshold rises by
  -- one. A normal executor session therefore never deviates; a host that
  -- tampers with the core libraries still trips on its own.
  local exKeys = Antidebug.EXECUTOR_KEYS
  local TYEX = tyOf(names)
  local exParts = {}
  for i = 1, #exKeys do
    exParts[i] = TYEX .. "(" .. names.E .. "[" .. names.DM .. "(" ..
      codes(exKeys[i]) .. ")])==\"function\""
  end
  lines[#lines + 1] = "local " .. names.ADE .. "=(" ..
    table.concat(exParts, " or ") .. ")"
  local function amb(w) return "(" .. names.ADE .. " and 0 or " .. w .. ")" end
  local function soft(w) return "(" .. names.ADE .. " and 1 or " .. w .. ")" end
  local function raw(w) return tostring(w) end
  local body = {}
  for i = 1, #cfg.probes do
    local p = cfg.probes[i]
    if p == "hook" then
      body[#body + 1] = hookLine(names, amb(Antidebug.HOOK_WEIGHT))
    elseif p == "what" then body[#body + 1] = whatLine(names, amb(cfg.weights.what))
    elseif p == "func" then body[#body + 1] = funcLine(names, amb(cfg.weights.func))
    elseif p == "dump" then body[#body + 1] = dumpLine(names, amb(cfg.weights.dump))
    elseif p == "reload" then
      body[#body + 1] = reloadLine(names, amb(cfg.weights.reload),
        (cfg.seed % 1000000) + 13579)
    elseif p == "dump2" then
      body[#body + 1] = dump2Line(names, amb(cfg.weights.dump2))
    elseif p == "byte" then body[#body + 1] = byteLine(names, raw(cfg.weights.byte))
    elseif p == "concat" then
      body[#body + 1] = concatLine(names, raw(cfg.weights.concat))
    elseif p == "pcall" then
      body[#body + 1] = pcallLine(names, raw(cfg.weights.pcall))
    elseif p == "select" then
      body[#body + 1] = selectLine(names, raw(cfg.weights.select))
    elseif p == "type" then
      body[#body + 1] = typeLine(names, amb(cfg.weights.type))
    elseif p == "upv" then
      body[#body + 1] = upvLine(names, amb(cfg.weights.upv))
    elseif p == "reg" then
      body[#body + 1] = regLine(names, amb(cfg.weights.reg))
    elseif p == "char" then
      body[#body + 1] = charLine(names, soft(cfg.weights.char))
    elseif p == "tonum" then
      body[#body + 1] = tonumLine(names, soft(cfg.weights.tonum))
    elseif p == "nextp" then
      body[#body + 1] = nextpLine(names, soft(cfg.weights.nextp))
    elseif p == "raw" then
      body[#body + 1] = rawLine(names, soft(cfg.weights.raw))
    elseif p == "sm" then
      body[#body + 1] = smLine(names, soft(cfg.weights.sm))
    elseif p == "envid" then
      body[#body + 1] = envidLine(names, soft(cfg.weights.envid))
    elseif p == "load" then
      body[#body + 1] = loadLine(names, amb(cfg.weights.load))
    elseif p == "mathl" then
      body[#body + 1] = mathLine(names, soft(cfg.weights.mathl))
    elseif p == "raweq" then
      body[#body + 1] = raweqLine(names, soft(cfg.weights.raweq))
    elseif p == "tablel" then
      body[#body + 1] = tableLine(names, soft(cfg.weights.tablel))
    elseif p == "format" then
      body[#body + 1] = formatLine(names, soft(cfg.weights.format))
    elseif p == "find" then
      body[#body + 1] = findLine(names, soft(cfg.weights.find))
    end
  end
  for i = 1, #body do lines[#lines + 1] = body[i] end
  lines[#lines + 1] = "if " .. names.ADT .. ">=" .. cfg.threshold .. " then " ..
    names.ADT .. "=1 else " .. names.ADT .. "=0 end"
  return lines
end

-- Emitted inside the integrity tick (once per ~3000 dispatches). It advances a
-- two-hit latch only when no load-time probe fired and the host did not look
-- like an executor: a debug hook installed after the chunk started is the one
-- instruction-trace shape the load-time probes cannot see. Consecutive hits
-- are required, so a momentary hook from an unrelated tool does not trip it,
-- and the integrity layer turns a confirmed latch into its usual nil-index
-- failure. Hosts without a functioning gethook (autofix sandbox, Luau) stay
-- at zero because the call would return nil anyway.
function Antidebug.lateCheck(names)
  if not (names.ADB and names.AGH and names.ADE and names.ADH) then
    return ""
  end
  local TY = tyOf(names)
  return "if " .. names.ADT .. "==0 and " .. names.ADE .. "==0 and " ..
    names.ADB .. " and " .. TY .. "(" .. names.ADB .. "[" .. names.AGH ..
    "])==\"function\" then local lh=" .. names.ADB .. "[" .. names.AGH ..
    "]() if lh~=nil then " .. names.ADH .. "=" .. names.ADH .. "+1 else " ..
    names.ADH .. "=0 end end"
end

-- Runtime deviation: rotate the letters of every value-only string constant
-- (case preserved, z/Z wraps to a/A) while leaving digits, punctuation and
-- control bytes untouched. Global and field names are excluded by vmgen (a
-- corrupted name would become a nil lookup), and the rotation is guarded so a
-- session without the string or table library keeps running instead of
-- raising.
--
-- Serialized M6 pools are rotated per ciphertext blob only: the entry headers
-- carry key/plaintext/blob lengths that the generated decoder trusts, and a
-- rotated header made the decoder raise after the load-time checks (the
-- swallow-all pcall then turned that into a silent no-op). Blob bytes are
-- pure data, so the decoder still runs and the program silently computes on
-- wrong constants.
--
-- Every blob byte is shifted, not just letters: a short XOR blob is raw
-- ciphertext and often holds no ASCII letters at all, so a letters-only
-- rotation left those constants untouched (and a hooked session produced the
-- clean output). The shift keeps the blob length and never touches the
-- headers, so entry boundaries and the decoder's offset walk stay valid; the
-- per-scheme decoders either map bytes 1:1 (xor/feistel/lookup) or look up a
-- fixed-size alphabet (base64/huffman), all of which accept any byte.
local function serializeLists(lists)
  local parts = {}
  for pi = 1, #lists do
    local idx = {}
    for i = 1, #lists[pi] do idx[i] = tostring(lists[pi][i]) end
    parts[pi] = "{" .. concat(idx, ",") .. "}"
  end
  return "{" .. concat(parts, ",") .. "}"
end

local function serializePools(pools, count)
  local parts = {}
  for pi = 1, count do
    local items = {}
    local list = (pools and pools[pi]) or {}
    for i = 1, #list do
      items[i] = "{" .. list[i].index .. ",{" ..
        concat(list[i].ranges, ",") .. "}}"
    end
    parts[pi] = "{" .. concat(items, ",") .. "}"
  end
  return "{" .. concat(parts, ",") .. "}"
end

local function serializeCounts(counts)
  if not counts then return "{}" end
  local parts = {}
  for pi = 1, #counts do parts[pi] = tostring(counts[pi]) end
  return "{" .. concat(parts, ",") .. "}"
end

function Antidebug.deviation(names, safe, pools, counts, salt)
  local T, S, P, Q, W = names.ADT, names.ADS, names.P, names.ADQ, names.ADW
  local E, R = names.E, names.ADRST
  -- Build-specific offset mixed into every rotation below. Digits are never
  -- rotated, so a tripped run still shows plausible numbers while every
  -- string it prints is wrong in a way the next build will not repeat.
  local BS = (tonumber(salt) or 0) % 192
  -- Constant pools are sealed per prototype and open lazily, so `#k` is not a
  -- reliable length before the first read. The emitter knows every pool size
  -- and passes it in; the fallback keeps direct callers working.
  local KN = names.KN or (P .. "c")
  -- Hardcoded library handles: the rotation and the restore hook run on the
  -- values copied at load, so a hook installed after the chunk started cannot
  -- redirect them to a no-op.
  local SB = names.B1 or (S .. ".byte")
  local SC = names.C1 or (S .. ".char")
  local SU = names.U1 or (S .. ".sub")
  local TC = names.C2 or ((names.G2 or (E .. ".table")) .. ".concat")
  local PC = names.G3 or (E .. ".pcall")
  local TY = names.G4 or (E .. ".type")
  -- The constant pool field is renamed per build like every other prototype
  -- field; the fallback keeps direct callers working.
  local KF = names.PKK or "k"
  -- BK holds the original strings (Lua interned strings, so this is a
  -- reference copy, not a byte copy). The entry retries on the clean runtime
  -- when a corrupted API string makes the deviated run raise.
  return {
    "local " .. Q .. "=" .. serializeLists(safe or {}),
    "local " .. W .. "=" .. serializePools(pools, #(safe or {})),
    "local " .. KN .. "=" .. serializeCounts(counts),
    "local BK={}",
    "local " .. R,
    "if " .. T .. "==1 and " .. S .. " and " .. TC .. " and " .. TY .. "(" .. PC ..
      ")==\"function\" then",
    "(" .. PC .. ")(function()",
    "for pi=1,#" .. P .. " do local k=" .. P .. "[pi]." .. KF .. " local j=" ..
      Q .. "[pi]",
    "local bk=BK[pi] if not bk then bk={} BK[pi]=bk end",
    "for x=1,#j do local i=j[x] local s=k[i]",
    "if " .. TY .. "(s)==\"string\" and #s>0 then bk[i]=s local b={}",
    "local rt=" .. SB .. "(s,1)%26+1",
    "local dr=" .. SB .. "(s,#s)%2*2-1",
    "for z=1,#s do local v=" .. SB .. "(s,z)",
    "if v<48 or v>57 then",
    "if v>=97 and v<=122 then v=97+(v-97+dr*rt+" .. BS .. ")%26 elseif v>=65 " ..
      "and v<=90 then v=65+(v-65+dr*rt+" .. BS .. ")%26 else v=(v+dr*(rt+" ..
      BS .. "))%256 end end",
    "b[z]=" .. SC .. "(v) end",
    "k[i]=" .. TC .. "(b) end end end",
    "for pi=1,#" .. P .. " do local k=" .. P .. "[pi]." .. KF .. " local j=" ..
      W .. "[pi]",
    "local bk=BK[pi] if not bk then bk={} BK[pi]=bk end",
    "for x=1,#j do local q=j[x] local s=k[q[1]]",
    "if " .. TY .. "(s)==\"string\" and #s>0 then local b={} local r=q[2]",
    "bk[q[1]]=s",
    "for z=1,#s do b[z]=" .. SU .. "(s,z,z) end",
    "for y=1,#r,2 do local lo=r[y] local hi=r[y+1]",
    "local rt=" .. SB .. "(s,lo)%251+1",
    "for z=lo,hi do local v=(" .. SB .. "(s,z)+rt+" .. BS .. ")%256",
    "b[z]=" .. SC .. "(v) end end",
    "k[q[1]]=" .. TC .. "(b) end end end",
    R .. "=function() for pi=1,#" .. P .. " do local k=" .. P .. "[pi]." .. KF ..
      " local bk=BK[pi] if bk then local cn=" .. KN ..
      "[pi] if not cn then cn=#k end for i=1,cn do local s=bk[i] " ..
      "if s then k[i]=s end end end end end",
    "end)",
    "end",
  }
end

-- FNV-1a32 of a string, used by tests to fingerprint the deviation.
Antidebug._probeFn = probeFn

return Antidebug
