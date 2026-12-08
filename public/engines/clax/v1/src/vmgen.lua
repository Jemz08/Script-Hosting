-- vmgen.lua -- emits the self-contained Lua file: randomized opcodes, decoy
-- opcodes, shuffled dispatcher, string decoder, integrity and anti-debug code.
local U = require("v1.src.util")
local Str = require("v1.src.strings")
local T = require("v1.src.transforms")

local VMGen = {}

local OPS = {
  "LOADK", "LOADBOOL", "LOADNIL", "LOADSTR", "MOVE",
  "GETGLOBAL", "SETGLOBAL", "GETUPVAL", "SETUPVAL",
  "GETTABLE", "GETFIELD", "SETTABLE", "SETFIELD", "SELF",
  "NEWTABLE", "SETLIST", "SETIDX",
  "ADD", "SUB", "MUL", "DIV", "MOD", "POW", "IDIV", "CONCAT",
  "UNM", "NOT", "LEN", "BAND", "BOR", "BXOR", "BNOT", "SHL", "SHR",
  "EQ", "NE", "LT", "LE", "GT", "GE",
  "JMP", "JMPF", "JMPT",
  "CALL", "RETURN", "CLOSURE", "VARARG",
  "FORPREP", "FORLOOP", "TFORCALL", "TFORLOOP",
  "CELLINIT", "CELLGET", "CELLSET", "NOP",
}

local DEFAULT_DECOYS = 12
local MAX_DECOYS = 64

-- Locals of the emitted VM that get a fresh random name on every build. Fields
-- are written with the same token as the local they belong to, so a whole-word
-- rename stays consistent for both the declaration and every access.
local NAME_KEYS = {
  "N", "MM", "SB", "SC", "SJ", "SS", "SU", "SP", "SY", "ST", "RG",
  "X", "R", "K", "code", "pc", "TOP", "AN", "A", "CK", "I", "o", "W",
  "J1", "J2", "J3", "J4", "J5",
}

local RESERVED = {
  ["and"] = true, ["break"] = true, ["do"] = true, ["else"] = true,
  ["elseif"] = true, ["end"] = true, ["false"] = true, ["for"] = true,
  ["function"] = true, ["goto"] = true, ["if"] = true, ["in"] = true,
  ["local"] = true, ["nil"] = true, ["not"] = true, ["or"] = true,
  ["repeat"] = true, ["return"] = true, ["then"] = true, ["true"] = true,
  ["until"] = true, ["while"] = true,
  error = true, print = true, game = true, type = true, pcall = true,
  select = true, tostring = true, tonumber = true, next = true, pairs = true,
  ipairs = true, rawget = true, rawset = true, setmetatable = true,
  getmetatable = true, getfenv = true, setfenv = true, loadstring = true,
  load = true, unpack = true, require = true, string = true, table = true,
  math = true, coroutine = true, debug = true, os = true, io = true,
  bit32 = true, utf8 = true, _env = true, _g = true, _version = true,
}

local LETTERS = "abcdefghijklmnopqrstuvwxyz"
local ALNUM = LETTERS .. "0123456789"

local function shortIdent()
  local len = U.randomInt(3, 5)
  local out = {}
  local p = U.randomInt(1, #LETTERS)
  out[1] = LETTERS:sub(p, p)
  for i = 2, len do
    p = U.randomInt(1, #ALNUM)
    out[i] = ALNUM:sub(p, p)
  end
  return table.concat(out)
end

local function serializePlain(v)
  local t = type(v)
  if t == "string" then return U.quote(v) end
  if t == "number" then return U.formatNumber(v) end
  if t == "boolean" then return tostring(v) end
  if t == "table" then
    local parts = {}
    for i = 1, #v do parts[i] = serializePlain(v[i]) end
    return "{" .. table.concat(parts, ",") .. "}"
  end
  return "nil"
end

local function serializeProto(P)
  local code = {}
  for i = 1, #P.c do
    local I = P.c[i]
    code[i] = "{" .. I[1] .. "," .. I[2] .. "," .. I[3] .. "," .. I[4] .. "," .. I[5] .. "}"
  end
  local k = {}
  for i = 1, #P.k do
    local v = P.k[i]
    if type(v) == "number" then
      k[i] = T.hideNumber(v)
    else
      k[i] = serializePlain(v)
    end
  end
  local up = {}
  for i = 1, #P.u do up[i] = "{" .. P.u[i][1] .. "," .. P.u[i][2] .. "}" end
  return "{c={" .. table.concat(code, ",") .. "},k={" .. table.concat(k, ",") ..
    "},u={" .. table.concat(up, ",") .. "},a=" .. P.a .. ",v=" .. (P.v and 1 or 0) .. "}"
end

function VMGen.generate(compiled, opts)
  opts = opts or {}
  local decoyCount = math.floor(tonumber(opts.decoys) or DEFAULT_DECOYS)
  if decoyCount < 0 then decoyCount = 0 end
  if decoyCount > MAX_DECOYS then decoyCount = MAX_DECOYS end
  local protos = compiled.protos
  local sourceStrings = compiled.strings or {}

  ---------------------------------------------------------------------------
  -- Random opcode assignment (shuffled, with unused decoy opcodes).
  ---------------------------------------------------------------------------
  local numbers = {}
  for i = 1, #OPS + decoyCount do numbers[i] = i end
  U.shuffle(numbers)
  local opnum = {}
  for i = 1, #OPS do opnum[OPS[i]] = numbers[i] end
  local decoys = {}
  for i = #OPS + 1, #numbers do decoys[#decoys + 1] = numbers[i] end

  local encoded = {}
  for pi = 1, #protos do
    local P = protos[pi]
    local ec = {}
    for i = 1, #P.code do
      local inst = P.code[i]
      local n = opnum[inst.op]
      if not n then error("internal: unknown opcode " .. tostring(inst.op), 0) end
      ec[i] = { n, inst.a or 0, inst.b or 0, inst.c or 0, inst.d or 0 }
    end
    encoded[pi] = {
      c = ec, k = P.k or {}, u = P.updesc or {}, a = P.params or 0,
      v = P.vararg and true or false,
    }
  end

  -- Decoy prototype: a valid word the entry point never invokes, so a dumped
  -- instruction stream has an extra dead proto to explain.
  encoded[#encoded + 1] = {
    c = {
      { opnum.LOADK, 0, 1, 0, 0 },
      { opnum.RETURN, 0, 0, 0, 0 },
    },
    k = { 0 }, u = {}, a = 0, v = false,
  }

  -- Integrity checksum over every encoded instruction word, kept per
  -- prototype as well: the runtime re-hashes one rotating prototype per
  -- period instead of the whole program, so a long run never spends a
  -- whole-program scan on a single tick.
  local checksum = 0
  local protoSums = {}
  for pi = 1, #encoded do
    local c = encoded[pi].c
    local ps = 0
    for i = 1, #c do
      local I = c[i]
      ps = (ps + I[1] * 3 + I[2] * 5 + I[3] * 7 + I[4] * 11 + I[5] * 13) % 2147483647
    end
    protoSums[pi] = ps
    checksum = (checksum + ps) % 2147483647
  end

  ---------------------------------------------------------------------------
  -- Polymorphic string pool.
  ---------------------------------------------------------------------------
  local descriptors = {}
  local logicalIds = {}
  for i = 1, #sourceStrings do
    descriptors[i] = Str.encrypt(sourceStrings[i])
    logicalIds[i] = descriptors[i][1]
  end
  -- Decoy pool entries: encrypted noise the VM never asks for, so the pool
  -- cannot be trimmed by counting live references alone.
  for i = 1, 4 do
    local junk = {}
    local len = U.randomInt(6, 12)
    for j = 1, len do
      local p = U.randomInt(1, #ALNUM)
      junk[j] = ALNUM:sub(p, p)
    end
    descriptors[#descriptors + 1] = Str.encrypt(table.concat(junk))
    logicalIds[#logicalIds + 1] = descriptors[#descriptors][1]
  end
  -- Self-check canary: a random string decoded at startup and periodically.
  local canaryChars = {}
  local ca = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
  for i = 1, 16 do
    local p = U.randomInt(1, #ca)
    canaryChars[i] = ca:sub(p, p)
  end
  local canary = table.concat(canaryChars)
  local canaryIndex = #descriptors + 1
  descriptors[canaryIndex] = Str.encrypt(canary)
  logicalIds[canaryIndex] = descriptors[canaryIndex][1]

  -- Remap the four logical schemes to random ids, so scheme numbers differ
  -- on every build.
  local schemeIds = { 17, 43, 91, 151 }
  U.shuffle(schemeIds)
  for i = 1, #descriptors do
    descriptors[i][1] = schemeIds[descriptors[i][1]]
  end

  ---------------------------------------------------------------------------
  -- Per-build identifier renaming. Generated names are reserved against
  -- keywords, library globals and the rename keys themselves, so the emitted
  -- word replacement can never touch a name twice or shadow a builtin.
  ---------------------------------------------------------------------------
  local nameMap, nameList, usedNames = {}, {}, {}
  local reserved = {}
  for k in pairs(RESERVED) do reserved[k] = true end
  for i = 1, #NAME_KEYS do reserved[NAME_KEYS[i]] = true end
  for i = 1, #NAME_KEYS do
    local key = NAME_KEYS[i]
    local value
    repeat value = shortIdent() until not usedNames[value] and not reserved[value]
    usedNames[value] = true
    nameMap[key] = value
    nameList[#nameList + 1] = key
  end
  table.sort(nameList, function(a, b) return #a > #b end)
  local function applyNames(s)
    for i = 1, #nameList do
      local k = nameList[i]
      s = s:gsub("%f[%w_]" .. k .. "%f[%W_]", nameMap[k])
    end
    return s
  end

  local lines = {}
  local function add(s) lines[#lines + 1] = applyNames(s) end
  -- Proto and string tables are pure data; they take the renamed root name but
  -- skip the word pass so multi-megabyte tables stay linear-time to emit.
  local function addRaw(s) lines[#lines + 1] = s end
  local nm = nameMap
  local function num(n) return tostring(n) end

  add("return setmetatable({},{__call=function(P,...)")
  add("local N={}")
  add("local MM=math")
  add("local SB=string.byte")
  add("local SC=string.char")
  add("local SJ=table.concat")
  add("local SS=string.sub")
  add("local SU=table.unpack or unpack")
  add("local SP=select")
  add("local SY=pcall")
  add("local ST=type")
  add("local RG=rawget")

  add("N.P={}")
  for pi = 1, #encoded do
    addRaw(nm.N .. ".P[" .. pi .. "]=" .. serializeProto(encoded[pi]))
  end
  local sumParts = {}
  for i = 1, #protoSums do sumParts[i] = tostring(protoSums[i]) end
  addRaw(nm.N .. ".ck={" .. table.concat(sumParts, ",") .. "}")
  add("N.S={}")
  for i = 1, #descriptors do
    local code
    if logicalIds[i] == 3 then
      -- Huffman trees are emitted as nested table constructors; the generic
      -- array serializer cannot represent them.
      code = "{" .. descriptors[i][1] .. "," .. U.quote(descriptors[i][2]) ..
        "," .. Str.serializeTree(descriptors[i][3]) .. "}"
    else
      code = serializePlain(descriptors[i])
    end
    addRaw(nm.N .. ".S[" .. i .. "]=" .. code)
  end
  add("N.C=" .. checksum)
  -- The chunk environment is `_ENV` on 5.2+ and `_G` wherever `_G` carries the
  -- standard globals; `getfenv` is only reached when `_G` is a bare shared
  -- table, and its name is assembled from bytes so it is never read unless it
  -- is actually going to be called (no environment trace otherwise).
  add("N.E=_ENV or (_G." .. nm.ST .. " and _G) or (_G[" .. nm.SC ..
    "(103,101,116,102,101,110,118)] and _G[" .. nm.SC ..
    "(103,101,116,102,101,110,118)](1)) or _G or {}")

  -- Decoy routines: never referenced by the VM, but they carry real loops,
  -- arithmetic and a decoder-shaped body so a dump has to prove them dead.
  add("local J1=function(x,y)")
  add("local z=x")
  add("for i=1,3 do z=z+y end")
  add("if z~=z then return x end")
  add("local t={z,x,y}")
  add("return t[1]+t[2]-t[3]")
  add("end")
  add("local J2=J1(" .. U.randomInt(0, 9) .. "," .. U.randomInt(1, 9) .. ")")
  add("local J3={}")
  add("for i=1,4 do J3[i]=(J2+i)*" .. U.randomInt(2, 97) .. " end")
  add("if J3[1]~=J3[1] then J3[2]=J3[1] end")
  add("local J4=function(s,k)")
  add("local o={}")
  add("for i=1,#s do o[i]=SC((SB(s,i)+SB(k,(i-1)%#k+1))%256) end")
  add("return SJ(o)")
  add("end")
  add("local J5=J4(" .. U.quote(shortIdent()) .. "," .. U.quote(shortIdent()) .. ")")
  add("if J5==nil then J5=J2 end")

  -- Byte XOR table (4-bit halves), built with pure arithmetic so the emitted
  -- decoder stays portable across Lua 5.1-5.4 and Luau.
  add("N.X={} for a=0,15 do N.X[a]={} for b=0,15 do local z,pw,x,y=0,1,a,b for q=1,4 do local xa=x%2 local yb=y%2 if xa~=yb then z=z+pw end x=(x-xa)/2 y=(y-yb)/2 pw=pw*2 end N.X[a][b]=z end end")
  add("N.r=function(s,k)local o={}local kl=#k for j=1,#s do local a=SB(s,j)local b=SB(k,(j-1)%kl+1)o[j]=SC(N.X[MM.floor(a/16)][MM.floor(b/16)]*16+N.X[a%16][b%16])end return SJ(o)end")

  -- Decoded-string cache. Field and global names repeat on the hot path, and
  -- every lookup used to re-run the full scheme decoder (a per-byte loop over
  -- the descriptor). One table read now replaces that walk after the first
  -- use, which is what keeps a script that indexes tables in a loop at frame
  -- rate.
  add("N.Q={}")
  add("N.q=function(i)")
  add("local v=N.Q[i] if v~=nil then return v end")
  add("local e=N.S[i]")
  add("local m=e[1]")
  local schemeOrder = { 1, 2, 3, 4 }
  U.shuffle(schemeOrder)
  for si = 1, #schemeOrder do
    local logical = schemeOrder[si]
    local id = schemeIds[logical]
    local head = (si == 1) and "if" or "elseif"
    if logical == 1 then
      add(head .. " m==" .. id .. " then v=N.r(e[3],e[2])")
    elseif logical == 2 then
      add(head .. " m==" .. id .. " then")
      add("local s,al,ln=e[3],e[2],e[4]")
      add("local rv={}")
      add("for j=1,#al do rv[SB(al,j)]=j-1 end")
      add("local o={}")
      add("for j=1,#s,4 do")
      add("local v=rv[SB(s,j)]*778688+rv[SB(s,j+1)]*8464+rv[SB(s,j+2)]*92+rv[SB(s,j+3)]")
      add("o[#o+1]=SC(MM.floor(v/65536)%256)")
      add("o[#o+1]=SC(MM.floor(v/256)%256)")
      add("o[#o+1]=SC(v%256)")
      add("end")
      add("v=SS(SJ(o),1,ln)")
    elseif logical == 3 then
      add(head .. " m==" .. id .. " then")
      add("local b,t=e[2],e[3]")
      add("local o={}")
      add("local n=t")
      add("for j=1,#b do")
      add("if SB(b,j)==48 then n=n[1] else n=n[2] end")
      add("if n[3] then o[#o+1]=SC(n[3]);n=t end")
      add("end")
      add("v=SJ(o)")
    else
      add(head .. " m==" .. id .. " then")
      add("local p,o=e[2],{}")
      add("for j=1,#p do o[#o+1]=N.r(p[j][2],p[j][1]) end")
      add("v=SJ(o)")
    end
  end
  add("else return \"\" end")
  add("N.Q[i]=v")
  add("return v")
  add("end")

  add("N.hp=function(c)")
  add("local s=0")
  add("for j=1,#c do local I=c[j] s=(s+I[1]*3+I[2]*5+I[3]*7+I[4]*11+I[5]*13)%2147483647 end")
  add("return s")
  add("end")
  add("N.h=function()")
  add("local s=0")
  add("for i=1,#N.P do s=(s+N.hp(N.P[i].c))%2147483647 end")
  add("return s")
  add("end")

  add("N.pk=function(...)return {n=SP(\"#\",...),...}end")
  add("N.bw=function(x,y,m)")
  add("x=MM.floor(x)%9007199254740992 y=MM.floor(y)%9007199254740992 local r=0 local pw=1")
  add("for j=1,53 do local xa=x%2 local xb=y%2 local z")
  add("if m==1 then z=((xa==1)and(xb==1))and 1 or 0 elseif m==2 then z=((xa==1)or(xb==1))and 1 or 0 else z=(xa~=xb)and 1 or 0 end")
  add("r=r+z*pw x=(x-xa)/2 y=(y-xb)/2 pw=pw*2 end")
  add("return (MM.tointeger and MM.tointeger(r)) or r")
  add("end")
  add("N.bn=function(x)local n=MM.floor(x)local r=-n-1 return (MM.tointeger and MM.tointeger(r)) or r end")
  add("N.sh=function(x,y,d)")
  add("x=MM.floor(x) if y<0 then if d==1 then return N.sh(x,-y,0) else return N.sh(x,-y,1) end end")
  add("if y>=53 then return 0 end")
  add("if d==1 then for j=1,y do x=x*2 end return (MM.tointeger and MM.tointeger(x)) or x end")
  add("for j=1,y do x=MM.floor(x/2) end return (MM.tointeger and MM.tointeger(x)) or x")
  add("end")

  -- Environment and anti-debug gates.
  add("if ST(game)~=\"table\" and ST(GetGameName)~=\"function\" and ST(_VERSION)~=\"string\" then error(\"attempt to index a nil value\") end")
  add("if ST(game)~=\"table\" then local dd=RG(N.E,\"debug\") if ST(dd)==\"table\" then local hh=RG(dd,\"gethook\") if ST(hh)==\"function\" then local ok,hk=SY(hh) if ok and hk~=nil then error(\"attempt to index a nil value\") end end end end")
  add("if N.h()~=N.C then error(\"attempt to index a nil value\") end")
  add("if N.q(" .. canaryIndex .. ")~=" .. U.quote(canary) .. " then error(\"attempt to index a nil value\") end")

  ---------------------------------------------------------------------------
  -- Dispatcher. Branch order is shuffled per build.
  ---------------------------------------------------------------------------
  local branchFor = {
    LOADK = "R[a]=K[b]",
    LOADBOOL = "R[a]=(b~=0)",
    LOADNIL = "R[a]=nil",
    LOADSTR = "R[a]=N.q(b)",
    MOVE = "R[a]=R[b]",
    GETGLOBAL = "R[a]=N.E[N.q(b)]",
    SETGLOBAL = "N.E[N.q(b)]=R[a]",
    GETUPVAL = "R[a]=u[b][1]",
    SETUPVAL = "u[b][1]=R[a]",
    GETTABLE = "R[a]=R[b][R[c]]",
    GETFIELD = "R[a]=R[b][N.q(c)]",
    SETTABLE = "R[a][R[b]]=R[c]",
    SETFIELD = "R[a][N.q(c)]=R[b]",
    SELF = "local tt=R[b] R[a]=tt[N.q(c)] R[a+1]=tt",
    NEWTABLE = "R[a]={}",
    SETLIST = "local nn=(b<0)and(TOP-c)or b if nn<0 then nn=0 end for j=1,nn do R[a][d+j-1]=R[c+j-1] end",
    SETIDX = "R[a][b]=R[c]",
    ADD = "R[a]=R[b]+R[c]",
    SUB = "R[a]=R[b]-R[c]",
    MUL = "R[a]=R[b]*R[c]",
    DIV = "R[a]=R[b]/R[c]",
    MOD = "R[a]=R[b]%R[c]",
    POW = "R[a]=R[b]^R[c]",
    IDIV = "if R[c]==0 then error(\"attempt to perform 'n//0'\") end R[a]=MM.floor(R[b]/R[c])",    CONCAT = "R[a]=R[b]..R[c]",
    UNM = "R[a]=-R[b]",
    NOT = "R[a]=not R[b]",
    LEN = "R[a]=#R[b]",
    BAND = "R[a]=N.bw(R[b],R[c],1)",
    BOR = "R[a]=N.bw(R[b],R[c],2)",
    BXOR = "R[a]=N.bw(R[b],R[c],3)",
    BNOT = "R[a]=N.bn(R[b])",
    SHL = "R[a]=N.sh(R[b],R[c],1)",
    SHR = "R[a]=N.sh(R[b],R[c],0)",
    EQ = "R[a]=(R[b]==R[c])",
    NE = "R[a]=(R[b]~=R[c])",
    LT = "R[a]=(R[b]<R[c])",
    LE = "R[a]=(R[b]<=R[c])",
    GT = "R[a]=(R[b]>R[c])",
    GE = "R[a]=(R[b]>=R[c])",
    JMP = "pc=pc+b",
    JMPF = "if not R[a] then pc=pc+b end",
    JMPT = "if R[a] then pc=pc+b end",
    CALL = "local nn=(b<0)and(TOP-a-1)or b if nn<0 then nn=0 end local ZZ=R[a] local RW if nn==0 then RW=N.pk(ZZ()) elseif nn==1 then RW=N.pk(ZZ(R[a+1])) elseif nn==2 then RW=N.pk(ZZ(R[a+1],R[a+2])) else local GA={} for j=1,nn do GA[j]=R[a+j] end RW=N.pk(ZZ(SU(GA,1,nn))) end if c<0 then for j=1,RW.n do R[d+j-1]=RW[j] end TOP=d+RW.n elseif c>0 then for j=1,c do R[d+j-1]=RW[j] end end",
    RETURN = "local nn=b if b<0 then nn=TOP-a end if nn<=0 then return end return SU(R,a,a+nn-1)",
    CLOSURE = "local Q=N.P[b] local VV={} for j=1,#Q.u do local E=Q.u[j] if E[1]==1 then VV[j]=R[E[2]] else VV[j]=u[E[2]] end end R[a]=N.f(Q,VV)",
    VARARG = "local nn=b if b<0 then nn=AN-p.a if nn<0 then nn=0 end TOP=a+nn end for j=1,nn do R[a+j-1]=A[p.a+j] end",
    FORPREP = "local init,limit,step=R[a],R[a+1],R[a+2] local run if step>0 then run=not(init>limit) elseif step<0 then run=not(init<limit) else run=true end if run then R[a+3]=(c==1)and{init}or init else pc=pc+b end",
    FORLOOP = "local step=R[a+2] local v=R[a]+step R[a]=v local run if step>0 then run=not(v>R[a+1]) elseif step<0 then run=not(v<R[a+1]) else run=true end if run then R[a+3]=(c==1)and{v}or v pc=pc+b end",
    TFORCALL = "local it,st,ct=R[a],R[a+1],R[a+2] local W=N.pk(it(st,ct)) for j=1,b do R[a+2+j]=W[j] end",
    TFORLOOP = "if R[a+3]~=nil then R[a+2]=R[a+3] pc=pc+c end",
    CELLINIT = "R[a]={R[a]}",
    CELLGET = "R[a]=R[b][1]",
    CELLSET = "R[b][1]=R[a]",
    NOP = "pc=pc+0",
  }

  -- Dispatch order follows build-time opcode frequency: the interpreter walks
  -- this chain with `o==num` compares, so the opcodes a script repeats land
  -- first and a hot loop pays a handful of compares per instruction instead of
  -- crossing the whole randomized list. Frequencies are per build; a decoy
  -- counts zero. A few decoys are sprinkled into the hot prefix and the rest
  -- stay in the shuffled tail, so the order does not cleanly separate live
  -- entries from dead ones.
  local freq = {}
  for pi = 1, #protos do
    local code = protos[pi].code
    for i = 1, #code do
      local op = code[i].op
      freq[op] = (freq[op] or 0) + 1
    end
  end
  local branches = {}
  for i = 1, #OPS do
    local name = OPS[i]
    local code = branchFor[name]
    if not code then error("internal: missing VM branch for " .. name, 0) end
    branches[#branches + 1] = {
      num = opnum[name], code = code, w = freq[name] or 0,
    }
  end
  local decoySnippets = {
    "pc=pc+0",
    "TOP=TOP+0",
    "R[a]=R[a]",
    "if a==b then pc=pc end",
    "local z=(a*0)+(b*0) pc=pc+z",
    "if c==d then TOP=TOP end",
    "local z=a+b pc=pc+(z-z)",
    "if a~=a then pc=pc end",
    "R[a]=R[a]==nil and R[a] or R[a]",
    "local z=0 for j=1,z do pc=pc end",
    "if b==b then TOP=TOP else TOP=TOP end",
    "local z=c-d pc=pc+(z-z)",
    "if d==d then pc=pc else pc=pc+1 end",
    "local z=(a+b+c+d)*0 pc=pc+z",
    "R[a]=R[a]~=nil and R[a] or R[a]",
    "local z=b-c pc=pc+(z-z)",
    "for j=1,0 do pc=pc end",
    "local z=0 while z>0 do z=z-1 end pc=pc+z",
    "if a<a then pc=pc end",
    "R[a]=R[a] and R[a] or R[a]",
  }
  local dead = {}
  for i = 1, #decoys do
    dead[#dead + 1] = {
      num = decoys[i],
      code = decoySnippets[(i - 1) % #decoySnippets + 1],
      w = 0,
    }
  end
  U.shuffle(dead)
  U.shuffle(branches)
  table.sort(branches, function(x, y) return x.w > y.w end)
  local sprinkled = math.min(#dead, 10)
  for i = 1, sprinkled do
    local pos = U.randomInt(1, math.min(#branches, 40))
    table.insert(branches, pos, table.remove(dead, 1))
  end
  for i = 1, #dead do branches[#branches + 1] = dead[i] end

  add("local X")
  add("X=function(p,u,...)")
  add("local R,K,code,pc,TOP={},p.k,p.c,1,0")
  add("local AN=SP(\"#\",...)")
  add("local A={...}")
  add("for j=1,p.a do R[j]=A[j] end")
  add("local CK=0")
  add("while true do")
  add("local I=code[pc] pc=pc+1")
  add("local o,a,b,c,d=I[1],I[2],I[3],I[4],I[5]")
  for i = 1, #branches do
    local kw = (i == 1) and "if" or "elseif"
    add(kw .. " o==" .. branches[i].num .. " then " .. branches[i].code)
  end
  add("else pc=pc end")
  add("CK=CK+1")
  add("if CK>30000 then CK=0 local pi=(N.k or 0)%#N.P+1 N.k=pi if N.hp(N.P[pi].c)~=N.ck[pi] then error(\"attempt to index a nil value\") end if N.q(" .. canaryIndex .. ")~=" .. U.quote(canary) .. " then error(\"attempt to index a nil value\") end end")
  add("end")
  add("end")
  add("N.f=function(p,u)return function(...)return X(p,u,...)end end")
  add("local W=N.f(N.P[1],{})")
  add("return W(...)")
  add("end})(...)")

  return table.concat(lines, "\n"), {
    bytes = #table.concat(lines, "\n") + 1,
    opcodes = #OPS,
    decoys = #decoys,
    strings = #descriptors,
    protos = #encoded,
    checksum = checksum,
  }
end

return VMGen
