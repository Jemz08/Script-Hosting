-- vmgen.lua -- layer 8: randomized opcode space + O(1) handler-table runtime.
--
-- Pipeline position:
--   compiler -> vmgen -> bytecode (M9)
--
-- The compiler emits instructions whose `op` is a name. This module can:
--
--   randomize(compiled, opts) -> plan
--     Uses four keys per opcode with key-specific layouts and integer masks.
--
--   emit(plan, opts) -> source, stats
--     Emits a self-contained Lua 5.1-subset chunk. Dispatch is exactly one
--     table lookup per instruction:
--
--       local npc = H[I[1]](I, R, K, U, S, pc)
--
--     There is no comparison chain over opcodes and no `elseif` anywhere in
--     the generated text. Every handler has the same signature; the decoy
--     handlers are never referenced by emitted code but are indistinguishable
--     in the table. Handler order, key assignment, runtime identifier names
--     and decoy bodies are derived from the build seed.
--
--   generate(compiled, opts) -> source, stats
--     randomize + emit.
--
-- The emitted chunk executes prototype 1 with the host varargs and returns
-- its results, which is the shape M12 wraps into the final file. M9 replaces
-- the plaintext prototype table with a packed, encrypted payload.
--
-- Runtime registers are 1-based and follow the compiler's ISA exactly. The
-- frame table `S` carries the moving top (`S.top`), the current prototype,
-- its packed arguments and the tail-return slot.
local Compiler = require("src.compiler")
local Antidebug = require("src.antidebug")
local Integrity = require("src.integrity")
local Strings = require("src.strings")

local VMGen = {}

VMGen.DEFAULT_DECOYS = 448
VMGen.MAX_DECOYS = 1024
VMGen.DEFAULT_SEED = 0x0B1F9E
VMGen.KEY_RANGE = 65535
-- Ten keys per opcode: every opcode owns ten independent dispatch slots with
-- their own key, slot layout and mask. The compiler picks one key per emitted
-- instruction, so a single dumped instruction says nothing about how the next
-- one is encoded, and an analyser that learns one slot has learned 1/800 of the
-- table. Cost is a longer handler table at load, not a slower dispatch: the
-- runtime still does one index and one call.
VMGen.ENCODINGS_PER_OPCODE = 10
VMGen.OPCODES = #Compiler.OPS

-- ------------------------------------------------------------------ handlers
-- Placeholders: $E env, $P prototypes, $X frame entry, $F closure factory,
-- $SU unpack, $PK pack, $MM math, $ERR error, $BW/$BN/$SHL/$SHR bit helpers.
local HANDLERS = {
  MOVE = "R[a]=R[b]",
  LOADK = "R[a]=K[d]",
  LOADNIL = "R[a]=nil",
  LOADBOOL = "R[a]=(b~=0)",
  LOADINT = "R[a]=d",
  LOADNILN = "for j=0,d-1 do R[a+j]=nil end",
  GETUPVAL = "R[a]=U[b][1]",
  SETUPVAL = "U[b][1]=R[a]",
  NEWCELL = "if b==0 then R[a]={} else R[a]={R[b]} end",
  GETCELL = "R[a]=R[b][1]",
  SETCELL = "R[a][1]=R[b]",
  GETGLOBAL = "R[a]=$E[K[d]]",
  SETGLOBAL = "$E[K[d]]=R[a]",
  NEWTABLE = "R[a]={}",
  GETTABLE = "R[a]=R[b][R[c]]",
  SETTABLE = "R[a][R[b]]=R[c]",
  GETFIELD = "R[a]=R[b][K[d]]",
  SETFIELD = "R[a][K[d]]=R[b]",
  SELF = "local t=R[b] R[a+1]=t R[a]=t[K[d]]",
  SETLIST = "local n=(d<0)and(S.top-c)or d if n<0 then n=0 end " ..
    "for j=1,n do R[a][b+j-1]=R[c+j-1] end if d<0 then S.top=c end",
  GETIDXI = "R[a]=R[b][d]",
  SETIDXI = "R[a][d]=R[b]",
  ADD = "R[a]=R[b]+R[c]",
  SUB = "R[a]=R[b]-R[c]",
  MUL = "R[a]=R[b]*R[c]",
  DIV = "R[a]=R[b]/R[c]",
  MOD = "R[a]=R[b]%R[c]",
  POW = "R[a]=R[b]^R[c]",
  IDIV = "R[a]=$MM.floor(R[b]/R[c])",
  UNM = "R[a]=-R[b]",
  CONCAT = "R[a]=R[b]..R[c]",
  BAND = "R[a]=$BW(R[b],R[c],1)",
  BOR = "R[a]=$BW(R[b],R[c],2)",
  BXOR = "R[a]=$BW(R[b],R[c],3)",
  BNOT = "R[a]=$BN(R[b])",
  SHL = "R[a]=$SHL(R[b],R[c])",
  SHR = "R[a]=$SHR(R[b],R[c])",
  LEN = "R[a]=#R[b]",
  NOT = "R[a]=not R[b]",
  BOOL = "local v=R[b] local z=(v~=nil and v~=false) " ..
    "if c~=0 then z=not z end R[a]=z",
  EQ = "R[a]=(R[b]==R[c])",
  NE = "R[a]=(R[b]~=R[c])",
  LT = "R[a]=(R[b]<R[c])",
  LE = "R[a]=(R[b]<=R[c])",
  GT = "R[a]=(R[b]>R[c])",
  GE = "R[a]=(R[b]>=R[c])",
  TEST = "if ((R[b]~=nil and R[b]~=false)==(a~=0)) then return pc+2 end " ..
    "return pc+1",
  TESTSET = "if ((R[b]~=nil and R[b]~=false)==(a~=0)) then R[c]=R[b] " ..
    "return pc+2 end return pc+1",
  TESTNIL = "if R[b]==nil then return pc+2 end return pc+1",
  JMP = "return pc+1+d",
  JMPF = "if not R[a] then return pc+1+d end return pc+1",
  JMPT = "if R[a] then return pc+1+d end return pc+1",
  FORPREP = "R[a]=R[a]-R[a+2] return pc+1+d",
  FORLOOP = "local st=R[a+2] if st==0 then $ERR($DM(39,102,111,114,39,32," ..
    "115,116,101,112,32,105,115,32,122,101,114,111)) end " ..
    "local v=R[a]+st R[a]=v R[a+3]=v local lm=R[a+1] " ..
    "if st>0 and v<=lm then return pc+1+d end " ..
    "if st<0 and v>=lm then return pc+1+d end return pc+1",
  TFORCALL = "local z=$PK(R[a](R[a+1],R[a+2])) " ..
    "for j=1,b do R[a+2+j]=z[j] end S.top=a+3+b",
  TFORLOOP = "if R[a+3]~=nil then R[a+2]=R[a+3] return pc+1+d end " ..
    "return pc+1",
  CLOSE = "return pc+1",
  NOP = "return pc+1",
  SETTOP = "S.top=a return pc+1",
  CALL = "local n if b<0 then n=S.top-(a+1) else n=b end " ..
    "if n<0 then n=0 end local z " ..
    "if n==0 then z=$PK(R[a]()) end " ..
    "if n==1 then z=$PK(R[a](R[a+1])) end " ..
    "if n==2 then z=$PK(R[a](R[a+1],R[a+2])) end " ..
    "if n>2 then local G={} for j=1,n do G[j]=R[a+j] end " ..
    "z=$PK(R[a]($SU(G,1,n))) end " ..
    "local q=(d>0)and d or a " ..
    "if c<0 then for j=1,z.n do R[q+j-1]=z[j] end S.top=q+z.n end " ..
    "if c>0 then for j=1,c do R[q+j-1]=z[j] end end",
  TAILCALL = "local n if b<0 then n=S.top-(a+1) else n=b end " ..
    "if n<0 then n=0 end " ..
    "if n==0 then S.ret=$PK(R[a]()) end " ..
    "if n==1 then S.ret=$PK(R[a](R[a+1])) end " ..
    "if n==2 then S.ret=$PK(R[a](R[a+1],R[a+2])) end " ..
    "if n>2 then local G={} for j=1,n do G[j]=R[a+j] end " ..
    "S.ret=$PK(R[a]($SU(G,1,n))) end return false",
  RETURN = "local n=b if b<0 then n=S.top-a end " ..
    "if n<=0 then S.ret={n=0} return false end " ..
    "if n==1 then S.ret={n=1,R[a]} return false end " ..
    "local t={n=n} for j=1,n do t[j]=R[a+j-1] end S.ret=t return false",
  CLOSURE = "local Q=$P[b] local V={} for j=1,#Q.u do local e=Q.u[j] " ..
    "if e[1]==1 then V[j]=R[e[2]] else V[j]=U[e[2]] end end R[a]=$F(b,V)",
  VARARG = "local n=(S.p.v and b) or 0 if b<0 then " ..
    "n=(S.p.v and (S.an-S.p.a)) or 0 if n<0 then n=0 end " ..
    "S.top=a+n end for j=1,n do R[a+j-1]=S.ar[S.p.a+j] end",
  ADDK = "R[a]=R[b]+K[d]",
  SUBK = "R[a]=R[b]-K[d]",
  MULK = "R[a]=R[b]*K[d]",
  DIVK = "R[a]=R[b]/K[d]",
  MODK = "R[a]=R[b]%K[d]",
  POWK = "R[a]=R[b]^K[d]",
  IDIVK = "R[a]=$MM.floor(R[b]/K[d])",
  ADDI = "R[a]=R[b]+d",
  SUBI = "R[a]=R[b]-d",
  MULI = "R[a]=R[b]*d",
  DIVI = "R[a]=R[b]/d",
  MODI = "R[a]=R[b]%d",
  EQK = "R[a]=(R[b]==K[d])",
  NEK = "R[a]=(R[b]~=K[d])",
  LTK = "R[a]=(R[b]<K[d])",
  LEK = "R[a]=(R[b]<=K[d])",
}

VMGen.HANDLERS = HANDLERS

-- Per-build polymorphic handler variants. Each list holds semantically identical
-- implementations (same operators and operand order, so metamethod dispatch is
-- unchanged); emit picks one at random so two builds of the same source shape
-- their hot handlers differently. Depth on top of the randomized opcode space.
local VARIANTS = {
  MOVE = { "R[a]=R[b]", "local u=R[b] R[a]=u",
    "local u=R[b],R[b] R[a]=u", "do local u=R[b] R[a]=u end",
    "if b~=a then R[a]=R[b] end", "local u=R R[a]=u[b]",
    "R[a]=(R[b])" },
  LOADK = { "R[a]=K[d]", "local u=K[d] R[a]=u",
    "local u=K[d],K[d] R[a]=u", "do local u=K[d] R[a]=u end",
    "local u=K R[a]=u[d]", "R[a]=(K[d])" },
  LOADNIL = { "R[a]=nil", "do R[a]=nil end",
    "local u=nil R[a]=u", "if a>0 then R[a]=nil end",
    "local u=R[a] u=nil R[a]=u" },
  LOADBOOL = { "R[a]=(b~=0)", "local u=b R[a]=(u~=0)",
    "do local u=b R[a]=(u~=0) end",
    "if b~=0 then R[a]=true else R[a]=false end",
    "local u=(b~=0) R[a]=u" },
  LOADINT = { "R[a]=d", "local u=d R[a]=u", "do local u=d R[a]=u end",
    "R[a]=(d)", "local u=I[5] R[a]=u" },
  LOADNILN = { "for j=0,d-1 do R[a+j]=nil end",
    "for j=1,d do R[a+j-1]=nil end",
    "local p=a for j=0,d-1 do R[p+j]=nil end",
    "local n=d if n>0 then for j=0,n-1 do R[a+j]=nil end end",
    "do local p=a for j=0,d-1 do R[p+j]=nil end end" },
  ADD = { "R[a]=R[b]+R[c]", "local u=R[b] local v=R[c] R[a]=u+v",
    "local u,v=R[b],R[c] R[a]=u+v",
    "local u=R[b] local v=R[c] local w=u+v R[a]=w",
    "do local u=R[b] local v=R[c] R[a]=u+v end" },
  SUB = { "R[a]=R[b]-R[c]", "local u=R[b] local v=R[c] R[a]=u-v",
    "local u,v=R[b],R[c] R[a]=u-v",
    "local u=R[b] local v=R[c] local w=u-v R[a]=w" },
  MUL = { "R[a]=R[b]*R[c]", "local u=R[b] local v=R[c] R[a]=u*v",
    "local u,v=R[b],R[c] R[a]=u*v",
    "local u=R[b] local v=R[c] local w=u*v R[a]=w" },
  DIV = { "R[a]=R[b]/R[c]", "local u=R[b] local v=R[c] R[a]=u/v",
    "local u,v=R[b],R[c] R[a]=u/v",
    "local u=R[b] local v=R[c] local w=u/v R[a]=w" },
  MOD = { "R[a]=R[b]%R[c]", "local u=R[b] local v=R[c] R[a]=u%v",
    "local u,v=R[b],R[c] R[a]=u%v",
    "local u=R[b] local v=R[c] local w=u%v R[a]=w" },
  POW = { "R[a]=R[b]^R[c]", "local u=R[b] local v=R[c] R[a]=u^v",
    "local u,v=R[b],R[c] R[a]=u^v",
    "local u=R[b] local v=R[c] local w=u^v R[a]=w" },
  IDIV = { "R[a]=$MM.floor(R[b]/R[c])", "local u=R[b] local v=R[c] R[a]=$MM.floor(u/v)",
    "local u=R[b] local v=R[c] local w=u/v R[a]=$MM.floor(w)" },
  UNM = { "R[a]=-R[b]", "local u=R[b] R[a]=-u", "do local u=R[b] R[a]=-u end" },
  CONCAT = { "R[a]=R[b]..R[c]", "local u=R[b] local v=R[c] R[a]=u..v",
    "local u=R[b] local v=R[c] local w=u..v R[a]=w" },
  BAND = { "R[a]=$BW(R[b],R[c],1)", "local u=R[b] local v=R[c] R[a]=$BW(u,v,1)",
    "local u=R[b] R[a]=$BW(u,R[c],1)" },
  BOR = { "R[a]=$BW(R[b],R[c],2)", "local u=R[b] local v=R[c] R[a]=$BW(u,v,2)",
    "local u=R[b] R[a]=$BW(u,R[c],2)" },
  BXOR = { "R[a]=$BW(R[b],R[c],3)", "local u=R[b] local v=R[c] R[a]=$BW(u,v,3)",
    "local u=R[b] R[a]=$BW(u,R[c],3)" },
  BNOT = { "R[a]=$BN(R[b])", "local u=R[b] R[a]=$BN(u)",
    "do local u=R[b] R[a]=$BN(u) end" },
  SHL = { "R[a]=$SHL(R[b],R[c])", "local u=R[b] local v=R[c] R[a]=$SHL(u,v)",
    "local u=R[b] R[a]=$SHL(u,R[c])" },
  SHR = { "R[a]=$SHR(R[b],R[c])", "local u=R[b] local v=R[c] R[a]=$SHR(u,v)",
    "local u=R[b] R[a]=$SHR(u,R[c])" },
  ADDK = { "R[a]=R[b]+K[d]", "local u=R[b] local v=K[d] R[a]=u+v",
    "local u=K[d] R[a]=R[b]+u",
    "local u=R[b] local v=(K[d]) R[a]=u+v" },
  SUBK = { "R[a]=R[b]-K[d]", "local u=R[b] local v=K[d] R[a]=u-v",
    "local u=K[d] R[a]=R[b]-u",
    "local u=R[b] local v=(K[d]) R[a]=u-v" },
  MULK = { "R[a]=R[b]*K[d]", "local u=R[b] local v=K[d] R[a]=u*v",
    "local u=K[d] R[a]=R[b]*u",
    "local u=R[b] local v=(K[d]) R[a]=u*v" },
  DIVK = { "R[a]=R[b]/K[d]", "local u=R[b] local v=K[d] R[a]=u/v",
    "local u=R[b] local v=(K[d]) R[a]=u/v" },
  MODK = { "R[a]=R[b]%K[d]", "local u=R[b] local v=K[d] R[a]=u%v",
    "local u=R[b] local v=(K[d]) R[a]=u%v" },
  POWK = { "R[a]=R[b]^K[d]", "local u=R[b] local v=K[d] R[a]=u^v",
    "local u=R[b] local v=(K[d]) R[a]=u^v" },
  IDIVK = { "R[a]=$MM.floor(R[b]/K[d])", "local u=R[b] local v=K[d] R[a]=$MM.floor(u/v)",
    "local u=R[b] local v=K[d] local w=u/v R[a]=$MM.floor(w)" },
  ADDI = { "R[a]=R[b]+d", "local u=R[b] R[a]=u+d",
    "do local u=R[b] R[a]=u+d end" },
  SUBI = { "R[a]=R[b]-d", "local u=R[b] R[a]=u-d",
    "do local u=R[b] R[a]=u-d end" },
  MULI = { "R[a]=R[b]*d", "local u=R[b] R[a]=u*d",
    "do local u=R[b] R[a]=u*d end" },
  DIVI = { "R[a]=R[b]/d", "local u=R[b] R[a]=u/d",
    "do local u=R[b] R[a]=u/d end" },
  MODI = { "R[a]=R[b]%d", "local u=R[b] R[a]=u%d",
    "do local u=R[b] R[a]=u%d end" },
  NOT = { "R[a]=not R[b]", "R[a]=(R[b]==nil or R[b]==false)",
    "do local u=R[b] R[a]=(u==nil or u==false) end" },
  LEN = { "R[a]=#R[b]", "local u=R[b] R[a]=#u", "do local u=R[b] R[a]=#u end" },
  BOOL = { "local v=R[b] local z=(v~=nil and v~=false) if c~=0 then z=not z end R[a]=z",
    "local v=R[b] R[a]=(((v~=nil and v~=false))~=(c~=0))",
    "local v=R[b] local z=(v~=nil and v~=false) R[a]=((c==0)==z)" },
  EQ = { "R[a]=(R[b]==R[c])", "local u=R[b] local v=R[c] R[a]=(u==v)",
    "do local u=R[b] local v=R[c] R[a]=(u==v) end" },
  NE = { "R[a]=(R[b]~=R[c])", "local u=R[b] local v=R[c] R[a]=(u~=v)",
    "do local u=R[b] local v=R[c] R[a]=(u~=v) end" },
  LT = { "R[a]=(R[b]<R[c])", "local u=R[b] local v=R[c] R[a]=(u<v)",
    "do local u=R[b] local v=R[c] R[a]=(u<v) end" },
  LE = { "R[a]=(R[b]<=R[c])", "local u=R[b] local v=R[c] R[a]=(u<=v)",
    "do local u=R[b] local v=R[c] R[a]=(u<=v) end" },
  GT = { "R[a]=(R[b]>R[c])", "local u=R[b] local v=R[c] R[a]=(u>v)",
    "do local u=R[b] local v=R[c] R[a]=(u>v) end" },
  GE = { "R[a]=(R[b]>=R[c])", "local u=R[b] local v=R[c] R[a]=(u>=v)",
    "do local u=R[b] local v=R[c] R[a]=(u>=v) end" },
  EQK = { "R[a]=(R[b]==K[d])", "local u=R[b] local v=K[d] R[a]=(u==v)",
    "do local u=R[b] local v=K[d] R[a]=(u==v) end" },
  NEK = { "R[a]=(R[b]~=K[d])", "local u=R[b] local v=K[d] R[a]=(u~=v)",
    "do local u=R[b] local v=K[d] R[a]=(u~=v) end" },
  LTK = { "R[a]=(R[b]<K[d])", "local u=R[b] local v=K[d] R[a]=(u<v)",
    "do local u=R[b] local v=K[d] R[a]=(u<v) end" },
  LEK = { "R[a]=(R[b]<=K[d])", "local u=R[b] local v=K[d] R[a]=(u<=v)",
    "do local u=R[b] local v=K[d] R[a]=(u<=v) end" },
  GETUPVAL = { "R[a]=U[b][1]", "local u=U[b] R[a]=u[1]",
    "do local u=U[b] R[a]=u[1] end" },
  SETUPVAL = { "U[b][1]=R[a]", "local u=U[b] u[1]=R[a]",
    "do local u=U[b] u[1]=R[a] end" },
  NEWCELL = { "if b==0 then R[a]={} else R[a]={R[b]} end",
    "if b==0 then R[a]=({}) else R[a]={R[b]} end",
    "if b==0 then R[a]=({}) else R[a]=({R[b]}) end" },
  GETCELL = { "R[a]=R[b][1]", "local u=R[b] R[a]=u[1]",
    "do local u=R[b] R[a]=u[1] end" },
  SETCELL = { "R[a][1]=R[b]", "local u=R[a] u[1]=R[b]",
    "do local t=R[a] t[1]=R[b] end" },
  GETGLOBAL = { "R[a]=$E[K[d]]", "local u=K[d] R[a]=$E[u]",
    "local u=(K[d]) R[a]=$E[u]" },
  SETGLOBAL = { "$E[K[d]]=R[a]", "local k=K[d] $E[k]=R[a]",
    "local k=(K[d]) local v=R[a] $E[k]=v" },
  NEWTABLE = { "R[a]={}", "local t={} R[a]=t", "R[a]=({})" },
  GETTABLE = { "R[a]=R[b][R[c]]", "local u=R[b] local v=R[c] R[a]=u[v]",
    "local u,v=R[b],R[c] R[a]=u[v]",
    "local u=R[b] local v=R[c] local w=u[v] R[a]=w" },
  SETTABLE = { "R[a][R[b]]=R[c]", "local t=R[a] local k=R[b] local v=R[c] t[k]=v",
    "local t,k,v=R[a],R[b],R[c] t[k]=v", "local t=R[a] t[R[b]]=R[c]" },
  GETFIELD = { "R[a]=R[b][K[d]]", "local u=R[b] local v=K[d] R[a]=u[v]",
    "local u,v=R[b],K[d] R[a]=u[v]",
    "local u=R[b] local v=u[K[d]] R[a]=v" },
  SETFIELD = { "R[a][K[d]]=R[b]", "local t=R[a] local k=K[d] t[k]=R[b]",
    "local t,k,v=R[a],K[d],R[b] t[k]=v",
    "local t=R[a] local k=K[d] local v=R[b] R[a][k]=v" },
  SELF = { "local t=R[b] R[a+1]=t R[a]=t[K[d]]",
    "local t=R[b] R[a+1]=t local f=t[K[d]] R[a]=f",
    "do local t=R[b] local f=t[K[d]] R[a+1]=t R[a]=f end" },
  GETIDXI = { "R[a]=R[b][d]", "local u=R[b] R[a]=u[d]",
    "do local u=R[b] R[a]=u[d] end" },
  SETIDXI = { "R[a][d]=R[b]", "local u=R[a] u[d]=R[b]",
    "do local u=R[a] u[d]=R[b] end" },
}
VMGen.VARIANTS = VARIANTS

-- Second variant pack: the base table above covers every opcode with three to
-- four shapes already, and this pack widens the hot ones further. With ten
-- encodings per opcode an instruction of the same kind can appear ten times in
-- one proto, so ten different bodies now exist for the ops a game script
-- actually spends frames in. Bodies keep the exact operator, operand order and
-- metamethod call order; only temporaries, nesting and statement grouping move.
local EXTRA_VARIANTS = {
  MOVE = { "do local z=R[b] R[a]=z end", "local z=R[a] z=R[b] R[a]=z" },
  LOADK = { "do local z=K[d] R[a]=z end", "local z=K local u=z[d] R[a]=u" },
  LOADNIL = { "local z=nil R[a]=z", "do local z R[a]=z end" },
  LOADBOOL = { "local z=b R[a]=(z~=0)",
    "R[a]=(b==0)and false or(b~=0)" },
  LOADINT = { "do R[a]=d end", "local z=d R[a]=z" },
  LOADNILN = { "local z=d while z>0 do R[a+z-1]=nil z=z-1 end",
    "do for j=0,d-1 do R[a+j]=nil end end" },
  ADD = { "do local u=R[b] local v=R[c] R[a]=u+v end",
    "local u=R[b] R[a]=u+R[c]" },
  SUB = { "do local u=R[b] local v=R[c] R[a]=u-v end",
    "local u=R[b] R[a]=u-R[c]" },
  MUL = { "do local u=R[b] local v=R[c] R[a]=u*v end",
    "local u=R[b] R[a]=u*R[c]" },
  DIV = { "do local u=R[b] local v=R[c] R[a]=u/v end",
    "local u=R[b] R[a]=u/R[c]" },
  MOD = { "do local u=R[b] local v=R[c] R[a]=u%v end",
    "local u=R[b] R[a]=u%R[c]" },
  POW = { "do local u=R[b] local v=R[c] R[a]=u^v end",
    "local u=R[b] R[a]=u^R[c]" },
  IDIV = { "local u=R[b] local v=R[c] R[a]=$MM.floor(u/v)",
    "do local w=R[b]/R[c] R[a]=$MM.floor(w) end" },
  UNM = { "if true then R[a]=-R[b] end", "local u=R[b] R[a]=-(u)" },
  CONCAT = { "local u=R[b] R[a]=u..R[c]", "do local z=R[b]..R[c] R[a]=z end" },
  BAND = { "local u=R[b] R[a]=$BW(u,R[c],1)",
    "do local u=R[b] local v=R[c] R[a]=$BW(u,v,1) end" },
  BOR = { "local u=R[b] R[a]=$BW(u,R[c],2)",
    "do local u=R[b] local v=R[c] R[a]=$BW(u,v,2) end" },
  BXOR = { "local u=R[b] R[a]=$BW(u,R[c],3)",
    "do local u=R[b] local v=R[c] R[a]=$BW(u,v,3) end" },
  BNOT = { "local u=R[b] R[a]=$BN(u)", "do local u=R[b] R[a]=$BN(u) end" },
  SHL = { "local u=R[b] R[a]=$SHL(u,R[c])",
    "do local u=R[b] local v=R[c] R[a]=$SHL(u,v) end" },
  SHR = { "local u=R[b] R[a]=$SHR(u,R[c])",
    "do local u=R[b] local v=R[c] R[a]=$SHR(u,v) end" },
  NOT = { "local u=R[b] R[a]=(not u)", "do R[a]=not R[b] end" },
  LEN = { "R[a]=(#R[b])", "do local u=R[b] R[a]=#u end" },
  BOOL = { "local v=R[b] local z=(v~=nil and v~=false) " ..
    "if c==0 then R[a]=z else R[a]=not z end",
    "local v=R[b] local z=(v==nil or v==false) R[a]=((c~=0)==z)" },
  EQ = { "R[a]=((R[b])==(R[c]))", "if true then R[a]=(R[b]==R[c]) end" },
  NE = { "R[a]=((R[b])~=(R[c]))", "if true then R[a]=(R[b]~=R[c]) end" },
  LT = { "R[a]=((R[b])<(R[c]))", "if true then R[a]=(R[b]<R[c]) end" },
  LE = { "R[a]=((R[b])<=(R[c]))", "if true then R[a]=(R[b]<=R[c]) end" },
  GT = { "R[a]=((R[b])>(R[c]))", "if true then R[a]=(R[b]>R[c]) end" },
  GE = { "R[a]=((R[b])>=(R[c]))", "if true then R[a]=(R[b]>=R[c]) end" },
  EQK = { "R[a]=((R[b])==(K[d]))", "if true then R[a]=(R[b]==K[d]) end" },
  NEK = { "R[a]=((R[b])~=(K[d]))", "if true then R[a]=(R[b]~=K[d]) end" },
  LTK = { "R[a]=((R[b])<(K[d]))", "if true then R[a]=(R[b]<K[d]) end" },
  LEK = { "R[a]=((R[b])<=(K[d]))", "if true then R[a]=(R[b]<=K[d]) end" },
  ADDK = { "do local u=R[b] R[a]=u+K[d] end", "local u=R[b] R[a]=u+K[d]" },
  SUBK = { "do local u=R[b] R[a]=u-K[d] end", "local u=R[b] R[a]=u-K[d]" },
  MULK = { "do local u=R[b] R[a]=u*K[d] end", "local u=R[b] R[a]=u*K[d]" },
  DIVK = { "do local u=R[b] R[a]=u/K[d] end", "local u=R[b] R[a]=u/K[d]" },
  MODK = { "do local u=R[b] R[a]=u%K[d] end", "local u=R[b] R[a]=u%K[d]" },
  POWK = { "do local u=R[b] R[a]=u^K[d] end", "local u=R[b] R[a]=u^K[d]" },
  IDIVK = { "do local u=R[b]/K[d] R[a]=$MM.floor(u) end" },
  ADDI = { "R[a]=(R[b])+d", "local u=R[b] R[a]=u+d" },
  SUBI = { "R[a]=(R[b])-d", "local u=R[b] R[a]=u-d" },
  MULI = { "R[a]=(R[b])*d", "local u=R[b] R[a]=u*d" },
  DIVI = { "R[a]=(R[b])/d", "local u=R[b] R[a]=u/d" },
  MODI = { "R[a]=(R[b])%d", "local u=R[b] R[a]=u%d" },
  GETUPVAL = { "local z=U[b] R[a]=z[1]", "R[a]=(U[b])[1]",
    "do local z=U[b][1] R[a]=z end" },
  SETUPVAL = { "local z=U[b] z[1]=R[a]", "do local z=R[a] U[b][1]=z end" },
  NEWCELL = { "local z={} if b~=0 then z[1]=R[b] end R[a]=z",
    "if b==0 then R[a]=({}) else R[a]=({R[b]}) end" },
  GETCELL = { "local z=R[b] R[a]=z[1]", "R[a]=(R[b])[1]" },
  SETCELL = { "local z=R[b] R[a][1]=z", "do R[a][1]=R[b] end" },
  GETGLOBAL = { "local z=$E local u=K[d] R[a]=z[u]",
    "do R[a]=$E[K[d]] end" },
  SETGLOBAL = { "local z=$E local u=K[d] z[u]=R[a]",
    "do local z=R[a] $E[K[d]]=z end" },
  NEWTABLE = { "local z={} do R[a]=z end", "R[a]={}" },
  GETTABLE = { "local z=R[b] R[a]=z[R[c]]",
    "do local z=R[b][R[c]] R[a]=z end" },
  SETTABLE = { "local z=R[a] local w=R[b] z[w]=R[c]",
    "do R[a][R[b]]=R[c] end" },
  GETFIELD = { "local z=R[b] R[a]=z[K[d]]",
    "do local z=R[b][K[d]] R[a]=z end" },
  SETFIELD = { "local z=R[a] local w=K[d] z[w]=R[b]",
    "do R[a][K[d]]=R[b] end" },
  SELF = { "local z=R[b] R[a+1]=z R[a]=z[K[d]]",
    "do local z=R[b] R[a+1]=z R[a]=z[K[d]] end" },
  GETIDXI = { "local z=R[b] R[a]=z[d]", "R[a]=(R[b])[d]" },
  SETIDXI = { "local z=R[b] R[a][d]=z", "do R[a][d]=R[b] end" },
  SETLIST = {
    "local n=d if n<0 then n=S.top-c end if n<0 then n=0 end " ..
      "for j=1,n do R[a][b+j-1]=R[c+j-1] end if d<0 then S.top=c end",
    "local n=(d>=0)and d or(S.top-c) if n<0 then n=0 end " ..
      "local t=R[a] local q=b local st=c " ..
      "for j=1,n do t[q+j-1]=R[st+j-1] end if d<0 then S.top=c end",
    "do local n=(d<0)and(S.top-c)or d if n<0 then n=0 end " ..
      "for j=1,n do R[a][b+j-1]=R[c+j-1] end end if d<0 then S.top=c end",
  },
}
for name, extra in pairs(EXTRA_VARIANTS) do
  local list = VARIANTS[name]
  if not list then
    list = { HANDLERS[name] }
    VARIANTS[name] = list
  end
  for i = 1, #extra do list[#list + 1] = extra[i] end
end

local DECOYS = {
  "return pc+1",
  "local z=a*0 return pc+1+z",
  "if a==b then return pc+1 end return pc+1",
  "local z=0 for j=1,z do z=z+1 end return pc+1",
  "local z=(a+b)-(b+a) return pc+1+z",
  "local z=R[a] return pc+1",
  "local z=S.top+0 return pc+1",
  "local z=d*0 if z~=0 then return pc end return pc+1",
  "local z=0 if a>z then z=a-a end return pc+1+z",
  "local z=b-b return pc+1+z",
  "if c>d then return pc+1 end return pc+1",
  "local z=0 if b<0 then z=0 end return pc+1+z",
  "local z=a+b return pc+1+(z-z)",
  "local z=c+d return pc+1+(z-z)",
  "if b==c then return pc+1 end return pc+1",
  "local z=0 while z>0 do z=z-1 end return pc+1",
  "if d==d then local z=S.top+0 end return pc+1",
  "local z=a local u=R[a] return pc+1",
  "local z=-a+a return pc+1+z",
  "local z=0 repeat z=z+0 until z>=0 return pc+1",
  "if a~=a then return pc end return pc+1",
  "local z=b*1-b return pc+1+z",
  "if c==0 then return pc+1 end return pc+1",
  "local z=0 if d>0 then z=d-d end return pc+1+z",
  "return pc+1+(a-a)",
  "local z=0 for j=1,0 do z=1 end return pc+1+z",
  "if a~=b then return pc+1 end return pc+1",
  "local z=d if z<0 then z=0 end return pc+1+(z-z)",
  "if c==c then local z=S.top+0 end return pc+1",
  "local z=a+b-(b+a) return pc+1+z",
  "if b<=a and a<=b then return pc+1 end return pc+1",
  "local z=0 if R[a]~=nil then z=0 end return pc+1+z",
  "local z=d*0+b*0 return pc+1+z",
  "local u=b local v=c if u==v then return pc+1 end return pc+1",
  "local u=b local v=c if u~=v then return pc+1 end return pc+1",
  "local u=b local v=c if u<v then return pc+1 end return pc+1",
  "local u=b local v=c if u<=v then return pc+1 end return pc+1",
  "local u=R[a] if u==nil then return pc+1 end return pc+1",
  "local u=R[a] if u~=nil then return pc+1 end return pc+1",
  "local u=a local v=d if u==v then return pc+1 end return pc+1",
  "local u=a local v=d if u~=v then return pc+1 end return pc+1",
  "local u=R[a] if type(u)==\"table\" then return pc+1 end return pc+1",
  "local u=R[a] if type(u)==\"string\" then return pc+1 end return pc+1",
  "local u=R[a] if type(u)==\"number\" then return pc+1 end return pc+1",
  "local u=R[b] local v=R[c] local w=u v=w if v~=nil then return pc+1 end return pc+1",
  "local u=R[b] local v=R[c] local w=(u or v) if w==w then return pc+1 end return pc+1",
  "local u=R[b] local v=R[c] local w=(u and v) if w~=w then return pc+1 end return pc+1",
  "if R[a]==nil then if R[b]==nil then return pc+1 end end return pc+1",
  "if a<b then if c<d then return pc+1 end end return pc+1",
  "if a<=b then if c<=d then return pc+1 end end return pc+1",
  "local z=0 while z<0 do z=z+1 end return pc+1+z",
  "local z=0 while z~=z do z=z+1 end return pc+1+z",
  "local z=0 for j=1,-1 do z=z+1 end return pc+1+z",
  "local z=0 for j=1,1 do z=z+0 end return pc+1+z",
  "local z=a-b if z<0 then z=0 end return pc+1+z-z",
  "local z=c-d if z>0 then z=0 end return pc+1+z-z",
  "local z=(a*d)-(a*d) return pc+1+z",
  "local z=(b+c)-(c+b) return pc+1+z",
  "local z=K[d] if z==z then return pc+1 end return pc+1",
  "local z=K[d] if z~=nil then return pc+1 end return pc+1",
  "local z=b if z==c then return pc+1 end return pc+1",
  "local z=R[a] if z==R[a] then return pc+1 end return pc+1",
  "local z=#tostring(a) if z>0 then return pc+1 end return pc+1",
  "local z=tostring(a)..tostring(b) if #z>=0 then return pc+1 end return pc+1",
  "local z=0 pcall(function() z=0 end) return pc+1+z",
  "local z=0 if c>0 then z=c-c end return pc+1+z",
  "local z=0 if d>=0 then z=d-d end return pc+1+z",
  "local z=0 if R[a]==nil then z=a-a end return pc+1+z",
  "local z=0 if R[b]~=nil then z=b-b end return pc+1+z",
  "local z=0 if a>=b then z=a-b else z=b-a end return pc+1+(z-z)",
  "local z=0 if c>d then z=1 else z=0 end return pc+1+(z-z)",
  "local z=d local w=a if z==w then return pc+1 end return pc+1",
  "local z=0 for j=1,2 do z=z+0 end return pc+1+z",
  "local z=0 while z<1 do z=z+1 end return pc+1",
  "local z=(a or 0)*0 return pc+1+z",
  "local z=(b or 0)-(b or 0) return pc+1+z",
  "local u=R[a] local v=R[b] if (u==nil)~=(v==nil) then return pc+1 end return pc+1",
  "local z=0 if K[d]~=K[d] then z=0 end return pc+1+z",
  "local z=0 if a==a then z=0 end return pc+1+z",
  "local u=a local v=b if u==v then return pc+1 end return pc+1",
  "local z=0 if #tostring(a)>0 then z=0 end return pc+1+z",
  "local u=b local v=d local w=(u==v) if w then return pc+1 end return pc+1",
  "local z=0 for j=1,3 do z=z+0 end return pc+1+z",
  "local z=a*a-a*a return pc+1+z",
  "if b~=nil then if c~=nil then return pc+1 end end return pc+1",
  "local z=0 if R[a]==R[a] then z=0 end return pc+1+z",
  "local u=b local v=c local w=u<=v if w or not w then return pc+1 end return pc+1",
  -- Camouflage: the same shapes a real handler has (register/upvalue/frame
  -- writes), each behind a predicate that is false for every numeric operand.
  -- Corrupted bytecode that lands here still returns inert, but a dumped table
  -- no longer separates decoys from handlers by their body vocabulary.
  "if a~=a then R[a]=R[b] end return pc+1",
  "if b<b then R[a]=R[b] end return pc+1",
  "if c~=c then R[a]=R[b]+R[c] end return pc+1",
  "if d~=d then R[a]=nil end return pc+1",
  "if a~=a then S.top=b end return pc+1",
  "if b<b then U[a]=R[b] end return pc+1",
  "if c<c then K[d]=R[a] end return pc+1",
  "if d~=d then S.ar[a]=R[b] end return pc+1",
  "if a~=a then R[b]=K[c] S.top=a+1 end return pc+1",
  "if b<b then U[c][1]=R[a] end return pc+1",
  "if c~=c then R[a]=R[b] S.ret={n=0} end return pc+1",
  "if d~=d then S.p.k[d]=R[a] end return pc+1",
  -- Shape pool, second wave: same predicate families with different literal
  -- order, loop forms and temporaries, so two builds never repeat the same
  -- decoy multiset even when the literal list is unchanged.
  "local z=0 if a==b then z=a-b else z=b-a end return pc+1+(z-z)",
  "local z=0 if c<=d then z=d-c else z=c-d end return pc+1+(z-z)",
  "local z=0 if R[a]==nil then z=0 end return pc+1+z",
  "local z=0 if R[b]==nil then z=0 end return pc+1+z",
  "local u=a local v=c if u<v then return pc+1 end " ..
    "if u>v then return pc+1 end return pc+1",
  "local u=b local v=d if u<=v then return pc+1 end " ..
    "if u>=v then return pc+1 end return pc+1",
  "local z=0 repeat z=z+1 until z>0 return pc+1+(z-z)",
  "local z=0 while z<2 do z=z+1 end return pc+1+(z-z)",
  "local z=0 for j=1,4 do z=z*0 end return pc+1+z",
  "local z=K[d] if z==z then return pc+1 end return pc+1",
  "local z=#tostring(b) if z>=0 then return pc+1 end return pc+1",
  "local u=R[a] if u==u then return pc+1 end return pc+1",
  "local u=R[b] if u~=u then return pc+1 end return pc+1",
  "local z=0 if a~=b then z=0 else z=0 end return pc+1+z",
  "local z=0 if c~=d then z=0 else z=0 end return pc+1+z",
  "local z=(a*a)+(b*b) return pc+1+(z-z)",
  "local z=(d*d)-(d*d) return pc+1+z",
  "if a<b then if c<d then return pc+1 end end return pc+1",
  "if a>=b then if c>=d then return pc+1 end end return pc+1",
  "local z=b local w=c if z==w then return pc+1 end return pc+1",
  "local z=0 if R[a]~=nil then z=z+0 end return pc+1+z",
  "local z=0 if R[b]~=nil then z=z+0 end return pc+1+z",
  "local u,v=a,b if u==v then return pc+1 end return pc+1",
  "local u,v=c,d if u~=v then return pc+1 end return pc+1",
  "local z=0 for j=1,5 do z=z-z end return pc+1+z",
  "local z=0 pcall(function() z=z+0 end) return pc+1+z",
  "local z=0 if type(R[a])==\"nil\" then z=0 end return pc+1+z",
  "local z=0 if type(a)==\"number\" then z=0 end return pc+1+z",
  "local z=0 if #tostring(c)>=0 then z=0 end return pc+1+z",
  "local z=0 if d~=d then z=0 end return pc+1+z",
  "if a~=a then R[a]=R[b] R[b]=R[a] end return pc+1",
  "if c<c then R[a]=K[d] end return pc+1",
  "if b~=b then S.top=d end return pc+1",
  "if d<d then U[b][1]=R[a] end return pc+1",
  "if a~=a then R[a]=R[b] if b<0 then R[b]=nil end end return pc+1",
  "if b<b then S.ret={n=c} end return pc+1",
}

local DECOY_PREFIX = {
  "local _0=a*0 ",
  "local _0=b-b ",
  "local _0=c*0 ",
  "local _0=d-d ",
  "local _0=(a+b)-(a+b) ",
  "local _0=(a<b) and 0 or 0 ",
  "local _0=(c<=d) and 0 or 0 ",
  "local _0=#tostring(d)*0 ",
  "local _0=(a>=b) and 0 or 0 ",
  "local _0=(d>c) and 0 or 0 ",
  "local _0=(#tostring(a))*0 ",
  "local _0=(a or 0)-a ",
}

VMGen.DECOYS = DECOYS

-- Generated decoys. The literal pool below tops out at a fixed set of shapes;
-- the synthesizer composes a predicate that cannot hold for numeric operands
-- with a camouflage action drawn from the real handler vocabulary, so every
-- build ships decoy bodies no earlier build contained and the decoy set is not
-- enumerable from one sample. Every shape ends in an unconditional return, so
-- a corrupted instruction that lands here still advances or halts inertly.
local DECOY_NEVER = {
  "a~=a", "b<b", "c~=c", "d<d",
  "a<b and b<a", "c<d and d<c", "a>b and b>a",
  "a==a+1", "b==b-1", "(a-a)~=0", "(d-d)~=0",
  "a>0 and a<0", "b>0 and b<0", "c>0 and c<0", "d>0 and d<0",
  "a~=a and b~=b", "(c-c)>0", "(a+b)~=(b+a)",
  "pc<0", "a~=a or b<b",
}
local DECOY_ACT = {
  "R[a]=R[b]", "R[a]=nil", "S.top=b", "U[a]=R[b]", "K[d]=R[a]",
  "R[a]=R[b]+R[c]", "R[b]=K[c]", "U[c][1]=R[a]",
  "S.ret={n=0}", "S.ar[a]=R[b]", "R[a]=R[b] and R[c]",
  "S.p.k[d]=R[a]", "R[a]=R[b] R[b]=R[a]",
}
local DECOY_TAIL = {
  "return pc+1", "return pc+1", "return pc+1",
  "return pc+1+(a-a)", "return 1+pc", "return pc+1+0",
}
local function synthDecoy(rng)
  local g1 = DECOY_NEVER[rng(#DECOY_NEVER)]
  local g2 = DECOY_NEVER[rng(#DECOY_NEVER)]
  local act = DECOY_ACT[rng(#DECOY_ACT)]
  local tail = DECOY_TAIL[rng(#DECOY_TAIL)]
  local shape = rng(5)
  if shape == 1 then
    return "if " .. g1 .. " then " .. act .. " end " .. tail
  elseif shape == 2 then
    return "if " .. g1 .. " then if " .. g2 .. " then " .. act ..
      " end end " .. tail
  elseif shape == 3 then
    return "local z=0 if " .. g1 .. " then z=1 end " ..
      "if z~=0 then " .. act .. " end " .. tail
  elseif shape == 4 then
    return "do local u=R[a] if " .. g1 .. " then " .. act .. " end end " ..
      tail
  end
  return "local u=b local v=c if u~=v and " .. g1 .. " then " .. act ..
    " end if u==v and " .. g2 .. " then " .. act .. " end " .. tail
end

-- Semantically neutral statement wrappers. Every handler body already ends in
-- a return, so wrapping only changes the nesting shape a dump shows: two builds
-- of one opcode differ in statement structure, not just in temp names, and no
-- body is a single flat line a signature scanner can normalise away.
local WRAP_SHAPES = {
  function(b) return b end,
  function(b) return "do " .. b .. " end" end,
  function(b) return "if pc>0 then " .. b .. " end" end,
  function(b) return "if pc~=0 then " .. b .. " end" end,
  function(b) return "do if pc>=1 then " .. b .. " end end" end,
  function(b) return "if pc==pc then " .. b .. " end" end,
  function(b) return "repeat " .. b .. " until true" end,
  function(b) return "if 1 then " .. b .. " end" end,
  function(b) return "do do " .. b .. " end end" end,
}
local function wrapBody(body, rng)
  return WRAP_SHAPES[rng(#WRAP_SHAPES)](body)
end

-- ------------------------------------------------------------------- helpers
local function makeRng(seed)
  local state = math.floor(tonumber(seed) or 0) % 4294967296
  if state < 0 then state = state + 4294967296 end
  return function(n)
    state = (state * 1664525 + 1013904223) % 4294967296
    if n <= 65536 then return math.floor(state / 65536) % n + 1 end
    return state % n + 1
  end
end

local function shuffle(list, rng)
  for i = #list, 2, -1 do
    local j = rng(i)
    list[i], list[j] = list[j], list[i]
  end
end

local function quote(s)
  local out = { '"' }
  for i = 1, #s do
    local b = s:byte(i)
    if b == 34 then out[#out + 1] = '\\"'
    elseif b == 92 then out[#out + 1] = "\\\\"
    elseif b >= 32 and b < 127 then out[#out + 1] = s:sub(i, i)
    else out[#out + 1] = string.format("\\%03d", b) end
  end
  out[#out + 1] = '"'
  return table.concat(out)
end

-- Raw UTF-8 literal: printable ASCII stays, complete multi-byte sequences are
-- emitted as their original glyphs, so the transported blob reads as symbol
-- salad in the shipped file. Quotes, backslashes and control bytes stay
-- escaped; only whole code points ever reach this function (chunk boundaries
-- are glyph-aligned), so no truncated sequence can break the browser pipeline.
local function quoteRaw(s)
  local out = { '"' }
  for i = 1, #s do
    local b = s:byte(i)
    if b == 34 then out[#out + 1] = '\\"'
    elseif b == 92 then out[#out + 1] = "\\\\"
    elseif b == 10 then out[#out + 1] = "\\n"
    elseif b == 13 then out[#out + 1] = "\\r"
    elseif b == 9 then out[#out + 1] = "\\t"
    elseif b >= 32 then out[#out + 1] = s:sub(i, i)
    else out[#out + 1] = string.format("\\%03d", b) end
  end
  out[#out + 1] = '"'
  return table.concat(out)
end

-- Transport chunks contain only palette symbols (single-byte printable ASCII)
-- plus `=` pads: never a quote, a backslash or a control byte. They can be
-- quoted by wrapping, which skips a per-byte scan of the whole ~250 KB salad.
local function quoteSymbols(s)
  return '"' .. s .. '"'
end

-- The transport alphabet is every printable 7-bit ASCII glyph except `"`, `\`
-- and `=`: 91 symbols, against base64's 64. Every symbol is one byte, so the
-- artifact is pure ASCII: no executor, hub, clipboard or loader can mangle a
-- multi-byte glyph on the way in, and the file survives any re-encoding a
-- host applies to pasted text. `"` and `\` are excluded so a chunk can be
-- quoted by wrapping, and `=` is kept out of the pool because it is the pad
-- marker.
local SINGLE_POOL = {}
do
  for b = 33, 126 do
    if b ~= 34 and b ~= 61 and b ~= 92 then
      SINGLE_POOL[#SINGLE_POOL + 1] = string.char(b)
    end
  end
end

-- Per-build transport alphabet: all 91 symbols drawn in seed order. The
-- mapping is shipped (the decoder needs it) but changes every build, so a
-- classifier or precomputed table keyed on a previous alphabet is useless.
local function symbolAlphabet(rng)
  local pick = {}
  for i = 1, #SINGLE_POOL do pick[i] = SINGLE_POOL[i] end
  local out = {}
  for i = #SINGLE_POOL, 2, -1 do
    local j = rng(i)
    pick[i], pick[j] = pick[j], pick[i]
  end
  for i = 1, #SINGLE_POOL do out[i] = pick[i] end
  return out
end

-- Transport encoding for the payload blob. Three bytes become four base-91
-- digits: the same 4/3 expansion as base64, but drawn from 91 glyphs, so the
-- stream is not decodable by any off-the-shelf alphabet and a four-symbol
-- group spans a wider value range. Chunks are built group by group: a
-- boundary may never land inside one, which a plain byte slice would do.
local function saladEncode(s, chars, maxBytes)
  -- Each chunk is decoded on its own, so a boundary may never land inside a
  -- 4-symbol group. Symbols are appended straight into the open chunk; a group
  -- is measured first and the chunk flushed before it when it would overflow,
  -- so no intermediate per-group string is ever built.
  local parts, cur, curLen = {}, {}, 0
  local function flush()
    if curLen > 0 then
      parts[#parts + 1] = table.concat(cur)
      cur = {}
      curLen = 0
    end
  end
  local function put(a, b, c, d)
    local len = #a + #b + #c
    if d then len = len + #d end
    if curLen + len > maxBytes and curLen > 0 then flush() end
    cur[#cur + 1] = a
    cur[#cur + 1] = b
    cur[#cur + 1] = c
    if d then cur[#cur + 1] = d end
    curLen = curLen + len
  end
  local n = #s
  local i = 1
  while i + 2 <= n do
    local a, b, c = s:byte(i, i + 2)
    local v = a * 65536 + b * 256 + c
    put(chars[math.floor(v / 753571) + 1],
      chars[math.floor(v / 8281) % 91 + 1],
      chars[math.floor(v / 91) % 91 + 1],
      chars[v % 91 + 1])
    i = i + 3
  end
  local rest = n - i + 1
  if rest == 1 then
    local v = s:byte(i)
    put(chars[math.floor(v / 91) + 1], chars[v % 91 + 1], "==")
  elseif rest == 2 then
    local a, b = s:byte(i, i + 1)
    local v = a * 256 + b
    put(chars[math.floor(v / 8281) + 1],
      chars[math.floor(v / 91) % 91 + 1],
      chars[v % 91 + 1], "=")
  end
  flush()
  return parts
end

local function serializeNumber(v)
  if v ~= v then return "(0/0)" end
  if v == math.huge then return "(1/0)" end
  if v == -math.huge then return "(-1/0)" end
  if v == 0 and 1 / v < 0 then return "-0.0" end
  local text = string.format("%.17g", v)
  if math.type and math.type(v) == "float" and
     not text:find("[%.eE]") then
    text = text .. ".0"
  end
  return text
end

local function serializeValue(v)
  local t = type(v)
  if t == "string" then return quote(v) end
  if t == "number" then return serializeNumber(v) end
  if t == "boolean" then return tostring(v) end
  return "nil"
end

local function encodeProtos(protos, opkeys, layouts, operandMasks, rng)
  local out = {}
  local count = 0
  for pi = 1, #protos do
    local P = protos[pi]
    local code = {}
    for i = 1, #P.code do
      local I = P.code[i]
      local keys = opkeys[I.op]
      if not keys then
        error("vmgen: unknown opcode '" .. tostring(I.op) .. "'", 0)
      end
      local key = keys[rng(#keys)]
      local layout, mask = layouts[key], operandMasks[key]
      -- All four operands, the jump/constant immediate included, are placed
      -- through the per-key permutation and sign/bias mask. A dumped word has
      -- no position that reliably means "this is the offset" any more.
      local word = { key, 0, 0, 0, 0 }
      local operands = { I.a or 0, I.b or 0, I.c or 0, I.d or 0 }
      for slot = 1, 4 do
        local sign, bias = mask.signs[slot], mask.biases[slot]
        if sign == 1 and bias == 0 then
          -- Identity slot (the immediate d): assign raw so a float subtype
          -- and negative zero survive untouched.
          word[layout[slot]] = operands[slot]
        else
          word[layout[slot]] = operands[slot] * sign + bias
        end
      end
      code[i] = word
      count = count + 1
    end
    out[pi] = {
      c = code,
      k = P.k or {},
      u = P.updesc or {},
      a = P.params or 0,
      v = P.vararg and true or false,
    }
  end
  return out, count
end

-- ------------------------------------------------------------------- stages
function VMGen.randomize(compiled, opts)
  opts = opts or {}
  if type(compiled) ~= "table" or type(compiled.protos) ~= "table" then
    error("vmgen: compiled program expected", 0)
  end

  local decoyCount = math.floor(tonumber(opts.decoys) or VMGen.DEFAULT_DECOYS)
  if decoyCount < 0 then decoyCount = 0 end
  if decoyCount > VMGen.MAX_DECOYS then decoyCount = VMGen.MAX_DECOYS end

  local seed = opts.seed
  if seed == nil then seed = VMGen.DEFAULT_SEED end

  local rng = makeRng(seed)
  local used = {}
  local function takeKey()
    local key
    repeat key = rng(VMGen.KEY_RANGE) until not used[key]
    used[key] = true
    return key
  end
  -- Every key gets its own ordering of the three register slots (2..4): a/b/c
  -- move between words, so a dumped alias of one opcode never shares a shape.
  -- The immediate d stays in slot 5: bytecode stores slots 2..4 as zigzag
  -- integers and slot 5 as a tagged field, so d cannot move without losing
  -- its float subtype. Its mask is sign-only (bias zero) because a bias on a
  -- float immediate would not subtract back exactly.
  local permutations = {
    { 2, 3, 4 }, { 2, 4, 3 }, { 3, 2, 4 },
    { 3, 4, 2 }, { 4, 2, 3 }, { 4, 3, 2 },
  }
  local opnum, opkeys, layouts, operandMasks, byKey = {}, {}, {}, {}, {}
  for i = 1, #Compiler.OPS do
    local name = Compiler.OPS[i]
    if not HANDLERS[name] then
      error("vmgen: missing handler for opcode '" .. name .. "'", 0)
    end
    shuffle(permutations, rng)
    local keys = {}
    for j = 1, VMGen.ENCODINGS_PER_OPCODE do
      local key = takeKey()
      local mask = { signs = {}, biases = {} }
      for slot = 1, 3 do
        mask.signs[slot] = rng(2) == 1 and 1 or -1
        mask.biases[slot] = rng(4095)
      end
      -- Slot 4 is the immediate d. It stays in slot 5 and its mask is the
      -- identity: a float immediate (including -0.0) must round-trip exactly,
      -- so no sign or bias may touch it here.
      mask.signs[4] = 1
      mask.biases[4] = 0
      -- Ten encodings draw from the six legal slot layouts round-robin after
      -- a fresh shuffle, so the immediate stays in slot 5 and every layout is
      -- represented before any repeats.
      local p = permutations[(j - 1) % #permutations + 1]
      keys[j] = key
      layouts[key] = { p[1], p[2], p[3], 5 }
      operandMasks[key] = mask
      byKey[key] = name
    end
    opnum[name], opkeys[name] = keys[1], keys
  end

  local decoys = {}
  for i = 1, decoyCount do decoys[i] = takeKey() end

  local protos, instructionCount = encodeProtos(compiled.protos, opkeys, layouts,
    operandMasks, rng)

  -- Layer 11 support: string constants that are only ever read as values
  -- (LOADK) are safe to deviate at runtime; constants used as global or field
  -- names are not, because a corrupted name turns into a nil lookup.
  local safeStrings, poolRanges = {}, {}
  for pi = 1, #protos do
    local P = protos[pi]
    local loaded, keyed = {}, {}
    local nk = #P.k
    for i = 1, #P.c do
      local I = P.c[i]
      local name = byKey[I[1]]
      if name == "GETGLOBAL" or name == "SETGLOBAL" or
             name == "GETFIELD" or name == "SETFIELD" or name == "SELF" then
        keyed[I[5]] = true
      end
    end
    -- Deny-list, not allow-list: every string that is never used as a
    -- global or field name is a trap candidate. The layer 6 pool
    -- ciphertexts live in these tables, so a tripped session decrypts
    -- garbage instead of handing over URLs and API names.
    --
    -- A serialized pool is special-cased: rotating its header bytes (key
    -- length, plaintext length, blob length) breaks the decoder, so the
    -- deviation rotates only its per-entry ciphertext blobs. `poolRanges`
    -- carries those byte ranges; the pool index itself is dropped from the
    -- whole-string list.
    --
    -- Two kinds of entry stay clear of the rotation. Field names must, or a
    -- tripped run calls a nil member. Canary entries must too: they are
    -- decoys whose plaintext checksum is verified at load, and a rotated blob
    -- sets the decoder's tamper flag, after which every decoded value --
    -- field names included -- is shifted by one byte. A pool is always
    -- handled as a pool, even if no range survives, so its header is never
    -- rotated as a whole string.
    local fieldKeys = compiled.fieldKeys or {}
    local canaryKeys = compiled.canaryKeys or {}
    local function note(idx, s)
      local entries = Strings.poolBlobs(s)
      if not entries then return false end
      local ranges = {}
      for i = 1, #entries do
        local e = entries[i]
        if e.length > 0 and not fieldKeys[i] and not canaryKeys[i] then
          ranges[#ranges + 1] = e.start
          ranges[#ranges + 1] = e.stop
        end
      end
      if #ranges > 0 then
        poolRanges[pi] = poolRanges[pi] or {}
        local list = poolRanges[pi]
        list[#list + 1] = { index = idx, ranges = ranges }
      end
      return true
    end
    for idx = 1, nk do
      if type(P.k[idx]) == "string" and not keyed[idx] then
        loaded[idx] = true
      end
    end
    local list = {}
    for idx in pairs(loaded) do
      if not keyed[idx] and type(P.k[idx]) == "string" then
        list[#list + 1] = idx
      end
    end
    table.sort(list)
    local keep = {}
    for i = 1, #list do
      local idx = list[i]
      if not note(idx, P.k[idx]) then keep[#keep + 1] = idx end
    end
    safeStrings[pi] = keep
  end

  -- Handler keys are op*keyMul+keyBias, so the numbers stored in the code
  -- array never match the dispatch indices a dumper can read.
  local keyMul = 2 * rng(96) + 1
  local keyBias = rng(1000) - 1
  return {
    seed = seed,
    decoyCount = decoyCount,
    keyMul = keyMul, keyBias = keyBias,
    opnum = opnum,
    opkeys = opkeys,
    layouts = layouts,
    operandMasks = operandMasks,
    decoys = decoys,
    protos = protos,
    safeStrings = safeStrings,
    poolRanges = poolRanges,
    instructions = instructionCount,
    sourceInstructions = #compiled.protos,
  }
end

local NAME_KEYS = {
  "H", "P", "E", "X", "F", "W", "SU", "PK", "MM", "SEL", "ERR",
  "BW", "BN", "SHL", "SHR",
  -- Layer 9 decoder names.
  "SB", "SC", "SS", "SJ", "FL", "XT", "X8", "M32", "FN", "D", "SX", "RK",
  "ST", "K0", "POS", "RD", "ZZ", "DV", "LD", "TR", "KB", "O", "KS", "B", "HD",
  "MA", "MB", "UM", "K1", "DM",
  -- Layer 11 anti-debug names (ADH is the late-hook latch advanced by the
  -- integrity tick).
  "ADT", "ADB", "ADX", "ADS", "ADQ", "ADH",
  -- Layer 12 integrity names (IZ is the consolidated check state table).
  "IF", "IC", "IE", "IG", "II", "IP", "UB", "IT", "IZ",
  -- Header fields, appended last so earlier name slots stay stable.
  "CK", "PL", "KT",
  -- Per-build dispatch key transform.
  "OM", "OB",
  -- Layer 11 runtime-built library/field names.
  "ADG", "ADR", "AGH", "AGI", "AGW", "AGL", "AGF", "AGD",
  -- Layer 9 ChaCha20 decoder names.
  "XC", "XZ", "QT", "CB", "CW", "XB", "NB",
  -- SipHash round/entry points and the integrity bulk fallback.
  "SR", "SP", "IB",
  -- Layer 11 anti-dump loader names.
  "ADL", "ALS",
  -- Layer 11 executor-host flag (ambiguous probes weigh 1 there), the
  -- ciphertext-blob range table used by the deviation and the restore hook
  -- the entry uses when a deviated run fails structurally.
  "ADE", "ADW", "ADRST",
  -- Layer 11 debug-library integrity probes (upvalue + registry identity).
  "ADU", "AGR", "ADLD",
  -- Hardcoded globals captured once at load. Every runtime helper reads the
  -- local copy, so swapping a library field after the chunk starts changes
  -- nothing inside the protected runtime. The function handles are copied by
  -- value too, not just the library tables, so a harness that swaps a field
  -- (e.g. `string.byte`) after load still cannot redirect integrity/deviation.
  "G1", "G2", "G3", "G4", "G9", "B1", "C1", "U1", "C2",
  -- Lazy constant pools (per-prototype sealed sections), blob transport.
  "G5", "KD", "BI", "BA", "B5", "B6", "KN", "LX",
  -- VM v2: per-build handler parameters, frame locals and proto field names.
  -- Every emitted handler and the dispatch loop body read these, so no two
  -- builds share a readable signature or a stable `S.top` / `p.c` anchor.
  "VI", "VR", "VK", "VU", "VS", "VPC", "VPI", "VPW", "VCW", "VNPC", "VZ",
  "VA",
  "A", "B", "C", "D",
  "STOP", "SRET", "SPROTO", "SARGS", "SAN", "PAA", "PVV", "PCC", "PKK", "PUU",
  -- Handler-table backup, the per-dispatch handler index and the handler value
  -- it resolves to. Every dispatch is compared against the private copy, so a
  -- swapped handler is replaced by the clean one before the next call.
  "HB", "VHI", "VHF", "G6",
  -- Environment chaff table (reads that only exist to blur an env log) and the
  -- post-load primitive snapshot table the integrity tick re-checks.
  "CH", "IS",
}

-- Environment chaff: a sandbox or devirt harness that logs global reads cannot
-- tell these apart from the few globals the runtime actually depends on, so
-- pruning the log down to "the reads that matter" stops being mechanical.
local CHAFF_GLOBALS = {
  "game", "workspace", "script", "Instance", "Vector3", "CFrame", "task",
  "tick", "wait", "spawn", "print", "warn", "require", "Players",
  "RunService", "UserInputService", "ReplicatedStorage", "HttpService",
  "CollectionService", "Drawing", "getgenv", "getrenv", "getreg",
  "hookfunction", "hookmetamethod", "getrawmetatable", "setreadonly",
  "islclosure", "getloadedmodules", "getconnections", "checkcaller",
  "newcclosure", "clonefunction", "secure_call", "request", "http_request",
  "loadstring", "load", "getfenv", "setfenv", "getmetatable", "rawget",
  "rawset", "xpcall", "tostring", "tonumber", "next", "unpack", "io",
  "select", "string", "table", "debug", "coroutine", "os", "math", "utf8",
  "bit32",
}
local CHAFF_FIELDS = {
  { "debug", "gethook" }, { "debug", "getinfo" }, { "debug", "getupvalue" },
  { "debug", "sethook" }, { "debug", "setupvalue" }, { "debug", "getregistry" },
  { "string", "dump" }, { "string", "byte" }, { "string", "sub" },
  { "string", "find" }, { "table", "concat" }, { "table", "unpack" },
  { "os", "clock" }, { "coroutine", "wrap" }, { "math", "random" },
  { "utf8", "char" }, { "io", "open" }, { "string", "rep" },
}

-- rng() values may carry the float subtype (Fengari math.floor keeps it) and
-- `%x` rejects integral floats, so digits are picked by hand.
local HEXDIGITS = {
  "0", "1", "2", "3", "4", "5", "6", "7",
  "8", "9", "a", "b", "c", "d", "e", "f",
}

local function hex4(n)
  n = math.floor(tonumber(n) or 0) % 65536
  local out = {}
  for i = 4, 1, -1 do
    local digit = n % 16
    out[i] = HEXDIGITS[digit + 1]
    n = (n - digit) / 16
  end
  return table.concat(out)
end

-- Decoder error text is assembled at runtime from byte codes, so the stage
-- names ("checksum", "bad key", "block checksum") never appear as words.
local function codes(text)
  local out = {}
  for i = 1, #text do out[i] = string.byte(text, i) end
  return table.concat(out, ",")
end

local LOWER = "abcdefghijklmnopqrstuvwxyz"
local ALNUM = "abcdefghijklmnopqrstuvwxyz0123456789"
local ALNUM_UP = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
local NAME_PREFIX = { "l_", "v_", "q_", "x_", "__" }

local function pick(rng, charset, count)
  local out = {}
  for i = 1, count do
    local k = rng(#charset)
    out[i] = charset:sub(k, k)
  end
  return table.concat(out)
end

-- Runtime identifiers are drawn from five shape families with the same seed
-- RNG. A file that always spells `_0x` + eight hex digits is trivial to
-- fingerprint (and was the visible tell a deobf bot used to pick its target
-- profile), so each build now mixes styles and lengths instead.
local function styledName(rng)
  local style = rng(5)
  if style == 1 then
    return "_0x" .. hex4(rng(65536) - 1) .. hex4(rng(65536) - 1)
  elseif style == 2 then
    return "_" .. pick(rng, ALNUM, 9 + rng(8))
  elseif style == 3 then
    local first = rng(#LOWER)
    return LOWER:sub(first, first) .. pick(rng, ALNUM_UP, 10 + rng(8))
  elseif style == 4 then
    return "__" .. pick(rng, "0123456789abcdef", 8 + rng(6))
  end
  local p = rng(#NAME_PREFIX)
  return NAME_PREFIX[p] .. pick(rng, ALNUM, 8 + rng(8))
end

local function makeNames(seed)
  local rng = makeRng(seed + 0x51ED)
  local names, used = {}, {}
  for i = 1, #NAME_KEYS do
    local name
    repeat
      name = styledName(rng)
    until not used[name]
    used[name] = true
    names[NAME_KEYS[i]] = name
  end
  -- Hot-path names (six handler parameters, four decoded operands, the five
  -- frame fields and the five prototype fields) are short: they repeat 640
  -- times in the handler table, so long styled names would bloat the file
  -- without adding entropy. They are still drawn per build, never keywords
  -- (the leading underscore makes that impossible) and never collide with a
  -- field or library identifier used by a handler body.
  local shortKeys = {
    "VI", "VR", "VK", "VU", "VS", "VPC",
    "A", "B", "C", "D",
    "STOP", "SRET", "SPROTO", "SARGS", "SAN",
    "PAA", "PVV", "PCC", "PKK", "PUU",
  }
  for i = 1, #shortKeys do
    local key = shortKeys[i]
    local name
    repeat
      name = "_" .. pick(rng, LOWER, 2 + rng(2))
    until not used[name]
    used[name] = true
    names[key] = name
  end
  return names
end

local function substitute(code, names)
  return (code:gsub("%$([A-Z]+)", function(key)
    return names[key] or key
  end))
end

-- Handler bodies are written against a fixed vocabulary: a,b,c,d (decoded
-- operands), pc, the six dispatch arguments and a handful of scratch locals.
-- Every build renames all of them, so two builds of the same source share no
-- readable body skeleton at all. Field accesses (`S.top`, `p.v`, `Q.u`) go
-- through a second map keyed on the identifier after a dot, and string
-- literals are copied verbatim.
local VAR_TOKENS = {
  "a", "b", "c", "d", "pc", "R", "K", "U", "S", "I",
  "j", "u", "v", "w", "z", "t", "k", "f", "Q", "V", "e", "q", "G", "st", "lm",
}

local function makeBodyMaps(names, seed)
  local rng = makeRng((seed or 0) + 0x2B7D)
  local used = {}
  for _, value in pairs(names) do used[value] = true end
  local var = {}
  for i = 1, #VAR_TOKENS do
    local name
    repeat name = "_" .. pick(rng, LOWER, 2 + rng(2)) until not used[name]
    used[name] = true
    var[VAR_TOKENS[i]] = name
  end
  -- The dispatch arguments and decoded operands are shared with the emitted
  -- loop and the tests, so they come from the name table instead.
  var.a, var.b, var.c, var.d = names.A, names.B, names.C, names.D
  var.pc, var.R, var.K, var.U, var.S, var.I =
    names.VPC, names.VR, names.VK, names.VU, names.VS, names.VI
  local field = {
    top = names.STOP, ret = names.SRET, p = names.SPROTO,
    ar = names.SARGS, an = names.SAN,
    a = names.PAA, v = names.PVV, c = names.PCC, k = names.PKK, u = names.PUU,
  }
  return var, field
end

local function renameBody(code, var, field)
  local out, i, n = {}, 1, #code
  while i <= n do
    local c = code:sub(i, i)
    if c == '"' or c == "'" then
      local s = i
      local q = c
      i = i + 1
      while i <= n do
        local d = code:sub(i, i)
        if d == "\\" then i = i + 2
        elseif d == q then i = i + 1 break
        else i = i + 1 end
      end
      out[#out + 1] = code:sub(s, i - 1)
    elseif c:match("[%a_]") then
      local s = i
      repeat i = i + 1 until i > n or not code:sub(i, i):match("[%w_]")
      local word = code:sub(s, i - 1)
      local prev = s > 1 and code:sub(s - 1, s - 1) or ""
      local mapped
      -- A single dot means field access; `..` is concatenation and the token
      -- after it is a normal expression, not a field name.
      if prev == "." and not (s > 2 and code:sub(s - 2, s - 2) == ".") then
        mapped = field[word]
      else
        mapped = var[word]
      end
      out[#out + 1] = mapped or word
    else
      out[#out + 1] = c
      i = i + 1
    end
  end
  return table.concat(out)
end

-- Emit pre-split (symbol-complete) chunks as a table constructor. A `..` chain
-- is parsed as a right-nested expression and Lua refuses chunks past ~200
-- syntax levels, which large payloads would hit; a flat constructor joined at
-- runtime by table.concat stays parseable at any size.
local function chunkParts(add, name, parts, join, quote)
  local quotePart = quote or quoteRaw
  if #parts == 1 then
    add("local " .. name .. "=" .. quotePart(parts[1]))
    return
  end
  local tbl = name .. "t"
  add("local " .. tbl .. "={")
  for i = 1, #parts do
    add(quotePart(parts[i]) .. (i < #parts and "," or "}"))
  end
  add("local " .. name .. "=" .. join .. "(" .. tbl .. ")")
end

-- SipHash round as emitted source: the 64-bit state is four (hi, lo) 32-bit
-- word pairs in a flat table, so no step needs a 64-bit integer and the code
-- behaves the same on 5.1..5.4, Luau and Fengari.
local function sipRoundSource(xz)
  local M = "4294967296"
  local out = {
    "local a,b,c,d,e,f,g,h=v[1],v[2],v[3],v[4],v[5],v[6],v[7],v[8]",
    "local lo,hi,cr,nh,nl",
  }
  local function add(xh, xl, yh, yl)
    out[#out + 1] = "lo=" .. xl .. "+" .. yl .. " cr=0 if lo>=" .. M ..
      " then lo=lo-" .. M .. " cr=1 end"
    out[#out + 1] = "hi=" .. xh .. "+" .. yh .. "+cr if hi>=" .. M ..
      " then hi=hi-" .. M .. " end"
    out[#out + 1] = xh .. "," .. xl .. "=hi,lo"
  end
  local function rot(xh, xl, mul, div)
    out[#out + 1] = "nh=(" .. xh .. "*" .. mul .. ")%" .. M .. "+(" .. xl ..
      "-" .. xl .. "%" .. div .. ")/" .. div
    out[#out + 1] = "nl=(" .. xl .. "*" .. mul .. ")%" .. M .. "+(" .. xh ..
      "-" .. xh .. "%" .. div .. ")/" .. div
  end
  local function mix(xh, xl, yh, yl)
    out[#out + 1] = xh .. "," .. xl .. "=" .. xz .. "(" .. xh .. "," .. yh ..
      ")," .. xz .. "(" .. xl .. "," .. yl .. ")"
  end
  add("a", "b", "c", "d")
  rot("c", "d", 8192, 524288)
  out[#out + 1] = "c,d=nh,nl"
  mix("c", "d", "a", "b")
  out[#out + 1] = "a,b=b,a"
  add("e", "f", "g", "h")
  rot("g", "h", 65536, 65536)
  out[#out + 1] = "g,h=nh,nl"
  mix("g", "h", "e", "f")
  add("a", "b", "g", "h")
  rot("g", "h", 2097152, 2048)
  out[#out + 1] = "g,h=nh,nl"
  mix("g", "h", "a", "b")
  add("e", "f", "c", "d")
  rot("c", "d", 131072, 32768)
  out[#out + 1] = "c,d=nh,nl"
  mix("c", "d", "e", "f")
  out[#out + 1] = "e,f=f,e"
  out[#out + 1] = "v[1],v[2],v[3],v[4],v[5],v[6],v[7],v[8]=a,b,c,d,e,f,g,h"
  return table.concat(out, " ")
end

-- 16-bit halves keep the eight SipHash IV words out of the file as plain
-- 32-bit literals, the same way the ChaCha sigma constants are emitted.
local function sipIVSource()
  local iv = { 0x736f6d65, 0x70736575, 0x646f7261, 0x6e646f6d,
    0x6c796765, 0x6e657261, 0x74656462, 0x79746573 }
  local out = {}
  for i = 1, #iv do
    out[i] = math.floor(iv[i] / 65536) * 65536.0 + iv[i] % 65536
  end
  return out
end

-- Layer 9: emit the decoder for a packed payload instead of a prototype table
-- literal. Mirrors src/bytecode.lua helper for helper.
local function emitPacked(add, n, payload, rng, ig)
  local SB, SC, SS, SJ, FL = n.SB, n.SC, n.SS, n.SJ, n.FL
  local XT, X8, M32, FN = n.XT, n.X8, n.M32, n.FN
  local D, K0 = n.D, n.K0
  local POS, RD, ZZ, DV = n.POS, n.RD, n.ZZ, n.DV
  local LD, TR = n.LD, n.TR
  local KB, O, B, HD = n.KB, n.O, n.B, n.HD
  local XC, XZ, QT, CB, CW = n.XC, n.XZ, n.QT, n.CB, n.CW
  local XB, NB = n.XB, n.NB
  local K1 = n.K1
  local DM = n.DM
  local CK, PL, KT = n.CK, n.PL, n.KT
  local RA, KD = n.G5, n.KD
  local BI, BA, B5, B6 = n.BI, n.BA, n.B5, n.B6
  -- Prototype field names are build-local too (see VMGen.emit), so the loader
  -- and the handler table agree on `a/v/c/k/u` without ever spelling them.
  local FA, FV, FC, FK, FU = n.PAA, n.PVV, n.PCC, n.PKK, n.PUU
  -- The prototype field names are per-build identifiers; a table constructor
  -- needs them as string keys, and a field read uses the dot form.
  local function fk(s) return "[\"" .. s .. "\"]" end

  -- String primitives are reached through a per-build random literal; byte/sub
  -- method names are computed from char codes so no readable .byte/.sub token or
  -- constant "\0" anchor survives in the shipped decoder.
  local sl = '("\\' .. string.format("%03d", rng(255)) .. '")'
  add("local " .. SC .. "=" .. sl .. ".char")
  add("local " .. SB .. "=" .. sl .. "[" .. SC .. "(98,121,116,101)]")
  add("local " .. SS .. "=" .. sl .. "[" .. SC .. "(115,117,98)]")
  -- Table primitives come from the env table captured above, not from a fresh
  -- global lookup, so a host that wraps or shadows the `table` global after
  -- load cannot break the decoder. The field names are char-coded like the
  -- string ones so no `.concat` / `.remove` token survives either. A nil table
  -- library is fatal anyway: the decoder cannot exist without it.
  add("local " .. SJ .. "=" .. n.G2 .. "[" .. SC .. "(99,111,110,99,97,116)]")
  add("local " .. TR .. "=" .. n.G2 .. "[" .. SC .. "(114,101,109,111,118,101)]")
  add("local " .. FL .. "=" .. n.MM .. ".floor")

  add("local " .. XT .. "={}")
  add("for a=0,15 do for b=0,15 do local z,pw,x,y=0,1,a,b " ..
    "for q=1,4 do local xa=x%2 local yb=y%2 if xa~=yb then z=z+pw end " ..
    "x=(x-xa)/2 y=(y-yb)/2 pw=pw*2 end " .. XT .. "[a*16+b]=z end end")
  -- Native byte XOR: `bit32` exists on Luau (every Roblox executor), so the
  -- payload body and the self-modifying block chain call it directly instead
  -- of walking a table per byte. The nibble table stays as the fallback for
  -- hosts without bit ops (5.1, LuaJIT). Library names stay char-coded.
  add("local " .. X8 .. "," .. XB)
  add("local " .. NB .. "=" .. n.E .. "[" .. SC .. "(98,105,116,51,50)]")
  add("local bx=" .. NB .. " and " .. NB .. "[" .. SC .. "(98,120,111,114)]")
  add("if " .. n.G4 .. "(bx)==\"function\" then " .. NB .. "=bx else " ..
    NB .. "=nil end")
  add("local function " .. M32 .. "(a,b) local a0=a%65536 " ..
    "local a1=(a-a0)/65536 local b0=b%65536 local b1=(b-b0)/65536 " ..
    "return ((a0+0.0)*b0+((a0*b1+a1*b0)%65536)*65536)%4294967296 end")
  add("local function " .. FN .. "(s) local h=2166136261 " ..
    "for i=1,#s do local b=" .. SB .. "(s,i) h=" .. M32 .. "(h-h%256+" ..
    X8 .. "(h%256,b),16777619) end return h end")

  -- Byte XOR table and 32-bit XOR: ChaCha, SipHash and the block keystream all
  -- need them before the payload is touched. With native bit ops the table is
  -- skipped entirely; X8/XB/XZ all point at `bxor`.
  add("local " .. XC .. "={}")
  add("if not " .. NB .. " then for a=0,255 do local h=a-a%16 local l=(a%16)*16 " ..
    "local bs=a*256 for b=0,255 do " .. XC .. "[bs+b]=" .. XT .. "[h+" ..
    FL .. "((b-b%16)/16)]*16+" .. XT .. "[l+b%16] end end end")
  add("if " .. NB .. " then " .. XB .. "=function(a,b) return " ..
    NB .. "(a,b) end else " .. XB .. "=function(a,b) return " .. XC ..
    "[a*256+b] end end")
  add(X8 .. "=" .. XB)
  add("local " .. XZ)
  add("if " .. NB .. " then " .. XZ ..
    "=function(a,b) return " .. NB .. "(a,b) end else " .. XZ ..
    "=function(a,b) local a0=a%256 local b0=b%256 " ..
    "local r=" .. XC .. "[a0*256+b0] a=(a-a0)/256 b=(b-b0)/256 " ..
    "a0=a%256 b0=b%256 r=r+" .. XC .. "[a0*256+b0]*256.0 " ..
    "a=(a-a0)/256 b=(b-b0)/256 a0=a%256 b0=b%256 r=r+" ..
    XC .. "[a0*256+b0]*65536.0 a=(a-a0)/256 b=(b-b0)/256 " ..
    "return r+" .. XC .. "[a*256+b]*16777216.0 end end")

  -- SipHash-2-4 over the 32-bit-pair state. Only short keyed material goes
  -- through it: the header key tag, the session-key tag and the integrity
  -- canary. Bulk body/block checksums stay on the cheaper FN.
  local SR, SP = n.SR, n.SP
  add("local function " .. SR .. "(v) " .. sipRoundSource(XZ) .. " end")
  local iv = sipIVSource()
  add("local function " .. SP .. "(s,p,q) local a=p%4294967296 " ..
    "local b=(" .. M32 .. "(a,2246822507)+3266489909)%4294967296 " ..
    "local c=q%4294967296 " ..
    "local d=(" .. M32 .. "(c,2507323147)+1515870810)%4294967296 " ..
    "local v={" .. XZ .. "(a," .. iv[1] .. ")," .. XZ .. "(b," .. iv[2] ..
    ")," .. XZ .. "(c," .. iv[3] .. ")," .. XZ .. "(d," .. iv[4] .. ")," ..
    XZ .. "(a," .. iv[5] .. ")," .. XZ .. "(b," .. iv[6] .. ")," ..
    XZ .. "(c," .. iv[7] .. ")," .. XZ .. "(d," .. iv[8] .. ")}")
  add("local n=#s local last=n-n%8 local i=1")
  add("while i<=last do local b0,b1,b2,b3=" .. SB .. "(s,i,i+3) " ..
    "local c0,c1,c2,c3=" .. SB .. "(s,i+4,i+7) " ..
    "local ml=b0+b1*256+b2*65536+b3*16777216.0 " ..
    "local mh=c0+c1*256+c2*65536+c3*16777216.0 " ..
    "v[7],v[8]=" .. XZ .. "(v[7],mh)," .. XZ .. "(v[8],ml) " ..
    SR .. "(v) " .. SR .. "(v) " ..
    "v[1],v[2]=" .. XZ .. "(v[1],mh)," .. XZ .. "(v[2],ml) i=i+8 end")
  add("local ml=0 local mh=(n%256)*16777216.0")
  add("if n%8>0 then local p0=last+1 local b0,b1,b2,b3=" .. SB ..
    "(s,p0,p0+3) local c0,c1,c2=" .. SB .. "(s,p0+4,p0+6) " ..
    "ml=b0+(b1 or 0)*256+(b2 or 0)*65536+(b3 or 0)*16777216.0 " ..
    "mh=mh+(c0 or 0)+(c1 or 0)*256+(c2 or 0)*65536 end")
  add("v[7],v[8]=" .. XZ .. "(v[7],mh)," .. XZ .. "(v[8],ml) " ..
    SR .. "(v) " .. SR .. "(v) " ..
    "v[1],v[2]=" .. XZ .. "(v[1],mh)," .. XZ .. "(v[2],ml)")
  add("v[6]=" .. XZ .. "(v[6],255) " .. SR .. "(v) " .. SR .. "(v) " ..
    SR .. "(v) " .. SR .. "(v)")
  add("return " .. XZ .. "(" .. XZ .. "(v[1],v[2])," .. XZ .. "(" .. XZ ..
    "(v[3],v[4])," .. XZ .. "(" .. XZ .. "(v[5],v[6])," .. XZ ..
    "(v[7],v[8])))) end")

  if ig then
    local lines = Integrity.prologue(n, ig, SP)
    for i = 1, #lines do add(lines[i]) end
  end

  -- Key material: the literal key never appears in the file.
  local p1 = rng(67108864) - 1
  if p1 < 1 then p1 = 1 end
  local p2 = rng(67108864) - 1
  if p2 < 1 then p2 = 1 end
  local key = math.floor(tonumber(payload.key) or 0) % 4294967296
  local p3 = (key - p1 * p2) % 4294967296
  if p3 < 0 then p3 = p3 + 4294967296 end
  add("local " .. K0 .. "=(" .. p1 .. "*" .. p2 .. "+" .. p3 ..
    ")%4294967296")

  -- The blob is carried as a per-build symbol salad: all 91 printable ASCII
  -- symbols, ordered by the build seed, four base-91 digits per three payload
  -- bytes. The artifact stays 7-bit clean end to end while sharing no
  -- alphabet or digit grouping with base64. The decoder builds its map from
  -- the shipped alphabet; `=` is not a symbol, so a pad reads as nil and the
  -- group's byte count follows from which of the last two slots are nil.
  local chars = symbolAlphabet(rng)
  add("local " .. BA .. "={")
  for i = 1, #chars do
    add(quoteRaw(chars[i]) .. (i < #chars and "," or "}"))
  end
  add("local " .. BI .. "={} for i=1,#" .. BA .. " do " .. BI ..
    "[" .. BA .. "[i]]=i-1 end " .. BA .. "=nil")
  add("local " .. B6 .. "=function(s) local o={} local p=1 local n=#s " ..
    "while p<=n do " ..
    "local a=" .. BI .. "[" .. SS .. "(s,p,p)] local b=" .. BI ..
    "[" .. SS .. "(s,p+1,p+1)] local c=" .. BI .. "[" .. SS ..
    "(s,p+2,p+2)] local d=" .. BI .. "[" .. SS .. "(s,p+3,p+3)] p=p+4 " ..
    "if a then if c==nil then local v=a*91+b o[#o+1]=" .. SC ..
    "(v%256) elseif d==nil then local v=a*8281+b*91+c o[#o+1]=" .. SC ..
    "(" .. FL .. "(v/256)%256,v%256) " ..
    "else local v=a*753571+b*8281+c*91+d o[#o+1]=" .. SC .. "(" .. FL ..
    "(v/65536)%256," .. FL .. "(v/256)%256,v%256) end end end " ..
    "return " .. SJ .. "(o) end")
  chunkParts(add, B5, saladEncode(payload.blob, chars, 8192), SJ, quoteSymbols)
  add("local " .. D .. "=" .. B6 .. "(" .. B5 .. ") " .. B5 .. "=nil")
  if ig then add(Integrity.blobCheck(n, ig, payload.blob)) end

  add("if #" .. D .. "<16 then " .. n.ERR ..
    "(" .. DM .. "(" .. codes("bytecode: truncated payload") .. ")) end")
  add("local " .. HD .. "=" .. SS .. "(" .. D .. ",1,16)")
  add("local b1,b2,b3,b4=" .. SB .. "(" .. HD .. ",1,4)")
  add("local b5,b6,b7,b8=" .. SB .. "(" .. HD .. ",5,8)")
  add("local b9,b10,b11,b12=" .. SB .. "(" .. HD .. ",9,12)")
  -- Header fields are built in the float domain (`*256.0`): a byte sum stays
  -- an integer on 5.3+, and Fengari compares mixed int/float values above
  -- 2^31 incorrectly, which would reject a valid payload.
  add("local " .. CK .. "=b1+b2*256.0+b3*65536.0+b4*16777216.0")
  add("local " .. PL .. "=b5+b6*256.0+b7*65536.0+b8*16777216.0")
  add("local " .. KT .. "=b9+b10*256.0+b11*65536.0+b12*16777216.0")
  add("local m0,m1=" .. KT .. "/16777216%256," .. KT .. "%256")
  add("local " .. B .. "=" .. SS .. "(" .. D .. ",17)")
  add("if " .. FN .. "(" .. B .. ")~=" .. CK .. " then " .. n.ERR ..
    "(" .. DM .. "(" .. codes("bytecode: checksum mismatch") .. ")) end")
  add("local " .. KB .. "=" .. SC .. "(" .. K0 .. "%256," .. FL ..
    "(" .. K0 .. "/256)%256," .. FL .. "(" .. K0 .. "/65536)%256," .. FL ..
    "(" .. K0 .. "/16777216)%256)")
  add("if " .. n.SP .. "(" .. KB .. "," .. K0 .. ",(" .. M32 .. "(" .. K0 ..
    ",2654435761)+1013904223)%4294967296)~=" .. KT .. " then " .. n.ERR ..
    "(" .. DM .. "(" .. codes("bytecode: bad key") .. ")) end")
  add("local m2=" .. FL .. "(" .. KT .. "/256)%256 local m3=" .. FL ..
    "(" .. KT .. "/65536)%256")
  add("if " .. FL .. "(m0)~=" .. SB .. "(" .. HD .. ",13) or m1~=" ..
    SB .. "(" .. HD .. ",14) or " .. SB .. "(" .. HD .. ",15)~=m2 or " ..
    SB .. "(" .. HD .. ",16)~=m3 then " .. n.ERR ..
    "(" .. DM .. "(" .. codes("bytecode: unsupported format") .. ")) end")

  add("local n=#" .. B)
  -- Session key: the embedded key only authenticates the header; the cipher
  -- key is derived at runtime from it and the payload length.
  add("local " .. K1 .. "=(" .. K0 ..
    "+(n%65536)*2654435769+1515870810)%4294967296")
  -- ChaCha20 (RFC 8439) counter mode, arithmetic only: no bit operators and no
  -- 64-bit values, so the same bytes decrypt on 5.1..5.4 and Luau.
  add("local function " .. QT .. "(s,i,j,k,l) local x,y,z,w=s[i],s[j],s[k],s[l] " ..
    "x=x+y if x>=4294967296 then x=x-4294967296 end " ..
    "w=" .. XZ .. "(w,x) w=(w*65536)%4294967296+(w-w%65536)/65536 " ..
    "z=z+w if z>=4294967296 then z=z-4294967296 end " ..
    "y=" .. XZ .. "(y,z) y=(y*4096)%4294967296+(y-y%1048576)/1048576 " ..
    "x=x+y if x>=4294967296 then x=x-4294967296 end " ..
    "w=" .. XZ .. "(w,x) w=(w*256)%4294967296+(w-w%16777216)/16777216 " ..
    "z=z+w if z>=4294967296 then z=z-4294967296 end " ..
    "y=" .. XZ .. "(y,z) y=(y*128)%4294967296+(y-y%33554432)/33554432 " ..
    "s[i],s[j],s[k],s[l]=x,y,z,w end")
  add("local function " .. CB .. "(st) local w={} for i=1,16 do w[i]=st[i] end " ..
    "for r=1,10 do " ..
    QT .. "(w,1,5,9,13) " .. QT .. "(w,2,6,10,14) " ..
    QT .. "(w,3,7,11,15) " .. QT .. "(w,4,8,12,16) " ..
    QT .. "(w,1,6,11,16) " .. QT .. "(w,2,7,12,13) " ..
    QT .. "(w,3,8,9,14) " .. QT .. "(w,4,5,10,15) end " ..
    "for i=1,16 do local v=w[i]+st[i] if v>=4294967296 then " ..
    "v=v-4294967296 end w[i]=v end return w end")
  -- Key words: 8 words expanded from the session key by the LCG; the three
  -- nonce words bind the keystream to the session-key tag, true length and
  -- padded length.
  add("local kt=" .. n.SP .. "(" .. SC .. "(" .. K1 .. "%256," .. FL ..
    "(" .. K1 .. "/256)%256," .. FL .. "(" .. K1 .. "/65536)%256," .. FL ..
    "(" .. K1 .. "/16777216)%256)," .. K1 .. ",(" .. M32 .. "(" .. K1 ..
    ",2654435761)+1013904223)%4294967296) local pn=" .. FL .. "(" .. PL .. ")")
  -- Constant words are emitted as 16-bit halves so no recognisable 32-bit
  -- literal appears in the file.
  add("local " .. CW .. "={24944*65536.0+30821,13088*65536.0+25710," ..
    "31074*65536.0+11570,27424*65536.0+25972} " ..
    "local s=(" .. K1 .. "+1515870810)%4294967296")
  add("for i=1,8 do s=(s*1664525+1013904223)%4294967296 " ..
    CW .. "[4+i]=s end")
  add(CW .. "[13]=0 " .. CW .. "[14]=(kt+" .. M32 .. "(pn,2654435761))%4294967296 " ..
    CW .. "[15]=(" .. M32 .. "(kt,2246822519)+n)%4294967296 " ..
    CW .. "[16]=(pn+" .. M32 .. "(n,3266489917))%4294967296")
  add("local " .. O .. "={} local blk=0 local j=1")
  add("while j<=n do")
  add(CW .. "[13]=blk local w=" .. CB .. "(" .. CW .. ")")
  add("for i=1,16 do local q=w[i] local q0=q%256 " ..
    "local q1=(q-q0)/256%256 local q2=(q-q0-q1*256)/65536%256 " ..
    "local q3=(q-q0-q1*256-q2*65536)/16777216 " ..
    "local b0,b1,b2,b3=" .. SB .. "(" .. B .. ",j,j+3) " ..
    O .. "[#" .. O .. "+1]=" .. SC .. "(" .. XB .. "(b0,q0)," ..
    XB .. "(b1,q1)," .. XB .. "(b2,q2)," .. XB .. "(b3,q3)) " ..
    "j=j+4 end")
  add("blk=blk+1")
  add("end")
  add(O .. "=" .. SJ .. "(" .. O .. ") if #" .. O .. ">" .. PL .. " then " .. O ..
    "=" .. SS .. "(" .. O .. ",1," .. PL .. ") end")

  add("local pos=1")
  add("local " .. RD .. "=function(s,p) local v=0 local m=1 while true do " ..
    "local b=" .. SB .. "(s,p) p=p+1 v=v+(b%128)*m if b<128 then " ..
    "return v,p end m=m*128 end end")
  -- floor keeps the integer subtype on 5.3/5.4 (plain / yields a float and
  -- changes tostring output for integer operands).
  add("local function " .. ZZ .. "(v) if v%2==1 then return -"
    .. n.MM .. ".floor((v+1)/2) else return " .. n.MM ..
    ".floor(v/2) end end")
  -- Operand d is tagged: 0 = integer varint, 3/5/6/7 = float immediate.
  add("local function " .. DV .. "(s,p) local t=" .. SB .. "(s,p) p=p+1")
  add("if t==0 then local v; v,p=" .. RD .. "(s,p) return " ..
    ZZ .. "(v),p end")
  add("if t==3 then local ln; ln,p=" .. RD .. "(s,p) local x=" .. SS ..
    "(s,p,p+ln-1) p=p+ln return tonumber(x),p end")
  add("if t==5 then return " .. n.MM .. ".huge,p end")
  add("if t==6 then return -" .. n.MM .. ".huge,p end")
  add("if t==7 then return 0/0,p end")
  add(n.ERR .. "(" .. DM .. "(" .. codes("bytecode: field tag") .. ")) end")
  -- Layer 10 block loader: decodes the block that holds pc into the live map,
  -- evicting the oldest decoded block and re-encrypting it in place first.
  add("local function " .. LD .. "(p) return function(pc)")
  add("local B=p.g local bi=" .. FL .. "((pc-1)/B)+1")
  add("local nd=B local ls=p.t-(bi-1)*B if ls<nd then nd=ls end")
  add("while p.n+nd>p.m and #p.q>0 do")
  add("local od=" .. TR .. "(p.q,1)")
  add("local cnt=B local lt=p.t-(od-1)*B if lt<cnt then cnt=lt end")
  add("local rw=p.w[od]")
  add("p.s=(p.s*1664525+1013904223)%4294967296")
  add("local sv=p.s")
  add("local st=(p.k0+p.i*2654435761+od*2246822519+(sv%65536)+" ..
    FL .. "(sv/65536)*40961+p.h[od])%4294967296")
  add("local o={" .. SC .. "(sv%256," .. FL .. "(sv/256)%256," .. FL ..
    "(sv/65536)%256," .. FL .. "(sv/16777216)%256)}")
  add("for z=1,#rw do st=(st*1664525+1013904223)%4294967296 " ..
    "o[#o+1]=" .. SC .. "(" .. X8 .. "(" .. SB .. "(rw,z)," .. FL ..
    "(st/16777216)%256)) end")
  add("p.j[od]=" .. SJ .. "(o)")
  add("p.w[od]=nil p.n=p.n-cnt")
  add("for z=(od-1)*B+1,od*B do p." .. FC .. "[z]=nil end")
  add("end")
  add("local bk=p.j[bi]")
  add("local sv=" .. SB .. "(bk,1)+" .. SB .. "(bk,2)*256.0+" .. SB ..
    "(bk,3)*65536.0+" .. SB .. "(bk,4)*16777216.0")
  add("local st=(p.k0+p.i*2654435761+bi*2246822519+(sv%65536)+" ..
    FL .. "(sv/65536)*40961+p.h[bi])%4294967296")
  add("local o={}")
  add("for z=5,#bk do st=(st*1664525+1013904223)%4294967296 " ..
    "o[#o+1]=" .. SC .. "(" .. X8 .. "(" .. SB .. "(bk,z)," .. FL ..
    "(st/16777216)%256)) end")
  add("local s=" .. SJ .. "(o)")
  add("local ck=" .. SB .. "(s,1)+" .. SB .. "(s,2)*256.0+" .. SB ..
    "(s,3)*65536.0+" .. SB .. "(s,4)*16777216.0")
  add("if " .. FN .. "(" .. SS .. "(s,5))~=ck then " .. n.ERR ..
    "(" .. DM .. "(" .. codes("bytecode: block checksum") .. ")) end")
  add("local bp=5")
  add("for z=1,nd do")
  add("local op; op,bp=" .. RD .. "(s,bp)")
  add("local qa; qa,bp=" .. RD .. "(s,bp)")
  add("local qb; qb,bp=" .. RD .. "(s,bp)")
  add("local qc; qc,bp=" .. RD .. "(s,bp)")
  add("local qd; qd,bp=" .. DV .. "(s,bp)")
  add("p." .. FC .. "[(bi-1)*B+z]={op," .. ZZ .. "(qa)," .. ZZ .. "(qb)," ..
    ZZ .. "(qc),qd}")
  add("end")
  add("p.w[bi]=s p.n=p.n+nd p.q[#p.q+1]=bi")
  add("return p." .. FC .. "[pc]")
  add("end end")
  add("local np; np,pos=" .. RD .. "(" .. O .. ",pos)")
  add("local " .. KD .. "={}")
  -- Block loaders live beside the prototype list, never inside it: a dump that
  -- walks P or calls a per-prototype decoder finds nothing to replay.
  add("local " .. n.LX .. "={}")
  add("local " .. n.P .. "={}")
  add("for pi=1,np do")
  add("local qa; qa,pos=" .. RD .. "(" .. O .. ",pos)")
  add("local qv; qv,pos=" .. RD .. "(" .. O .. ",pos)")
  add("local Q={" .. fk(FA) .. "=qa," .. fk(FV) .. "=qv==1," .. fk(FC) .. "={}," .. fk(FK) .. "={}," .. fk(FU) .. "={}}")
  add("local sm; sm,pos=" .. RD .. "(" .. O .. ",pos)")
  add("if sm==1 then")
  add("local B; B,pos=" .. RD .. "(" .. O .. ",pos)")
  add("local cp; cp,pos=" .. RD .. "(" .. O .. ",pos)")
  add("local tt; tt,pos=" .. RD .. "(" .. O .. ",pos)")
  add("local nb; nb,pos=" .. RD .. "(" .. O .. ",pos)")
  add("Q.g=B Q.m=cp Q.t=tt Q.i=pi Q.j={} Q.h={} Q.q={} Q.w={} ")
  add("Q.n=0 Q.k0=" .. K0 .. " Q.s=" .. K0)
  add("for i=1,nb do local ch; ch,pos=" .. RD .. "(" .. O .. ",pos)")
  add("local ln; ln,pos=" .. RD .. "(" .. O .. ",pos)")
  add("Q.h[i]=ch Q.j[i]=" .. SS .. "(" .. O .. ",pos,pos+ln-1) " ..
    "pos=pos+ln end")
  add(n.LX .. "[pi]=" .. LD .. "(Q)")  add("else")
      add("local nc; nc,pos=" .. RD .. "(" .. O .. ",pos)")
      add("for i=1,nc do local i1; i1,pos=" .. RD .. "(" .. O .. ",pos)")
      add("local i2; i2,pos=" .. RD .. "(" .. O .. ",pos)")
      add("local i3; i3,pos=" .. RD .. "(" .. O .. ",pos)")
      add("local i4; i4,pos=" .. RD .. "(" .. O .. ",pos)")
      add("local i5; i5,pos=" .. DV .. "(" .. O .. ",pos)")
      add("Q." .. FC .. "[i]={i1," .. ZZ .. "(i2)," .. ZZ .. "(i3)," .. ZZ .. "(i4),i5} end")
  add("end")
  add("local nk; nk,pos=" .. RD .. "(" .. O .. ",pos)")
  add("Q." .. FK .. "={}")
  -- Sealed constant section. The pool stays ciphertext until the first read,
  -- then the whole prototype's constants are opened at once and cached. A dump
  -- taken after startup only sees the prototypes the program has run.
  add("if nk>0 then")
  add("local kl; kl,pos=" .. RD .. "(" .. O .. ",pos)")
  add("local kc=" .. SS .. "(" .. O .. ",pos,pos+kl-1) pos=pos+kl")
  add("local dec=function(t,i)")
  add("local st=" .. SB .. "(kc,1)+" .. SB .. "(kc,2)*256.0+" .. SB ..
    "(kc,3)*65536.0+" .. SB .. "(kc,4)*16777216.0")
  add("local o={} local j=5 local lim=#kc")
  add("while j<=lim do st=(st*1664525+1013904223)%4294967296 " ..
    "o[#o+1]=" .. SC .. "(" .. X8 .. "(" .. SB .. "(kc,j)," .. FL ..
    "(st/16777216)%256)) j=j+1 end")
  add("local sf=" .. SJ .. "(o)")
  add("local ck=" .. SB .. "(sf,1)+" .. SB .. "(sf,2)*256.0+" .. SB ..
    "(sf,3)*65536.0+" .. SB .. "(sf,4)*16777216.0")
  add("if " .. FN .. "(" .. SS .. "(sf,5))~=ck then " .. n.ERR .. "(" .. DM ..
    "(" .. codes("bytecode: constant checksum") .. ")) end")
  add("local bp=5")
  add("for z=1,nk do local tg=" .. SB .. "(sf,bp) bp=bp+1")
  add("if tg==1 then " .. RA .. "(t,z,false) end")
  add("if tg==2 then " .. RA .. "(t,z,true) end")
  add("if tg==3 then local ln; ln,bp=" .. RD .. "(sf,bp) " .. RA ..
    "(t,z,tonumber(" .. SS .. "(sf,bp,bp+ln-1))) bp=bp+ln end")
  add("if tg==4 then local ln; ln,bp=" .. RD .. "(sf,bp) " .. RA ..
    "(t,z," .. SS .. "(sf,bp,bp+ln-1)) bp=bp+ln end")
  add("if tg==5 then " .. RA .. "(t,z,1/0) end")
  add("if tg==6 then " .. RA .. "(t,z,-1/0) end")
  add("if tg==7 then " .. RA .. "(t,z,0/0) end")
  add("end kc=nil return t[i] end")
  add(KD .. "[pi]=dec")
  add(n.G9 .. "(Q." .. FK .. ",{[" .. DM .. "(" .. codes("__metatable") .. ")]=false,[" ..
    DM .. "(" .. codes("__index") .. ")]=dec})")
  add("end")
  add("local nu; nu,pos=" .. RD .. "(" .. O .. ",pos)")
  add("for i=1,nu do local kd; kd,pos=" .. RD .. "(" .. O .. ",pos) " ..
    "local kx; kx,pos=" .. RD .. "(" .. O .. ",pos) Q." .. FU .. "[i]={kd,kx} end")
  add(n.P .. "[pi]=Q")
  add("end")
  add(D .. "=nil " .. B .. "=nil " .. O .. "=nil " .. KB ..
    "=nil " .. HD .. "=nil")
end

function VMGen.emit(plan, opts)
  opts = opts or {}
  local names = makeNames(plan.seed or VMGen.DEFAULT_SEED)
  local rng = makeRng((plan.seed or VMGen.DEFAULT_SEED) + 0x9E37)

  local lines = {}
  local function add(s) lines[#lines + 1] = s end
  -- Frame and prototype field names are identifiers; a table constructor
  -- needs them quoted, a field read uses the dot form.
  local function qn(s) return "[\"" .. s .. "\"]" end

  -- Runtime string builder: field names and error text are assembled from byte
  -- codes so no English word identifies a layer in the shipped file.
  local dl = '("\\' .. string.format("%03d", rng(255)) .. '")'
  add("local function " .. names.DM ..
    "(...) local s=\"\" local a={...} local c=" .. dl .. ".char " ..
    "for i=1,#a do s=s..c(a[i]) end return s end")

  -- DM-coded string literal: keeps Roblox API names out of the shipped text.
  local function dms(s) return names.DM .. "(" .. codes(s) .. ")" end

  -- Environment acquisition must survive hosts where `_ENV` is absent (5.1,
  -- Luau), where `getfenv` is missing (5.2+), and where `getfenv` exists but
  -- raises on a security level. `_G` is probed first with a standard global so
  -- an executor on Luau never needs a getfenv call at all; every step is
  -- independent and falls through, and the final `{}` only keeps the chunk
  -- alive long enough to exit cleanly.
  add("local " .. names.E .. "=_ENV")
  add("if " .. names.E .. "==nil and _VERSION==" .. dms("Luau") ..
    " then local g=_G if type(g)==\"table\" and g[" ..
    dms("print") .. "]~=nil then " .. names.E .. "=g end end")
  add("if " .. names.E .. "==nil then local ok,g=pcall(function() local f=getfenv " ..
    "if f~=nil then return f(1) end end) if ok and type(g)==\"table\" then " ..
    names.E .. "=g end end")
  add("if " .. names.E .. "==nil then " .. names.E ..
    "=(type(_G)==\"table\" and _G) or {} end")

  -- Environment chaff. The real captures below are a handful of reads; an env
  -- logger that records global traffic can normally pick them out. These
  -- decoy reads (Roblox services, executor helpers, debug/string fields) are
  -- assigned to a table that stays in scope, so at any point in the load the
  -- log and the live locals look the same whether or not the runtime actually
  -- uses a name. Two shuffled groups land on both sides of the real captures.
  local envChaff = 0
  local chaffGroup
  if names.CH then
    add("local " .. names.CH .. "={}")
    local cp = names.E .. "[" .. dms("pcall") .. "]"
    local usedKeys = {}
    local function chaffKey()
      for _ = 1, 64 do
        local k = rng(140) + 1
        if not usedKeys[k] then
          usedKeys[k] = true
          return k
        end
      end
      return nil
    end
    chaffGroup = function(list)
      local reads = {}
      for i = 1, #list do
        local item = list[i]
        local expr
        if item[2] then
          expr = names.E .. "[" .. dms(item[1]) .. "][" .. dms(item[2]) .. "]"
        else
          expr = names.E .. "[" .. dms(item[1]) .. "]"
        end
        local k = chaffKey()
        if k then
          reads[#reads + 1] = names.CH .. "[" .. k .. "]=" .. expr
          envChaff = envChaff + 1
        end
      end
      if #reads > 0 then
        add(cp .. "(function() " .. table.concat(reads, " ") .. " end)")
      end
    end
    local pool = {}
    for i = 1, #CHAFF_GLOBALS do pool[i] = { CHAFF_GLOBALS[i] } end
    shuffle(pool, rng)
    local first = {}
    for i = 1, math.min(9, #pool) do first[#first + 1] = pool[i] end
    chaffGroup(first)
  end

  -- Hardcoded globals: each library handle is resolved once here and only the
  -- local is used afterwards (bit helpers, DM, integrity, deviation, the
  -- sentinel guard). A hook that swaps `string.byte`, `table.concat`,
  -- `setmetatable` or `pcall` after load therefore cannot reach the protected
  -- runtime, and a devirt harness that restores the originals before dumping
  -- has nothing to restore. Values are captured positionally, never by name
  -- lookup at call time.
  local HARDCAPS = {
    { "G1", "string" }, { "G2", "table" }, { "G3", "pcall" },
    { "G4", "type" }, { "G9", "setmetatable" }, { "G5", "rawset" },
    { "G6", "pairs" },
  }
  for i = 1, #HARDCAPS do
    add("local " .. names[HARDCAPS[i][1]] .. "=" .. names.E ..
      "[" .. dms(HARDCAPS[i][2]) .. "]")
  end
  -- Frozen function handles: the hot helpers below are copied by value, so a
  -- field swap performed after load cannot reach the protected runtime.
  add("local " .. names.B1 .. "=" .. names.G1 .. " and " .. names.G1 ..
    "[" .. dms("byte") .. "]")
  add("local " .. names.C1 .. "=" .. names.G1 .. " and " .. names.G1 ..
    "[" .. dms("char") .. "]")
  add("local " .. names.U1 .. "=" .. names.G1 .. " and " .. names.G1 ..
    "[" .. dms("sub") .. "]")
  add("local " .. names.C2 .. "=" .. names.G2 .. " and " .. names.G2 ..
    "[" .. dms("concat") .. "]")
  add("local " .. names.MM .. "=" .. names.E .. "[" .. dms("math") .. "]")
  add("local " .. names.SEL .. "=" .. names.E .. "[" .. dms("select") .. "]")
  add("local " .. names.SU .. "=" .. names.G2 .. " and " .. names.G2 ..
    "[" .. dms("unpack") .. "] or " .. names.E .. "[" .. dms("unpack") .. "]")
  add("local " .. names.ERR .. "=" .. names.E .. "[" .. dms("error") .. "]")
  add("local " .. names.PK .. "=function(...) return {n=" .. names.SEL ..
    "(\"#\",...),...} end")

  -- Second chaff group: globals plus debug/string/io fields, emitted after the
  -- real captures so the log has no "reads stop after setup" boundary either.
  if names.CH then
    local rest = {}
    for i = 10, math.min(20, #CHAFF_GLOBALS) do rest[#rest + 1] = CHAFF_GLOBALS[i] end
    local fields = {}
    for i = 1, #CHAFF_FIELDS do fields[i] = CHAFF_FIELDS[i] end
    shuffle(rest, rng)
    shuffle(fields, rng)
    local second = {}
    for i = 1, #rest do second[#second + 1] = { rest[i] } end
    for i = 1, math.min(5, #fields) do second[#second + 1] = fields[i] end
    chaffGroup(second)
  end

  add("local " .. names.BW .. "," .. names.BN .. "," .. names.SHL .. "," ..
    names.SHR)
  add(names.BW .. "=function(x,y,m)")
  add("x=" .. names.MM .. ".floor(x)%9007199254740992 " ..
    "y=" .. names.MM .. ".floor(y)%9007199254740992")
  add("local r,pw=0,1")
  add("for j=1,53 do")
  add("local xa=x%2 local xb=y%2 local z")
  add("if m==1 then z=((xa==1)and(xb==1))and 1 or 0 end")
  add("if m==2 then z=((xa==1)or(xb==1))and 1 or 0 end")
  add("if m==3 then z=(xa~=xb)and 1 or 0 end")
  add("r=r+z*pw x=(x-xa)/2 y=(y-xb)/2 pw=pw*2")
  add("end")
  add("return r")
  add("end")
  add(names.BN .. "=function(x) return -" .. names.MM .. ".floor(x)-1 end")
  add(names.SHL .. "=function(x,y)")
  add("x=" .. names.MM .. ".floor(x) y=" .. names.MM .. ".floor(y)")
  add("if y<0 then return " .. names.SHR .. "(x,-y) end")
  add("if y>=53 then return 0 end")
  add("for j=1,y do x=x*2 end")
  add("return x")
  add("end")
  add(names.SHR .. "=function(x,y)")
  add("x=" .. names.MM .. ".floor(x) y=" .. names.MM .. ".floor(y)")
  add("if y<0 then return " .. names.SHL .. "(x,-y) end")
  add("if y>=53 then return 0 end")
  add("for j=1,y do x=" .. names.MM .. ".floor(x/2) end")
  add("return x")
  add("end")

  -- Native bit operators, resolved once at load: the 53-step shift loop above
  -- is only the portable floor. A host with 5.3+ operators compiles them from a
  -- probe chunk; Luau (Roblox executors) exposes bit32 instead. The probe
  -- source goes through the string coder like every other API name, so no
  -- readable operator string survives in the file. On a host with neither
  -- (5.1/LuaJIT) the loop stays and only sources that use native `&` pay it.
  local nativeBits = "return function(a,b) return a&b end," ..
    "function(a,b) return a|b end,function(a,b) return a~b end," ..
    "function(a,b) return a<<b end,function(a,b) return a>>b end," ..
    "function(a) return ~a end"
  add("local nb=false local lg=" .. names.E .. "[" .. dms("load") .. "]")
  add("if " .. names.G4 .. "(lg)==\"function\" then")
  add("local okn,ch=" .. names.G3 .. "(function() return lg(" .. dms(nativeBits) .. ") end)")
  add("if okn and " .. names.G4 .. "(ch)==\"function\" then")
  add("local okb,fA,fB,fC,fL,fR,fN=" .. names.G3 .. "(ch)")
  add("if okb and " .. names.G4 .. "(fA)==\"function\" then")
  add(names.BW .. "=function(x,y,m) if m==1 then return fA(x,y) end if m==2 then return fB(x,y) end return fC(x,y) end")
  add(names.BN .. "=fN")
  add(names.SHL .. "=function(x,y) if y<0 then return fR(x,-y) end return fL(x,y) end")
  add(names.SHR .. "=function(x,y) if y<0 then return fL(x,-y) end return fR(x,y) end")
  add("nb=true end end end")
  add("if not nb then local bt=" .. names.E .. "[" .. dms("bit32") .. "]")
  add("if " .. names.G4 .. "(bt)==\"table\" then")
  add("local bd,bo,bx,bl,br=bt[" .. dms("band") .. "],bt[" .. dms("bor") ..
    "],bt[" .. dms("bxor") .. "],bt[" .. dms("lshift") .. "],bt[" ..
    dms("rshift") .. "]")
  add("if " .. names.G4 .. "(bd)==\"function\" and " .. names.G4 .. "(bl)==\"function\" then")
  add(names.BW .. "=function(x,y,m) if m==1 then return bd(x,y) end if m==2 then return bo(x,y) end return bx(x,y) end")
  -- bit32.bnot returns the unsigned 32-bit value; every other host (and the
  -- reference VM) return the signed two's-complement result, so it is folded
  -- back into signed form to keep all hosts bit-identical.
  add(names.BN .. "=function(x) local v=bt[" .. dms("bnot") ..
    "](x) if v>=2147483648 then return v-4294967296 end return v end")
  add(names.SHL .. "=function(x,y) if y<0 then return br(x,-y) end return bl(x,y) end")
  add(names.SHR .. "=function(x,y) if y<0 then return bl(x,-y) end return br(x,y) end")
  add("end end end")

  -- Executor-only gate: skip only when the host shows no Roblox or executor
  -- marker at all (plain website runners). Detection is a wide OR over every
  -- known executor API plus the Roblox globals, so an executor that hides
  -- getgenv, or a game whose env only exposes `workspace`, is never mistaken
  -- for a plain host and silently skipped.
  if opts.executor then
    local exParts = {}
    for i = 1, #Antidebug.EXECUTOR_KEYS do
      exParts[i] = names.G4 .. "(" .. names.E .. "[" ..
        dms(Antidebug.EXECUTOR_KEYS[i]) .. "])==\"function\""
    end
    add("local EG=(" .. table.concat(exParts, " or ") .. ")")
    add("if not EG and " .. names.E .. "[" .. dms("game") .. "]==nil and " ..
      names.E .. "[" .. dms("Instance") .. "]==nil and " ..
      names.E .. "[" .. dms("workspace") .. "]==nil then return end")
  end

  -- gethui: prefer the executor's hidden container; polyfill one under CoreGui
  -- when absent. pcall-guarded so a non-Roblox host simply skips it.
  if opts.gethui then
    add(names.G3 .. "(function() local E=" .. names.E .. " local k=" .. dms("gethui") ..
      " if " .. names.G4 .. "(E[k])==\"function\" then return end local ok,cg=" .. names.G3 .. "(function() " ..
      "return E[" .. dms("game") .. "]:GetService(" .. dms("CoreGui") .. ") end) " ..
      "if ok and cg then E[k]=function() return cg end end end)")
  end

  -- anti-webhook: wrap the executor HTTP globals so any request aimed at a
  -- webhook URL is dropped silently. Plain function replacement, no metamethod
  -- hooks; a host without these globals is untouched.
  if opts.antiwebhook then
    add(names.G3 .. "(function() local E=" .. names.E .. " local hk=" .. dms("http_request") ..
      " local rk=" .. dms("request") .. " local H=E[hk] or E[rk] " ..
      "if " .. names.G4 .. "(H)~=\"function\" then return end local wb=" .. dms("webhook") ..
      " local uk=" .. dms("Url") .. " local lk=" .. dms("url") ..
      " local function bad(t) if " .. names.G4 .. "(t)~=\"table\" then return false end " ..
      "local u=\"\"..(t[uk] or t[lk] or \"\") return u:find(wb,1,true)~=nil end " ..
      "local function wrap(o) return function(t) if bad(t) then " ..
      "return {StatusCode=200,Body=\"\"} end return o(t) end end " ..
      "if " .. names.G4 .. "(E[hk])==\"function\" then E[hk]=wrap(E[hk]) end " ..
      "if " .. names.G4 .. "(E[rk])==\"function\" then E[rk]=wrap(E[rk]) end end)")
  end

  local ad = opts.antidebug
  if ad == true then ad = Antidebug.plan({ seed = plan.seed or VMGen.DEFAULT_SEED }) end
  if ad then
    local lines = Antidebug.prologue(names, ad)
    for i = 1, #lines do add(lines[i]) end
  end

  local ig = opts.integrity
  if ig == true then
    -- Every numeric dispatch key the handler table will hold: the real opcode
    -- keys plus the decoys. The integrity tick samples two of them per
    -- checkpoint and the one-shot audit verifies all of them against HB, so a
    -- pruned decoy or a swapped handler is caught instead of assumed benign.
    local igMul = plan.keyMul or 1
    local igBias = plan.keyBias or 0
    local allKeys = {}
    for i = 1, #Compiler.OPS do
      local keys = plan.opkeys[Compiler.OPS[i]]
      if keys then
        for j = 1, #keys do
          allKeys[#allKeys + 1] = keys[j] * igMul + igBias
        end
      end
    end
    for i = 1, #(plan.decoys or {}) do
      allKeys[#allKeys + 1] = plan.decoys[i] * igMul + igBias
    end
    ig = Integrity.plan({
      seed = plan.seed or VMGen.DEFAULT_SEED,
      keys = allKeys,
      total = #allKeys,
    })
  end
  -- The integrity tick also advances the anti-debug late-hook latch, and a
  -- confirmed latch becomes an integrity failure. The latch only moves when no
  -- load-time probe fired and the host is not an executor (both already set up
  -- by the probe block), so a normal executor session and a hook installed
  -- before load never reach it.
  if ig and ad and names.ADH then
    ig.pre = Antidebug.lateCheck(names)
    ig.lateFlag = names.ADH
  end
  -- Post-load primitive snapshot. The debug entry points and the loaders are
  -- what a dump / devirt harness hooks to intercept dispatch, pull upvalues or
  -- replay bytecode. Their identities are recorded here, after the load-time
  -- probes have settled, and the integrity tick fails silently if any of them
  -- is replaced while the script is running. Missing entries (Luau has no
  -- getinfo/string.dump, sandboxes strip parts of debug) are stored as nil and
  -- skipped, so a host that never had them is never flagged.
  if ig and ad and names.IS and names.ADB and names.ADS then
    local ADB, ADS, E = names.ADB, names.ADS, names.E
    local snap = {
      ADB .. " and " .. ADB .. "[" .. names.AGH .. "]",
      ADB .. " and " .. ADB .. "[" .. names.AGI .. "]",
      ADB .. " and " .. ADB .. "[" .. names.ADU .. "]",
      ADB .. " and " .. ADB .. "[" .. names.AGR .. "]",
      ADS .. " and " .. ADS .. "[" .. names.AGD .. "]",
      E .. "[" .. names.ADL .. "]",
      E .. "[" .. names.ALS .. "]",
    }
    add("local " .. names.IS .. "={" .. table.concat(snap, ",") .. "}")
    local checks = {
      ADB .. "[" .. names.AGH .. "]",
      ADB .. "[" .. names.AGI .. "]",
      ADB .. "[" .. names.ADU .. "]",
      ADB .. "[" .. names.AGR .. "]",
      ADS .. "[" .. names.AGD .. "]",
      E .. "[" .. names.ADL .. "]",
      E .. "[" .. names.ALS .. "]",
    }
    local parts = {}
    for i = 1, #checks do
      parts[i] = "(" .. names.IS .. "[" .. i .. "] and " .. checks[i] ..
        "~=" .. names.IS .. "[" .. i .. "])"
    end
    ig.extra = table.concat(parts, " or ")
    ig.snapshotChecks = #parts
  end
  local payload = opts.payload
  if payload then
    emitPacked(add, names, payload, rng, ig)
  else
    local protoParts = {}
    for pi = 1, #plan.protos do
      local P = plan.protos[pi]
      local code = {}
      for i = 1, #P.c do
        local I = P.c[i]
        code[i] = "{" .. I[1] .. "," .. I[2] .. "," .. I[3] .. "," ..
          I[4] .. "," .. I[5] .. "}"
      end
      local k = {}
      for i = 1, #P.k do k[i] = serializeValue(P.k[i]) end
      local u = {}
      for i = 1, #P.u do u[i] = "{" .. P.u[i][1] .. "," .. P.u[i][2] .. "}" end
      protoParts[pi] = "{[\"" .. names.PCC .. "\"]={" ..
        table.concat(code, ",") .. "},[\"" .. names.PKK .. "\"]={" ..
        table.concat(k, ",") .. "},[\"" .. names.PUU .. "\"]={" ..
        table.concat(u, ",") .. "},[\"" .. names.PAA ..
        "\"]=" .. (P.a or 0) .. ",[\"" .. names.PVV .. "\"]=" ..
        (P.v and "true" or "false") .. "}"
    end
    add("local " .. names.P .. "={" .. table.concat(protoParts, ",") .. "}")
  end
  if ad then
    local counts = {}
    for pi = 1, #plan.protos do counts[pi] = #plan.protos[pi].k end
    local lines = Antidebug.deviation(names, plan.safeStrings, plan.poolRanges,
      counts, ad.salt)
    for i = 1, #lines do add(lines[i]) end
  end
  -- Handler-table backup: the function table is complete before the loop
  -- starts, so a private copy is taken and every dispatch compares the
  -- resolved handler with that copy before calling it. A harness that swaps a
  -- table entry to record, wrap or emulate dispatch is reverted to the clean
  -- function on the very instruction that would have used it. The cost is one
  -- extra table read and one compare per instruction, no table walk.
  local kMul, kBias = plan.keyMul or 1, plan.keyBias or 0
  add("local " .. names.OM .. "=" .. kMul ..
    " local " .. names.OB .. "=" .. kBias)
  add("local " .. names.H .. "={}")
  -- Declared before the handlers so CLOSURE captures it as an upvalue.
  add("local " .. names.X .. "," .. names.F)
  add("local " .. names.HB)
  add(names.X .. "=function(" .. names.VPI .. "," .. names.VU .. ",...)")
  add("local " .. names.VPW .. "=" .. names.P .. "[" .. names.VPI .. "]")
  add("local " .. names.VK .. "=" .. names.VPW .. "." .. names.PKK ..
    " local " .. names.VCW .. "=" .. names.VPW .. "." .. names.PCC)
  add("local " .. names.VR .. " local " .. names.VS)
  -- Fixed-arity prototypes never read S.ar, so the packed-vararg table and the
  -- copy loop are skipped: the register file *is* the argument list. This is
  -- the per-call fast path; a game script makes far more calls than loops.
  add("if " .. names.VPW .. "." .. names.PVV .. " then local " .. names.VA ..
    "={n=" .. names.SEL .. "(\"#\",...),...} " .. names.VR .. "={} " ..
    "for j=1," .. names.VPW .. "." .. names.PAA .. " do " .. names.VR ..
    "[j]=" .. names.VA .. "[j] end " .. names.VS .. "={" .. qn(names.STOP) ..
    "=" .. names.VPW .. "." .. names.PAA .. "+1," .. qn(names.SPROTO) .. "=" ..
    names.VPW .. "," .. qn(names.SARGS) .. "=" .. names.VA .. "," ..
    qn(names.SAN) .. "=" .. names.VA .. ".n}")
  add("else " .. names.VR .. "={...} " .. names.VS .. "={" .. qn(names.STOP) ..
    "=" .. names.VPW .. "." .. names.PAA .. "+1," .. qn(names.SPROTO) .. "=" ..
    names.VPW .. "," .. qn(names.SARGS) .. "=" .. names.VR .. "," ..
    qn(names.SAN) .. "=" .. names.VPW .. "." .. names.PAA .. "} end")
  add("local " .. names.VPC .. "=1")
  -- The six dispatch arguments keep their values but trade positions per
  -- build: the call site and every handler signature are emitted from the same
  -- shuffled list, so a dumped handler cannot be parsed positionally into
  -- (instr, regs, consts, upvals, frame, pc) across builds.
  local frameParams = { names.VI, names.VR, names.VK, names.VU, names.VS,
    names.VPC }
  shuffle(frameParams, rng)
  local frameSig = table.concat(frameParams, ",")
  add("while true do")
  if ig then add(Integrity.loop(names, ig)) end
  add("local " .. names.VI .. "=" .. names.VCW .. "[" .. names.VPC .. "]")
  add("if not " .. names.VI .. " then " .. names.VI .. "=" .. names.LX ..
    "[" .. names.VPI .. "](" .. names.VPC .. ") end")
  add("local " .. names.VHI .. "=" .. names.OM .. "*" .. names.VI .. "[1]+" ..
    names.OB)
  add("local " .. names.VHF .. "=" .. names.H .. "[" .. names.VHI .. "]")
  add("if " .. names.VHF .. "~=" .. names.HB .. "[" .. names.VHI .. "] then " ..
    names.H .. "=" .. names.HB .. " " .. names.VHF .. "=" .. names.HB .. "[" ..
    names.VHI .. "] end")
  add("local " .. names.VNPC .. "=" .. names.VHF .. "(" .. frameSig .. ")")
  add("if " .. names.VNPC .. "==false then local " .. names.VZ .. "=" ..
    names.VS .. "." .. names.SRET .. " return " .. names.SU .. "(" ..
    names.VZ .. ",1," .. names.VZ .. ".n) end")
  add(names.VPC .. "=" .. names.VNPC)
  add("end")
  add("end")

  local entries = {}
  local bodyVar, bodyField = makeBodyMaps(names, plan.seed or VMGen.DEFAULT_SEED)
  for i = 1, #Compiler.OPS do
    local name = Compiler.OPS[i]
    local keys = plan.opkeys[name]
    local bodies = VARIANTS[name] or { HANDLERS[name] }
    local variants = {}
    for j = 1, #bodies do variants[j] = bodies[j] end
    shuffle(variants, rng)
    for j = 1, #keys do
      local base = variants[(j - 1) % #variants + 1]
      if not base:find("return", 1, true) then base = base .. " return pc+1" end
      local code = substitute(wrapBody(base, rng), names)
      entries[#entries + 1] = {
        num = keys[j] * kMul + kBias, code = code, layout = plan.layouts[keys[j]],
        mask = plan.operandMasks[keys[j]],
      }
    end
  end
  -- Decoys are reachable only from corrupted bytecode, so every branch that
  -- mutates state is behind a predicate that cannot hold for a numeric
  -- operand. They still carry the same per-key layout and mask as a real
  -- handler, so a dumped table has no entry that is visibly "the inert kind".
  for i = 1, #plan.decoys do
    local code
    if rng(3) == 1 then
      code = DECOYS[rng(#DECOYS)]
      if rng(2) == 1 then code = DECOY_PREFIX[rng(#DECOY_PREFIX)] .. code end
    else
      code = synthDecoy(rng)
      if rng(3) == 1 then code = DECOY_PREFIX[rng(#DECOY_PREFIX)] .. code end
    end
    if rng(4) == 1 then code = wrapBody(code, rng) end
    local perm = { 2, 3, 4 }
    for j = 3, 2, -1 do
      local m = rng(j)
      perm[j], perm[m] = perm[m], perm[j]
    end
    local mask = { signs = { 1, 1, 1, 1 }, biases = { 0, 0, 0, 0 } }
    for j = 1, 3 do
      mask.signs[j] = rng(2) == 1 and 1 or -1
      mask.biases[j] = rng(4095)
    end
    entries[#entries + 1] = {
      num = plan.decoys[i] * kMul + kBias, code = code,
      layout = { perm[1], perm[2], perm[3], 5 }, mask = mask,
    }
  end
  shuffle(entries, rng)
  for i = 1, #entries do
    local entry = entries[i]
    local operands = {}
    for j = 1, 4 do
      local slot = entry.layout[j]
      local value = names.VI .. "[" .. slot .. "]"
      local bias = entry.mask.biases[j]
      if bias == 0 then
        if entry.mask.signs[j] ~= 1 then value = "0-" .. value end
      elseif entry.mask.signs[j] == 1 then
        value = value .. "-" .. bias
      else
        value = bias .. "-" .. value
      end
      operands[j] = value
    end
    add(names.H .. "[" .. entry.num .. "]=function(" .. frameSig .. ") local " ..
      names.A .. "," .. names.B .. "," .. names.C ..
      "," .. names.D .. "=" .. table.concat(operands, ",") .. " " ..
      renameBody(entry.code, bodyVar, bodyField) .. " end")
  end
  add(names.HB .. "={} for k,v in " .. names.G6 .. "(" .. names.H .. ") do " ..
    names.HB .. "[k]=v end")
  -- Read-only sentinels: the dispatch table, the prototype list and every
  -- constant pool are complete here and the runtime only reads them from now
  -- on. A shared metatable with a discarding __newindex swallows injected
  -- handlers/keys without a message, and __metatable=false hides it from
  -- getmetatable. Reads of existing keys never consult the metatable, so the
  -- cost is zero on the hot path. A deviated session (ADT==1) keeps its pools
  -- writable for the restore hook.
  local guard =
    names.G3 .. "(function() local SM=" .. names.G9 ..
    " if " .. names.G4 .. "(SM)~=\"function\" then return end local GM={[" ..
    dms("__metatable") .. "]=false,[" .. dms("__newindex") ..
    "]=function() end} for i=1,#" .. names.P .. " do local kt=" .. names.P ..
    "[i]." .. names.PKK .. " local dd=" .. names.KD .. "[i] if dd then SM(kt,{[" ..
    dms("__metatable") .. "]=false,[" .. dms("__newindex") ..
    "]=function() end,[" .. dms("__index") .. "]=dd}) else SM(kt,GM) end end SM(" ..
    names.P .. ",GM) SM(" .. names.H .. ",GM) end)"
  if ad then
    add("if " .. names.ADT .. "==0 then " .. guard .. " end")
  else
    add(guard)
  end

  add(names.F .. "=function(" .. names.VPI .. "," .. names.VU ..
    ") return function(...) return " .. names.X .. "(" .. names.VPI .. "," ..
    names.VU .. ",...) end end")
  add("local " .. names.W .. "=" .. names.F .. "(1,{})")
  if ad then
    -- A deviated run must never surface an error, but it also must not die
    -- silently: a corrupted API string (service name, format, `select("#")`)
    -- can raise inside the program, and swallowing that into an empty result
    -- makes an executor session look broken. Try the deviated run first; if
    -- it fails structurally, restore the original constants and run clean
    -- (second run stays unprotected, exactly like a normal chunk).
    add("if " .. names.ADT .. "==1 then local ok=" .. names.G3 .. "(" .. names.W ..
      ",...) if not ok and " .. names.ADRST .. " then " .. names.ADRST ..
      "() return " .. names.W .. "(...) end return end")
  end
  add("return " .. names.W .. "(...)")

  -- Every emitted statement is complete, so the whole chunk can be glued with
  -- single spaces into one line: fewer structural anchors for a decompiler.
  -- The chunk opens with `return setmetatable` and runs the body through a
  -- callable table, so no `function(...)` dispatch entry is the outermost
  -- construct. Host varargs are captured by the table and forwarded unchanged.
  local source = "return setmetatable({...},{__call=function(_,...)" ..
    table.concat(lines, " ") .. " end})(...)"
  local realKeys = {}
  for i = 1, #Compiler.OPS do
    local keys = plan.opkeys[Compiler.OPS[i]]
    for j = 1, #keys do realKeys[#realKeys + 1] = keys[j] end
  end
  local instructionCount, smProtos, smBlocks, smBytes, smCap = 0, 0, 0, 0, 0
  for pi = 1, #plan.protos do
    local P = plan.protos[pi]
    if P.sm then
      instructionCount = instructionCount + (P.total or 0)
      smProtos = smProtos + 1
      smBlocks = smBlocks + #P.blocks
      for i = 1, #P.blocks do smBytes = smBytes + #P.blocks[i] end
      if (P.cap or 0) > smCap then smCap = P.cap end
    else
      instructionCount = instructionCount + #P.c
    end
  end

  return source, {
    bytes = #source + 1,
    protos = #plan.protos,
    instructions = instructionCount,
    opcodes = #Compiler.OPS,
    aliases = #realKeys - #Compiler.OPS,
    decoys = plan.decoyCount,
    keys = #realKeys + plan.decoyCount,
    map = plan.opnum,
    opkeys = plan.opkeys,
    layouts = plan.layouts,
    operandMasks = plan.operandMasks,
    realKeys = realKeys,
    decoyKeys = plan.decoys,
    names = names,
    packed = payload ~= nil,
    payloadBytes = payload and payload.blobBytes or nil,
    plainBytes = payload and payload.plainBytes or nil,
    keyMul = plan.keyMul, keyBias = plan.keyBias,
    key = payload and payload.key or nil,
    selfmod = smProtos > 0,
    selfmodProtos = smProtos,
    selfmodBlocks = smBlocks,
    selfmodBytes = smBytes,
    liveCap = smCap,
    antidebug = ad ~= nil,
    antidebugProbes = ad and #ad.probes or 0,
    antidebugMask = ad and ad.mask or 0,
    antidebugThreshold = ad and ad.threshold or 0,
    integrity = ig ~= nil,
    integrityPeriod = ig and ig.period or 0,
    integrityCanaryLen = ig and ig.canaryLen or 0,
    integrityProbe = ig and ig.probe or 0,
    integritySalt = ig and ig.salt or 0,
    integrityExpect = ig and ig.expect or 0,
    integrityCanary = ig and ig.canary or nil,
    integrityCanaries = ig and ig.count or 0,
    integrityCheckpoints = ig and ig.checkpointCount or 0,
    integrityAuditTotal = ig and ig.total or 0,
    integrityCanaryParts = ig and ig.canaryParts or nil,
    envChaff = envChaff,
    identityChecks = ig and ig.snapshotChecks or 0,
  }
end

function VMGen.generate(compiled, opts)
  local plan = VMGen.randomize(compiled, opts)
  return VMGen.emit(plan, opts)
end

return VMGen
