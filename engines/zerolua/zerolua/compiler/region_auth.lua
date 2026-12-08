-- Canonical region message and domain-separated HMAC. Tags cover physical records.
local Auth={}
local BODY=[=[function(pack,protoSalt,regionId)
 local char,floor=string.char,math.floor
 local function word(n)
  return char(n%256,floor(n/256)%256,floor(n/65536)%256,floor(n/16777216)%256)
 end
 local parts={"ZR2/"}
 local function put(v,depth)
  if depth>16 then error("invalid region descriptor",0)end
  local t=type(v)
  if t=="nil" then parts[#parts+1]="N"
  elseif t=="boolean" then parts[#parts+1]=v and "B1" or "B0"
  elseif t=="number" then
   if v~=v or v==math.huge or v==-math.huge then error("invalid region number",0)end
   if v==0 and 1/v<0 then parts[#parts+1]="Z"
   elseif v>=0 and v<=4294967295 and v%1==0 then parts[#parts+1]="U"..word(v)
   else local decimal=string.format("%.17g",v==0 and 0 or v);parts[#parts+1]="D"..word(#decimal)..decimal end
  elseif t=="string" then parts[#parts+1]="S"..word(#v)..v
  elseif t=="table" then
   parts[#parts+1]="T"..word(#v)
   for i=1,#v do put(v[i],depth+1)end
  else error("invalid region value",0)end
 end
 put(protoSalt,0);put(regionId,0)
 for i=1,13 do put(pack[i],0)end
 return table.concat(parts)
end]=]
local MANIFEST=[==[function(pool)
 local out={}
 if pool==nil then return out end
 if type(pool)~="table"then error("invalid constant pool",0)end
 for i=1,#pool do
  local value=pool[i];local kind=type(value)
  if kind=="number"or kind=="boolean"then out[i]=value
  elseif kind=="string"then out[i]={"S",value}
  elseif kind=="nil"then out[i]={"N"}
  elseif kind=="table"then
   local recipe=value[1]==true;local tag=recipe and value[9]or value[6]
   if type(tag)~="string"or #tag~=16 then error("invalid constant entry",0)end
   out[i]={recipe and "R"or"P",tag}
  else error("invalid constant entry",0)end
 end
 return out
end]==]
Auth.constantManifest=assert((loadstring or load)("return "..MANIFEST))()
Auth.manifestRuntime=MANIFEST:gsub('error%("invalid constant pool",0%)',"_failProtection()"):gsub('error%("invalid constant entry",0%)',"_failProtection()")
Auth.runtime=BODY:gsub('error%("invalid region descriptor",0%)',"_failProtection()")
 :gsub('error%("invalid region number",0%)',"_failProtection()")
 :gsub('error%("invalid region value",0%)',"_failProtection()")
Auth.message=assert((loadstring or load)("return "..BODY))()
function Auth.key(root)
 return require("zerolua.compiler.sha256").hkdf_sha256("ZERO/REGION/SALT/v1",root,"ZERO/REGION/AUTH/v1",32)
end
local compilerKdf=assert(load([==============[
local function band(a, b) return (a & b) & 0xFFFFFFFF end
local function bor(a, b, c, d) return (a | b | (c or 0) | (d or 0)) & 0xFFFFFFFF end
local function bxor(a, b, c) return (a ~ b ~ (c or 0)) & 0xFFFFFFFF end
local function bnot(a) return (~a) & 0xFFFFFFFF end
local function lshift(a, b) return (a << b) & 0xFFFFFFFF end
local function rshift(a, b) return ((a & 0xFFFFFFFF) >> b) & 0xFFFFFFFF end
local function rrotate(x, n) return (((x & 0xFFFFFFFF) >> n) | (x << (32 - n))) & 0xFFFFFFFF end
]==============]..require("zerolua.compiler.string_crypto").runtimeKdf()))()
function Auth.prepare(key)
 local Host=require("zerolua.compiler.compiler_crypto")
 return Host.prepare and Host.prepare(key)or compilerKdf.prepare_hmac(key)
end
function Auth.tag(key,pack,protoSalt,regionId)
 local message=Auth.message(pack,protoSalt,regionId)
 local digest=type(key)=="function" and key(message) or require("zerolua.compiler.sha256").hmac_sha256(key,message)
 return digest:sub(1,16)
end
return Auth

