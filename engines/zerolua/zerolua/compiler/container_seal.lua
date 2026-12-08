-- Whole-container corruption detection before any semantic payload execution.
-- This is a deterministic checksum, NOT a MAC against a runtime-owning attacker.
local Seal = {}
local BODY = [=[
function(root)
 local a, b = 1, 7
 local readByte = string.byte
 local function byte(v)
  a = (a * 257 + v + 1) % 2147483647
  b = (b * 263 + v + 1) % 2147483629
 end
 local function text(s)
  local length = #s
  for i = 1, length do
   local v = readByte(s, i, i)
   a = (a * 257 + v + 1) % 2147483647
   b = (b * 263 + v + 1) % 2147483629
  end
  byte(256)
 end
 local function visit(v, depth)
  if depth > 256 then error("invalid container depth", 0) end
  local t = type(v)
  if t == "nil" then byte(0)
  elseif t == "boolean" then byte(v and 2 or 1)
  elseif t == "number" then
   if v ~= v or v == math.huge or v == -math.huge then error("invalid container number", 0) end
   byte(3); text(string.format("%.17g", v == 0 and 0 or v))
  elseif t == "string" then byte(4); text(v)
  elseif t == "function" then byte(7)
  elseif t == "table" then
   byte(5)
   local last = 0
   for k in pairs(v) do
    if type(k) ~= "number" or k < 1 or k % 1 ~= 0 or k > 10000000 then error("invalid container key", 0) end
    if k > last then last = k end
   end
   text(tostring(last))
   for i = 1, last do visit(v[i], depth + 1) end
   byte(6)
  else error("invalid container type", 0) end
 end
 visit(root, 0)
 return a, b
end
]=]
Seal.runtime = BODY
Seal.digest = assert((loadstring or load)("return " .. BODY))()
return Seal
