-- Build-time permutation of physical region bytes. This is format diversity, not a cipher.
local Format = {}
local DERIVE = [=[function(salt)
 local slots={1,2,3,4,5,6,7,8,9,10}
 local state=((salt or 1337)%2147483646)+1
 for i=10,2,-1 do
  state=(state*48271)%2147483647
  local j=(state%i)+1
  slots[i],slots[j]=slots[j],slots[i]
 end
 local inverse={}
 for physical,logical in ipairs(slots)do inverse[logical]=physical end
 return slots,inverse
end]=]
Format.runtime=DERIVE
Format.derive=assert((loadstring or load)("return "..DERIVE))()
function Format.encode(bytes,slots)
 local out={}
 for i=1,10 do out[i]=bytes[slots[i]] end
 return out
end
function Format.specialize(source,salt)
 local _,inverse=Format.derive(salt)
 local reads=0
 source=source:gsub("= b1, b2, b3, b4, b5, b6, b7, b8, b9, b10",function()
  reads=reads+1;local rhs={}
  for i=1,10 do rhs[i]="b"..inverse[i] end
  return "= "..table.concat(rhs,", ")
 end)
 source=source:gsub("_rawBytesScratch%[([0-9]+)%]",function(i)return "_rawBytesScratch["..inverse[tonumber(i)].."]" end)
 if reads~=8 then error("unsupported fused region format",0)end
 return source
end
return Format
