-- Per-build wire slots. Runtime access sites are specialized to literals at build time.
local Layout = {}
function Layout.forSalt(salt, regIdx)
 regIdx = regIdx or 0
 local state = math.floor((salt or 0) * 31 + regIdx * 1013) % 2147483646 + 1
 local slots = {}
 for i = 1, 13 do slots[i] = i end
 for i = 13, 2, -1 do
  state = (state * 16807) % 2147483647
  local j = state % i + 1
  slots[i], slots[j] = slots[j], slots[i]
 end
 return slots
end

function Layout.getDynCoeffs(baseSalt)
 local s = math.floor(baseSalt or 1337)
 local function nextOdd(val, minV, maxV)
  local range = maxV - minV
  local v = minV + (val % range)
  if v % 2 == 0 then v = v + 1 end
  return v
 end
 return {
  regComm = nextOdd(s * 7 + 11, 7, 61),
  regSalt = nextOdd(s * 13 + 17, 11, 67),
  nodesComm = nextOdd(s * 19 + 23, 13, 71),
  nodesSalt = nextOdd(s * 29 + 31, 17, 73),
  dipComm = nextOdd(s * 31 + 37, 19, 79),
  dipSalt = nextOdd(s * 37 + 41, 23, 83),
  endComm = nextOdd(s * 41 + 43, 29, 89),
  endSalt = nextOdd(s * 43 + 47, 31, 97),
  nextComm = nextOdd(s * 47 + 53, 11, 61),
  nextSalt = nextOdd(s * 53 + 59, 17, 73),
  nextReg = nextOdd(s * 59 + 61, 7, 53),
  jumpComm = nextOdd(s * 61 + 67, 13, 67),
  jumpSalt = nextOdd(s * 67 + 71, 19, 79),
  jumpReg = nextOdd(s * 71 + 73, 11, 59),
  rollBase = nextOdd(s * 17 + 23, 11, 59),
  rollReg = nextOdd(s * 23 + 41, 17, 73),
  encRoll = nextOdd(s * 31 + 37, 23, 83),
  encSalt = nextOdd(s * 11 + 13, 7, 43),
  encPos = nextOdd(s * 19 + 19, 11, 47),
  updRoll = nextOdd(s * 53 + 53, 31, 97),
  updEnc = nextOdd(s * 17 + 17, 11, 53),
  updDec = nextOdd(s * 7 + 7, 5, 31),
  updPos = nextOdd(s * 11 + 11, 7, 37)
 }
end

function Layout.serialize(fields, slots)
 local physical = {}
 for logical = 1, 13 do
  if fields[logical] ~= nil then physical[slots[logical]] = fields[logical] end
 end
 local entries = {}
 for slot = 1, 13 do
  if physical[slot] ~= nil then entries[#entries + 1] = "[" .. slot .. "]=" .. physical[slot] end
 end
 return "{" .. table.concat(entries, ",") .. "}"
end
return Layout
