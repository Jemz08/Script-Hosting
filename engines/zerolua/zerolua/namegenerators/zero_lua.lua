-- Zero Lua symbol generator. Build-time only; no generated runtime work.
-- Source-bound alphabets use a private PRNG and leave security RNG streams intact.
local Crypto = require("zerolua.compiler.sha256")
local first, rest = {}, {}
local multiplier, offset = 1, 0
local function chars(s)
    local a = {}
    for i = 1, #s do a[i] = string.sub(s, i, i) end
    return a
end
local function prepare(_, pipeline)
    local digest = Crypto.sha256("ZERO/SYMBOL/v2/" .. tostring(pipeline and pipeline.SeedString or "") .. (pipeline and pipeline._symbolDigest or ""))
    local state = 1
    for i = 1, 16 do state = (state * 131 + string.byte(digest, i)) % 2147483647 end
    if state == 0 then state = 1 end
    local function shuffle(a)
        for i = #a, 2, -1 do
            state = (state * 16807) % 2147483647
            local j = state % i + 1
            a[i], a[j] = a[j], a[i]
        end
        return a
    end
    multiplier = (state % 32768) * 2 + 1
    offset = 0
    for i = 17, 24 do offset = (offset * 131 + string.byte(digest, i)) % 4294967296 end
    first = shuffle(chars("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"))
    rest = shuffle(chars("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"))
end
local function generateName(id)
    assert(type(id) == "number" and id >= 0 and id % 1 == 0, "Invalid symbol id")
    assert(id < 4294967296, "Symbol namespace exhausted")
    -- Odd affine permutation is bijective modulo 2^32; exact below 2^48.
    -- It changes enumeration and length without consuming runtime CPU.
    id = (id * multiplier + offset) % 4294967296
    local length, capacity = 1, #first
    while id >= capacity do id = id - capacity; length = length + 1; capacity = capacity * #rest end
    local factor = (#rest) ^ (length - 1)
    local out = {first[math.floor(id / factor) + 1]}
    id = id % factor
    for i = 2, length do
        factor = factor / #rest
        out[i] = rest[math.floor(id / factor) + 1]
        id = id % factor
    end
    return table.concat(out)
end
return {prepare = prepare, generateName = generateName, sourceBound = true}
