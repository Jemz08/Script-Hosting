local function band(a, b) return (a & b) & 0xFFFFFFFF end
local function bor(a, b, c, d) return (a | b | (c or 0) | (d or 0)) & 0xFFFFFFFF end
local function bxor(a, b, c) return (a ~ b ~ (c or 0)) & 0xFFFFFFFF end
local function bnot(a) return (~a) & 0xFFFFFFFF end
local function lshift(a, b) return (a << b) & 0xFFFFFFFF end
local function rshift(a, b) return ((a & 0xFFFFFFFF) >> b) & 0xFFFFFFFF end
local function rrotate(x, n) return (((x & 0xFFFFFFFF) >> n) | (x << (32 - n))) & 0xFFFFFFFF end

local k = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
}

local function str2blocks(s)
    local len = #s
    local padding = "\128" .. string.rep("\0", 63 - (len + 8) % 64)
    local len_bits = len * 8
    local len_bytes = ""
    for i = 1, 8 do
        len_bytes = string.char(band(len_bits, 0xFF)) .. len_bytes
        len_bits = math.floor(len_bits / 256)
    end
    s = s .. padding .. len_bytes
    local blocks = {}
    for i = 1, #s, 64 do
        local block = {}
        for j = 0, 15 do
            local a, b, c, d = string.byte(s, i + j*4, i + j*4 + 3)
            block[j+1] = bor(lshift(a, 24), lshift(b, 16), lshift(c, 8), d)
        end
        table.insert(blocks, block)
    end
    return blocks
end

local function sha256(s)
    local blocks = str2blocks(s)
    local h = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 }
    local w = {}
    for _, block in ipairs(blocks) do
        for i = 1, 16 do w[i] = block[i] end
        for i = 17, 64 do
            local s0 = bxor(rrotate(w[i-15], 7), rrotate(w[i-15], 18), rshift(w[i-15], 3))
            local s1 = bxor(rrotate(w[i-2], 17), rrotate(w[i-2], 19), rshift(w[i-2], 10))
            w[i] = (w[i-16] + s0 + w[i-7] + s1) % 4294967296
        end
        local a, b, c, d, e, f, g, hh = h[1], h[2], h[3], h[4], h[5], h[6], h[7], h[8]
        for i = 1, 64 do
            local s1 = bxor(rrotate(e, 6), rrotate(e, 11), rrotate(e, 25))
            local ch = bxor(band(e, f), band(bnot(e), g))
            local temp1 = (hh + s1 + ch + k[i] + w[i]) % 4294967296
            local s0 = bxor(rrotate(a, 2), rrotate(a, 13), rrotate(a, 22))
            local maj = bxor(band(a, b), band(a, c), band(b, c))
            local temp2 = (s0 + maj) % 4294967296
            hh, g, f, e, d, c, b, a = g, f, e, (d + temp1) % 4294967296, c, b, a, (temp1 + temp2) % 4294967296
        end
        h[1] = (h[1] + a) % 4294967296
        h[2] = (h[2] + b) % 4294967296
        h[3] = (h[3] + c) % 4294967296
        h[4] = (h[4] + d) % 4294967296
        h[5] = (h[5] + e) % 4294967296
        h[6] = (h[6] + f) % 4294967296
        h[7] = (h[7] + g) % 4294967296
        h[8] = (h[8] + hh) % 4294967296
    end
    local result = ""
    for i = 1, 8 do
        local val = h[i]
        for j = 1, 4 do
            result = result .. string.char(band(rshift(val, 24), 0xFF))
            val = lshift(val, 8)
        end
    end
    return result
end

local function hmac_sha256(key, msg)
    if #key > 64 then key = sha256(key) end
    key = key .. string.rep("\0", 64 - #key)
    local o_key_pad = ""
    local i_key_pad = ""
    for i = 1, 64 do
        local b = string.byte(key, i)
        o_key_pad = o_key_pad .. string.char(bxor(b, 0x5c))
        i_key_pad = i_key_pad .. string.char(bxor(b, 0x36))
    end
    return sha256(o_key_pad .. sha256(i_key_pad .. msg))
end

local function hkdf_sha256(salt, ikm, info, length)
    local prk = hmac_sha256(salt or string.rep("\0", 32), ikm)
    local t = ""
    local okm = ""
    local i = 1
    while #okm < length do
        t = hmac_sha256(prk, t .. info .. string.char(i))
        okm = okm .. t
        i = i + 1
    end
    return string.sub(okm, 1, length)
end

return {
    sha256 = sha256,
    hmac_sha256 = hmac_sha256,
    hkdf_sha256 = hkdf_sha256,
}
