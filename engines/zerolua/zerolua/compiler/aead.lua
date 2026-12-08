local Aead = {}

local function band(a, b)
    if bit then return bit.band(a, b) end
    if bit32 then return bit32.band(a, b) end
    local f = load(string.char(114, 101, 116, 117, 114, 110, 32, 102, 117, 110, 99, 116, 105, 111, 110, 40, 97, 44, 32, 98, 41, 32, 114, 101, 116, 117, 114, 110, 32, 97, 32, 38, 32, 98, 32, 101, 110, 100))
    if f then return f()(a, b) end
    error("No bit library")
end
local function bor(a, b, c, d)
    c = c or 0; d = d or 0
    if bit then return bit.bor(a, b, c, d) end
    if bit32 then return bit32.bor(a, b, c, d) end
    local f = load(string.char(114, 101, 116, 117, 114, 110, 32, 102, 117, 110, 99, 116, 105, 111, 110, 40, 97, 44, 32, 98, 44, 32, 99, 44, 32, 100, 41, 32, 114, 101, 116, 117, 114, 110, 32, 97, 32, 124, 32, 98, 32, 124, 32, 99, 32, 124, 32, 100, 32, 101, 110, 100))
    if f then return f()(a, b, c, d) end
    error("No bit library")
end
local function bxor(a, b, c, d)
    c = c or 0; d = d or 0
    if bit then return bit.bxor(a, b, c, d) end
    if bit32 then return bit32.bxor(a, b, c, d) end
    local f = load(string.char(114, 101, 116, 117, 114, 110, 32, 102, 117, 110, 99, 116, 105, 111, 110, 40, 97, 44, 32, 98, 44, 32, 99, 44, 32, 100, 41, 32, 114, 101, 116, 117, 114, 110, 32, 97, 32, 126, 32, 98, 32, 126, 32, 99, 32, 126, 32, 100, 32, 101, 110, 100))
    if f then return f()(a, b, c, d) end
    error("No bit library")
end
local function lshift(a, b)
    if bit then return bit.lshift(a, b) end
    if bit32 then return bit32.lshift(a, b) end
    local f = load(string.char(114, 101, 116, 117, 114, 110, 32, 102, 117, 110, 99, 116, 105, 111, 110, 40, 97, 44, 32, 98, 41, 32, 114, 101, 116, 117, 114, 110, 32, 97, 32, 60, 60, 32, 98, 32, 101, 110, 100))
    if f then return f()(a, b) end
    error("No bit library")
end
local function rshift(a, b)
    if bit then return bit.rshift(a, b) end
    if bit32 then return bit32.rshift(a, b) end
    local f = load(string.char(114, 101, 116, 117, 114, 110, 32, 102, 117, 110, 99, 116, 105, 111, 110, 40, 97, 44, 32, 98, 41, 32, 114, 101, 116, 117, 114, 110, 32, 97, 32, 62, 62, 32, 98, 32, 101, 110, 100))
    if f then return f()(a, b) end
    error("No bit library")
end
local function lrotate(a, b)
    if bit then return bit.lrotate(a, b) end
    if bit32 then return bit32.lrotate(a, b) end
    local f = load(string.char(114, 101, 116, 117, 114, 110, 32, 102, 117, 110, 99, 116, 105, 111, 110, 40, 97, 44, 32, 98, 41, 32, 114, 101, 116, 117, 114, 110, 32, 40, 40, 97, 32, 60, 60, 32, 98, 41, 32, 124, 32, 40, 97, 32, 62, 62, 32, 40, 51, 50, 32, 45, 32, 98, 41, 41, 41, 32, 38, 32, 48, 120, 70, 70, 70, 70, 70, 70, 70, 70, 32, 101, 110, 100))
    if f then return f()(a, b) end
    error("No bit library")
end
local function add(a, b)
    return (a + b) % 4294967296
end

local function bytes_to_words(str, start_idx, len)
    local words = {}
    for i = 0, (len/4)-1 do
        local b1, b2, b3, b4 = string.byte(str, start_idx + i*4, start_idx + i*4 + 3)
        b1 = b1 or 0; b2 = b2 or 0; b3 = b3 or 0; b4 = b4 or 0
        words[i+1] = bor(b1, lshift(b2, 8), lshift(b3, 16), lshift(b4, 24))
    end
    return words
end
local function words_to_bytes(words)
    local bytes = {}
    for i = 1, #words do
        local w = words[i]
        bytes[(i-1)*4 + 1] = string.char(band(w, 0xFF))
        bytes[(i-1)*4 + 2] = string.char(band(rshift(w, 8), 0xFF))
        bytes[(i-1)*4 + 3] = string.char(band(rshift(w, 16), 0xFF))
        bytes[(i-1)*4 + 4] = string.char(band(rshift(w, 24), 0xFF))
    end
    return table.concat(bytes)
end

local function chacha20_block(key, nonce, counter)
    local s = {}
    s[1] = 0x61707865; s[2] = 0x3320646e; s[3] = 0x79622d32; s[4] = 0x6b206574
    for i = 1, 8 do s[4 + i] = key[i] end
    s[13] = counter
    s[14] = nonce[1]; s[15] = nonce[2]; s[16] = nonce[3]

    for i = 1, 16 do s[i] = s[i] or 0 end
    local init = {}
    for i = 1, 16 do init[i] = s[i] end

    for i = 1, 10 do
        local function QR(a, b, c, d)
            s[a] = add(s[a], s[b]); s[d] = bxor(s[d], s[a]); s[d] = lrotate(s[d], 16)
            s[c] = add(s[c], s[d]); s[b] = bxor(s[b], s[c]); s[b] = lrotate(s[b], 12)
            s[a] = add(s[a], s[b]); s[d] = bxor(s[d], s[a]); s[d] = lrotate(s[d], 8)
            s[c] = add(s[c], s[d]); s[b] = bxor(s[b], s[c]); s[b] = lrotate(s[b], 7)
        end
        QR(1, 5,  9, 13)
        QR(2, 6, 10, 14)
        QR(3, 7, 11, 15)
        QR(4, 8, 12, 16)
        QR(1, 6, 11, 16)
        QR(2, 7, 12, 13)
        QR(3, 8,  9, 14)
        QR(4, 5, 10, 15)
    end
    for i = 1, 16 do s[i] = add(s[i], init[i]) end
    return s
end

function Aead.chacha20_crypt(key_str, nonce_str, counter, text)
    if #key_str ~= 32 then error("ChaCha20 key must be 32 bytes") end
    if #nonce_str ~= 12 then error("ChaCha20 nonce must be 12 bytes") end
    local key = bytes_to_words(key_str, 1, 32)
    local nonce = bytes_to_words(nonce_str, 1, 12)
    local out = {}
    local blocks = math.ceil(#text / 64)
    local block_idx = 1
    local text_idx = 1
    while block_idx <= blocks do
        local state = chacha20_block(key, nonce, counter)
        local keystream = words_to_bytes(state)
        local chunk_len = math.min(64, #text - text_idx + 1)
        for i = 1, chunk_len do
            table.insert(out, string.char(bxor(string.byte(text, text_idx), string.byte(keystream, i))))
            text_idx = text_idx + 1
        end
        counter = add(counter, 1)
        block_idx = block_idx + 1
    end
    return table.concat(out)
end

return Aead
