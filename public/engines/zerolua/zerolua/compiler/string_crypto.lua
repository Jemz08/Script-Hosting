-- Domain-separated string keys. Compiler and runtime share the same byte layout.
local Crypto = require("zerolua.compiler.sha256")
local StringCrypto = {}
function StringCrypto.word(n)
 n = n % 4294967296
 local b = {}; for i=1,4 do b[i]=string.char(n % 256); n=math.floor(n/256) end
 return table.concat(b)
end
function StringCrypto.context(pack)
 assert(pack and pack.stream and pack.rawPackedContext, "Missing bootstrap region context")
 local b={};for i=1,math.min(64,#pack.stream)do b[i]=string.char(pack.stream[i])end
 return StringCrypto.word(pack.rawPackedContext)..StringCrypto.word(#pack.stream)..table.concat(b)
end
function StringCrypto.derive(rootKey, salt, protoSalt)
 assert(type(rootKey)=="string" and #rootKey==32,"Missing build root key")
 return Crypto.hkdf_sha256(salt,rootKey,"ZERO/STRING/v2/"..StringCrypto.word(protoSalt),64)
end
function StringCrypto.nonce(site,index,nonceDomain)
 return StringCrypto.word(site)..StringCrypto.word(index)..StringCrypto.word(nonceDomain)
end
function StringCrypto.runtimeKdf(enableNative)
 local runtime=[================[
local _cByte,_cChar,_cRep,_cSub=string.byte,string.char,string.rep,string.sub
local _cFloor,_cInsert=math.floor,table.insert
local _cUnpack=unpack or table.unpack

-- Optional native SHA-256 acceleration; authenticate with the same HMAC/HKDF.
-- Pin the provider after reference probes. Absence keeps the portable backend.
local _cNativeSha
do
    local env=_G
    if type(getgenv)=="function" then
        local ok,value=pcall(getgenv)
        if ok and type(value)=="table" then env=value end
    end
    local provider=env and (env.crypt or env.crypto)
    local hash=type(provider)=="table" and provider.hash
    if type(hash)=="function" then
        local function digest(message)
            local value=hash(message,"sha256")
            if type(value)~="string" then return nil end
            if #value==32 then return value end
            if #value==64 and value:match("^[%x]+$")then
                return(value:gsub("..",function(x)return _cChar(tonumber(x,16))end))
            end
        end
        local function hex(value)
            return type(value)=="string" and(value:gsub(".",function(c)return string.format("%02x",_cByte(c))end))
        end
        local vectors={
            {"","e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
            {"abc","ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
            {_cRep("a",64),"ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"},
        }
        local valid=true
        for i=1,#vectors do
            local ok,value=pcall(digest,vectors[i][1])
            if not ok or hex(value)~=vectors[i][2]then valid=false;break end
        end
        if valid then
            _cNativeSha=function(message)
                local ok,value=pcall(digest,message)
                if not ok or not value then _failProtection()end
                return value
            end
        end
    end
end

local band, bor, bxor, lshift, rshift = band, bor, bxor, lshift, rshift
local function bnot(x) return 4294967295 - x end
local rrotate = (bit32 and bit32.rrotate) or (bit and bit.ror) or function(x,n) return bor(rshift(x,n),lshift(x,32-n)) end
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

local function sha256(s, initial, prefixBytes, rawState)
    if _cNativeSha and not initial and not rawState and not prefixBytes then return _cNativeSha(s)end
    if not rawState then
        local len=#s
        local bits=(len+(prefixBytes or 0))*8
        local bytes=""
        for i=1,8 do bytes=_cChar(bits%256)..bytes;bits=_cFloor(bits/256)end
        s=s.."\128".._cRep("\0",63-(len+8)%64)..bytes
    end
    local h = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 }
    if initial then for i=1,8 do h[i]=initial[i] end end
    local w = {}
    for position=1,#s,64 do
        for i=1,16 do
            local a,b,c,d=_cByte(s,position+(i-1)*4,position+(i-1)*4+3)
            w[i]=bor(lshift(a,24),lshift(b,16),lshift(c,8),d)
        end
        for i = 17, 64 do
            local s0 = bxor(rrotate(w[i-15], 7), rrotate(w[i-15], 18), rshift(w[i-15], 3))
            local s1 = bxor(rrotate(w[i-2], 17), rrotate(w[i-2], 19), rshift(w[i-2], 10))
            w[i] = (w[i-16] + s0 + w[i-7] + s1) % 4294967296
        end
        local a, b, c, d, e, f, g, hh = h[1], h[2], h[3], h[4], h[5], h[6], h[7], h[8]
        for i = 1, 64 do
            local s1 = bxor(rrotate(e, 6), rrotate(e, 11), rrotate(e, 25))
            local ch = bxor(g, band(e, bxor(f, g)))
            local temp1 = (hh + s1 + ch + k[i] + w[i]) % 4294967296
            local s0 = bxor(rrotate(a, 2), rrotate(a, 13), rrotate(a, 22))
            local maj = bxor(band(a, b), band(c, bxor(a, b)))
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
    if rawState then return h end
    local result = {}
    for i = 1, 8 do
        local val = h[i]
        for j = 1, 4 do
            result[#result+1] = band(rshift(val, 24), 0xFF)
            val = lshift(val, 8)
        end
    end
    return _cChar(_cUnpack(result,1,32))
end

local function prepare_hmac(key)
    if #key > 64 then key = sha256(key) end
    key = key .. _cRep("\0", 64 - #key)
    local o_key_pad = ""
    local i_key_pad = ""
    for i = 1, 64 do
        local b = _cByte(key, i)
        o_key_pad = o_key_pad .. _cChar(bxor(b, 0x5c))
        i_key_pad = i_key_pad .. _cChar(bxor(b, 0x36))
    end
    if _cNativeSha then
        return function(msg)return _cNativeSha(o_key_pad.._cNativeSha(i_key_pad..msg))end
    end
    local inner = sha256(i_key_pad,nil,0,true)
    local outer = sha256(o_key_pad,nil,0,true)
    return function(msg) return sha256(sha256(msg,inner,64),outer,64) end
end

local function hmac_sha256(key,msg) return prepare_hmac(key)(msg) end

local function hkdf_sha256(salt, ikm, info, length)
    local prk = hmac_sha256(salt or _cRep("\0", 32), ikm)
    local expand = prepare_hmac(prk)
    local t = ""
    local okm = ""
    local i = 1
    while #okm < length do
        t = expand(t .. info .. _cChar(i))
        okm = okm .. t
        i = i + 1
    end
    return _cSub(okm, 1, length)
end

return {
    sha256 = sha256,
    hmac_sha256 = hmac_sha256,
    prepare_hmac = prepare_hmac,
    hkdf_sha256 = hkdf_sha256,
}

]================]
 if not enableNative then
  local first=assert(runtime:find("-- Optional native SHA-256",1,true))
  local last=assert(runtime:find("local band, bor, bxor, lshift, rshift =",first,true))
  runtime=runtime:sub(1,first-1).."local _cNativeSha\n"..runtime:sub(last)
 end
 return runtime
end
return StringCrypto
