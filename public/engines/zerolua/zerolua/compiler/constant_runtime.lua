-- This Script is Part of the Zero Lua Obfuscator v9.5
--
-- constant_runtime.lua
--
-- On-Demand Context-Bound Multi-Family Constant Synthesizer for Zero Lua v9.5.
-- Eliminates universal index-based constant resolution by requiring use-site context,
-- region identity, and prototype material for reconstruction.
-- Integrates Poison Traps for out-of-order queries and 4 non-linear cipher families.

local ConstantRuntime = {}

local Aead
local okAead, modAead = pcall(require, "zerolua.compiler.aead")
if okAead and modAead then
	Aead = modAead
else
	Aead = {}
	local function band(a, b)
		if bit then return bit.band(a, b) end
		if bit32 then return bit32.band(a, b) end
		local f = load("return function(a, b) return a & b end")
		if f then return f()(a, b) end
		return 0
	end
	local function bor(a, b, c, d)
		c = c or 0; d = d or 0
		if bit then return bit.bor(a, b, c, d) end
		if bit32 then return bit32.bor(a, b, c, d) end
		local f = load("return function(a, b, c, d) return a | b | c | d end")
		if f then return f()(a, b, c, d) end
		return 0
	end
	local function bxor(a, b, c, d)
		c = c or 0; d = d or 0
		if bit then return bit.bxor(a, b, c, d) end
		if bit32 then return bit32.bxor(a, b, c, d) end
		local f = load("return function(a, b, c, d) return a ~ b ~ c ~ d end")
		if f then return f()(a, b, c, d) end
		return 0
	end
	local function lshift(a, b)
		if bit then return bit.lshift(a, b) end
		if bit32 then return bit32.lshift(a, b) end
		local f = load("return function(a, b) return a << b end")
		if f then return f()(a, b) end
		return 0
	end
	local function rshift(a, b)
		if bit then return bit.rshift(a, b) end
		if bit32 then return bit32.rshift(a, b) end
		local f = load("return function(a, b) return a >> b end")
		if f then return f()(a, b) end
		return 0
	end
	local function lrotate(a, b)
		if bit then return bit.lrotate(a, b) end
		if bit32 then return bit32.lrotate(a, b) end
		local f = load("return function(a, b) return ((a << b) | (a >> (32 - b))) & 0xFFFFFFFF end")
		if f then return f()(a, b) end
		return 0
	end
	local function add(a, b) return (a + b) % 4294967296 end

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
end

-- Fixed-size binary nonce words: domain separator + full 32-bit values, never truncated text prefixes.
local function nonceWord(value)
	local v = tonumber(value) or 0
	if v < 0 then v = -v end
	v = math.floor(v) % 4294967296
	return string.char(v % 256, math.floor(v / 256) % 256, math.floor(v / 65536) % 256, math.floor(v / 16777216) % 256)
end

local NONCE_KEY_DOMAIN_ROLE = "poolKey"
local NONCE_MSG_DOMAIN_ROLE = "poolMsg"
local RECIPE_KEY_DOMAIN_ROLE = "recipeKey"
local RECIPE_MSG_DOMAIN_ROLE = "recipeMsg"

-- P9: the published domain literals (0x53545253 / 0x4E4D5347 / 0x4F50454B / 0x4F504D53) are gone.
-- Every production path now receives the build's runtime fingerprint domains
-- (`RuntimeFingerprint.roleMap(keyMaterial)`). The two legacy values below exist only so the
-- pre-P9 test helpers (`synthesizeConstant` / `encodeUseSiteConstant`, which have no production
-- caller) keep their old behaviour when no domains are supplied.
ConstantRuntime.LEGACY_DOMAINS = {
	poolKey = 0x53545253,
	poolMsg = 0x4E4D5347,
	recipeKey = 0x4F50454B,
	recipeMsg = 0x4F504D53,
}

local function requireDomains(domains, what)
	if type(domains) ~= "table" or type(domains.poolKey) ~= "number" or type(domains.poolMsg) ~= "number"
		or type(domains.recipeKey) ~= "number" or type(domains.recipeMsg) ~= "number" then
		error("[ZeroLua:P09] " .. tostring(what) .. " requires the runtime fingerprint domain set", 3)
	end
	return domains
end

local function deriveUseSiteNonces(useSiteToken, protoSalt, domains)
	domains = requireDomains(domains, "use-site nonce derivation")
	local key = nonceWord(domains[NONCE_KEY_DOMAIN_ROLE]) .. nonceWord(useSiteToken) .. nonceWord(protoSalt)
	local msg = nonceWord(domains[NONCE_MSG_DOMAIN_ROLE]) .. nonceWord(useSiteToken) .. nonceWord(protoSalt)
	return key, msg
end

-- Compile-time helpers shared with string_fragmenter and the K serializer (v3).
function ConstantRuntime.nonceWord(value)
	return nonceWord(value)
end

function ConstantRuntime.deriveRecipeNonces(poolIndex, regionId, siteOffset, kind, protoSalt, bodyLen, domains, execBind)
	-- The consumer tuple (region, site, kind) is folded into the key nonce together with the
	-- pool index, so an entry can only be opened from the exact site that consumes it.
	-- P9: both domain separators are build fingerprint role words, not published literals.
	-- P7: `execBind` is the execution-bound material of the consuming region (wire commitment +
	-- load-bearing guard word). It is REQUIRED: without it the tuple would be reproducible by
	-- metadata-only tooling, which is exactly what P7 exists to prevent.
	domains = requireDomains(domains, "recipe nonce derivation")
	if type(execBind) ~= "number" then
		error("[ZeroLua:P7] recipe v4 opening requires the execution-bound region material", 3)
	end
	local tuple = (poolIndex * 31 + (regionId or 0) * 17 + (siteOffset or 0) * 7 + (kind or 0) * 3 + execBind * 13) % 4294967296
	local keyNonce = nonceWord(domains[RECIPE_KEY_DOMAIN_ROLE]) .. nonceWord(tuple) .. nonceWord(protoSalt or 0)
	local msgNonce = nonceWord(domains[RECIPE_MSG_DOMAIN_ROLE]) .. nonceWord(poolIndex) .. nonceWord(bodyLen or 0)
	return keyNonce, msgNonce
end

function ConstantRuntime.encryptRecipeV3(plaintext, poolIndex, regionId, siteOffset, kind, protoSalt, rootKey, domains, execBind)
	if type(rootKey) ~= "string" or #rootKey < 32 then
		error("[ZeroLua:P08] recipe v4 requires the build root key", 2)
	end
	poolIndex = tonumber(poolIndex)
	if not poolIndex or poolIndex % 1 ~= 0 or poolIndex < 1 then
		error("[ZeroLua:P08] recipe v4 requires a valid pool index", 2)
	end
	local keyNonce, msgNonce = ConstantRuntime.deriveRecipeNonces(poolIndex, regionId, siteOffset, kind, protoSalt, #plaintext, domains, execBind)
	local stringKey = Aead.chacha20_crypt(string.sub(rootKey, 1, 32), keyNonce, 0, string.rep(string.char(0), 32))
	return Aead.chacha20_crypt(stringKey, msgNonce, 0, plaintext)
end

function ConstantRuntime.generateRuntimeDecoder(baseSalt, protoKeyVar, cacheCapacity, profileBuild, b85DecodeName, nonceWordName, gateName, integrityFrag, integrityPeer, integrityExpect, domainExprs)
	assert(type(nonceWordName) == "string" and #nonceWordName > 0, "nonceWordName is required")
	-- P9: the nonce domain separators are emitted as runtime expressions over the build
	-- fingerprint local, never as published literals. A missing set is a hard error, not a
	-- silent fallback to the pre-P9 constants.
	if type(domainExprs) ~= "table" or type(domainExprs.recipeKey) ~= "string" or type(domainExprs.recipeMsg) ~= "string"
		or type(domainExprs.poolKey) ~= "string" or type(domainExprs.poolMsg) ~= "string" then
		error("[ZeroLua:P09] runtime constant decoder requires fingerprint domain expressions", 2)
	end
	cacheCapacity = math.max(0, math.min(8192, math.floor(cacheCapacity or 4096)))

	-- P5: cross-module integrity fragment. The value is derived at compile time from the
	-- build key material and is only consistent with the fragment the VM segment carries;
	-- swapping either segment (or a decoder from another build) fails this check.
	local integrityCode = ""
	if integrityFrag ~= nil and integrityPeer ~= nil and integrityExpect ~= nil then
		integrityCode = "	local _xiSelf = " .. tostring(math.floor(integrityFrag))
			.. " local _xiPeer = " .. tostring(math.floor(integrityPeer)) .. "\n"
			.. "	if ((_xiSelf * 31 + _xiPeer * 17) % 4294967291) ~= " .. tostring(math.floor(integrityExpect))
			.. " then error(\"[ZeroLua:P09]\", 0) end\n"
	end
	
	local gateCode = (type(gateName) == "string" and #gateName > 0) and ("\t\tif not " .. gateName .. "(_gP, _gR, _gS, _gX, _gK) then error(\"[ZeroLua:P05]\", 0) end\n") or ""
	local telemetryCode = profileBuild and "\n\t\tif _telemetry then _telemetry.constantMisses = (_telemetry.constantMisses or 0) + 1 end\n" or ""
	
	return [[
	local _cCacheStore = setmetatable({}, { __mode = "k" })
	local _cCacheCap = ]] .. tostring(cacheCapacity) .. [[
]] .. integrityCode .. [[	local _hasBuf = (buffer ~= nil and buffer.create ~= nil and buffer.writeu8 ~= nil and buffer.readstring ~= nil)
	local _strScratchBuf = _hasBuf and buffer.create(4096) or nil
	local _strPartsScratch = {}

	local function _synthesizeConstant(entry, useSiteToken, protoKey, baseSalt, regionContext, protoSalt, bcNode, _gP, _gR, _gS, _gX, _gK, _oS, _execBind)
]] .. gateCode .. [[		if not entry then return nil end
		
		local _isRcp = (type(entry) == "table" and entry[1] == true)
		if type(entry) ~= "string" and not _isRcp then return entry end
		
		local _cacheKey = _isRcp and entry[2] or entry
		local _protoCache = _cCacheStore[bcNode or _cacheKey]
		if not _protoCache then
			_protoCache = { cache = {}, ring = {}, bytes = 0 }
			_cCacheStore[bcNode or _cacheKey] = _protoCache
		end
		
		local _regSalt = regionContext or 0
		local _pSalt = protoSalt or 0
		local _cached = _protoCache.cache[_cacheKey]
		if _cached ~= nil and _cached[1] == (useSiteToken or 1) and _cached[2] == _regSalt and _cached[3] == _pSalt then return _cached[4] end
		]] .. telemetryCode .. [[
		local _b85DecodeName = ]] .. (b85DecodeName or "nil") .. [[

		local _res
		
		if _isRcp then
			-- Recipe format v4: per-consumer bodies. The entry publishes ciphertext per site;
			-- the opening key is bound to the consumer tuple (region, site, kind) that the
			-- runtime is currently executing, so a copied entry cannot be opened elsewhere.
			if entry[7] ~= 4 then error("[ZeroLua:P08]", 0) end
			-- The entry publishes neither the opening seed nor the site <-> body mapping:
			-- the site policy states which body this consumer may open (_oS), and the key is
			-- still bound to the live consumer tuple (_gR, _gS, _gK).
			local _bodies, _lens = entry[4], entry[5]
			if type(_bodies) ~= "table" or type(_lens) ~= "table" or #_lens == 0 then error("[ZeroLua:P08]", 0) end
			local _slot = _oS
			if type(_slot) ~= "number" or _slot % 1 ~= 0 or _slot < 1 or _slot > #_bodies then error("[ZeroLua:P08]", 0) end
			local _body = _bodies[_slot]
			if type(_body) ~= "string" or #_body == 0 then error("[ZeroLua:P08]", 0) end
			local _poolIdx = useSiteToken
			if type(_poolIdx) ~= "number" or _poolIdx % 1 ~= 0 or _poolIdx < 1 then error("[ZeroLua:P08]", 0) end
			-- P7: the opening tuple carries the region's execution-bound material. A missing or
			-- non-numeric value is a hard fail-closed error, never a silent wrong plaintext.
			if type(_execBind) ~= "number" then error("[ZeroLua:P7]", 0) end
			local _mix = (_poolIdx * 31 + (_gR or 0) * 17 + (_gS or 0) * 7 + (_gK or 0) * 3 + _execBind * 13) % 4294967296
			local _nonceOpenK = ]] .. nonceWordName .. [[(]] .. domainExprs.recipeKey .. [[) .. ]] .. nonceWordName .. [[(_mix) .. ]] .. nonceWordName .. [[(_pSalt)
			local _openKey = chacha20_crypt(_rootKey, _nonceOpenK, 0, string.rep(string.char(0), 32))
			local _nonceOpenM = ]] .. nonceWordName .. [[(]] .. domainExprs.recipeMsg .. [[) .. ]] .. nonceWordName .. [[(_poolIdx) .. ]] .. nonceWordName .. [[(#_body)
			local _plain = chacha20_crypt(_openKey, _nonceOpenM, 0, _body)
			local _strParts = {}
			local _pos = 1
			for _i = 1, #_lens do
				local _len = _lens[_i]
				if type(_len) ~= "number" or _len % 1 ~= 0 or _len < 1 then error("[ZeroLua:P08]", 0) end
				table.insert(_strParts, string.sub(_plain, _pos, _pos + _len - 1))
				_pos = _pos + _len
			end
			if _pos <= #_plain then error("[ZeroLua:P08]", 0) end
			_res = table.concat(_strParts)
		else
			local _nonceKey = ]] .. nonceWordName .. [[(]] .. domainExprs.poolKey .. [[) .. ]] .. nonceWordName .. [[(useSiteToken) .. ]] .. nonceWordName .. [[(_pSalt)
			local _stringKey = chacha20_crypt(_rootKey, _nonceKey, 0, string.rep("\0", 32))
			local _nonceMsg = ]] .. nonceWordName .. [[(]] .. domainExprs.poolMsg .. [[) .. ]] .. nonceWordName .. [[(useSiteToken) .. ]] .. nonceWordName .. [[(_pSalt)
			local _rawEntry = (type(entry) == "string" and _b85DecodeName ~= nil) and _b85DecodeName(entry) or entry
			_res = chacha20_crypt(_stringKey, _nonceMsg, 0, _rawEntry)
		end

		if _cCacheCap > 0 and #_res <= 256 then
			local _existing = _protoCache.cache[_cacheKey]
			if _existing then
				_existing[1] = useSiteToken or 1
				_existing[2] = _regSalt
				_existing[3] = _pSalt
				_existing[4] = _res
			else
				table.insert(_protoCache.ring, _cacheKey)
				_protoCache.bytes = (_protoCache.bytes or 0) + #_res
				
				while (#_protoCache.ring > _cCacheCap) or (_protoCache.bytes > 16384) do
					local _old = table.remove(_protoCache.ring, 1)
					if _old then
						local _oldEntry = _protoCache.cache[_old]
						if _oldEntry then
							_protoCache.bytes = _protoCache.bytes - #_oldEntry[4]
						end
						_protoCache.cache[_old] = nil
					end
				end
				_protoCache.cache[_cacheKey] = { useSiteToken or 1, _regSalt, _pSalt, _res }
			end
		end
		return _res
	end
]]
end

-- Test-compatibility path only: production constants are opened by the generated runtime
-- decoder with fingerprint domain expressions. When no domain set is supplied the pre-P9
-- legacy separators are used so old harness fixtures keep working.
function ConstantRuntime.synthesizeConstant(entry, useSiteToken, protoKey, baseSalt, regionContext, protoSalt, domains)
	domains = domains or ConstantRuntime.LEGACY_DOMAINS
	if not entry then return nil end
	local _isRcp = (type(entry) == "table" and entry[1] == true)
	if type(entry) ~= "string" and not _isRcp then return entry end
	-- Mock test runner environment does not easily provide rootKey to synthesizeConstant
	-- So we just mock a zero root key
	local rootKey = string.rep("\0", 32)
	
	local _pSalt = protoSalt or 0
	local _nonceKey, _nonceMsg = deriveUseSiteNonces(useSiteToken, _pSalt, domains)
	local _stringKey = Aead.chacha20_crypt(rootKey, _nonceKey, 0, string.rep("\0", 32))
	
	return Aead.chacha20_crypt(_stringKey, _nonceMsg, 0, _isRcp and entry[2] or entry)
end

function ConstantRuntime.encodeUseSiteConstant(val, useSiteToken, protoKey, baseSalt, regionContext, protoSalt, domains)
	domains = domains or ConstantRuntime.LEGACY_DOMAINS
	if type(val) ~= "string" then return val end
	local rootKey = string.rep("\0", 32)
	
	local _pSalt = protoSalt or 0
	local _nonceKey, _nonceMsg = deriveUseSiteNonces(useSiteToken, _pSalt, domains)
	local _stringKey = Aead.chacha20_crypt(rootKey, _nonceKey, 0, string.rep("\0", 32))
	
	return Aead.chacha20_crypt(_stringKey, _nonceMsg, 0, val)
end

return ConstantRuntime