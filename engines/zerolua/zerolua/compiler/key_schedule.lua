-- This Script is Part of the Zero Lua Obfuscator v4.1
--
-- key_schedule.lua
--
-- Hierarchical Ephemeral Key Derivation & Polymorphic Mapping Engine for Zero Lua v4.1.
-- Multi-tier hierarchical derivation:
-- Build Material -> Prototype Key -> Region Seed -> Stream Key -> Recipe Seed -> Register Layout Seed
-- Plus: Polymorphic Per-Build ALU and Capability Token Permutation Engines.

local RandomDomains = require("zerolua.random_domains")
local StreamEncoder = require("zerolua.compiler.stream_encoder")
local RuntimeFingerprint = require("zerolua.compiler.runtime_fingerprint")

local KeySchedule = {}

-- 32-bit Non-Linear Integer Avalanche Mixer (SplitMix32/Murmur-style bit diffusion)
local function _mix32(h)
	h = (h or 0) % 4294967296
	h = ((h * 51831 + ((h % 65536) * 34283 % 65536) * 65536) + (math.floor(h / 65536) * 3266489917) + 374761393) % 4294967296
	h = ((h * 44605 + ((h % 65536) * 49842 % 65536) * 65536) + (math.floor(h / 32768) * 668265263) + 1013904223) % 4294967296
	h = ((h * 31153 + ((h % 65536) * 40503 % 65536) * 65536) + (math.floor(h / 65536) * 2246822519) + 214013) % 4294967296
	return h
end
KeySchedule.mix32 = _mix32

-- Fixed-size binary nonce words: domain separator + full 32-bit values, never truncated text prefixes.
local function nonceWord(value)
	local v = tonumber(value) or 0
	if v < 0 then v = -v end
	v = math.floor(v) % 4294967296
	return string.char(v % 256, math.floor(v / 256) % 256, math.floor(v / 65536) % 256, math.floor(v / 16777216) % 256)
end
KeySchedule.nonceWord = nonceWord

function KeySchedule.generateKeyMaterial(seed)
	seed = tonumber(seed) or 1337
	local numSeed = seed
	local keysRng = RandomDomains.get("KEYS")
	local function rng32()
		if keysRng and keysRng.random then
			return keysRng:random(100000000, 2147483640)
		end
		return math.random(100000000, 2147483640)
	end

	-- 128-bit combined root entropy (4 x 32-bit random words)
	local w1 = rng32()
	local w2 = rng32()
	local w3 = rng32()
	local w4 = rng32()

	local baseSalt = (w1 % 2147000000) + 10000
	local buildEntropy = (w2 % 2147000000) + 1
	local mode = (w3 % 3) + 1

	local STATE_PRIMES = { 16777213, 16777199, 16777141, 16777093, 16777087, 16777067, 16777039, 16776989 }
	local stateMod = STATE_PRIMES[((baseSalt + numSeed + w4) % #STATE_PRIMES) + 1]
	local alphabet = StreamEncoder.getPermutedAlphabet(baseSalt, stateMod)

	-- Generate genuine 32-byte cryptographically dispersed root key using host & domain entropy
	local rootBytes = {}
	local rState = (w1 + (w2 * 16807 + w3 * 31 + w4 * 1013904223 + (seed or 1337) * 65537)) % 4294967296
	for i = 1, 32 do
		rState = (rState * 1103515245 + 12345 + (i * 37)) % 4294967296
		rootBytes[i] = string.char(((math.floor(rState / 65536) + (rState % 256) + (w1 % 256) + i * 17) % 256))
	end
	local rootKey = table.concat(rootBytes)

	-- P9: build-bound runtime fingerprint. The emitted artifact replays this rolling commitment
	-- over a masked per-build anchor + the root key, so every domain separator below is a runtime
	-- value rather than a published literal (audit finding T2).
	local fingerprint = RuntimeFingerprint.compute({
		entropy128 = { w1, w2, w3, w4 },
		seed = seed or 1337,
		rootKey = rootKey,
	})

	return {
		baseSalt = baseSalt,
		buildEntropy = buildEntropy,
		mode = mode,
		seed = seed or 1337,
		alphabet = alphabet,
		stateMod = stateMod,
		entropy128 = { w1, w2, w3, w4 },
		rootKey = rootKey,
		fingerprint = fingerprint,
	}
end

-- Hierarchical Tier 1: Prototype Key Derivation (Non-Linear PRF Avalanche)
-- P9: the nonce domain separator is the build's runtime fingerprint role word, not a literal.
function KeySchedule.runtimeDomain(material, roleName)
	return RuntimeFingerprint.roleWord(material, roleName)
end

function KeySchedule.deriveProtoKey(material, protoSalt, streamSalt, mode)
	protoSalt = protoSalt or 17
	streamSalt = streamSalt or 31
	local Aead = require("zerolua.compiler.aead")
	local nonce = nonceWord(RuntimeFingerprint.roleWord(material, "proto")) .. nonceWord(protoSalt) .. nonceWord(streamSalt)
	local rootKey = material.rootKey
	if not rootKey or #rootKey ~= 32 then rootKey = string.rep('\0', 32) end
	local out = Aead.chacha20_crypt(rootKey, nonce, 0, string.rep('\0', 32))
	local k1, k2, k3, k4 = string.byte(out, 1, 4)
	return { k1, k2, k3, k4 }
end

-- Hierarchical Tier 2: Region Seed Derivation
function KeySchedule.deriveRegionKey(protoKey, regionSalt, mode)
	protoKey = protoKey or { 17, 31, 53, 97 }
	regionSalt = regionSalt or 7
	local pk0 = (protoKey[1] * 16777213 + protoKey[2] * 65537 + protoKey[3] * 257 + protoKey[4]) % 4294967296
	local h = _mix32(pk0 + regionSalt * 1013904223)
	local k1 = h % 256
	local k2 = math.floor(h / 256) % 256
	local k3 = math.floor(h / 65536) % 256
	local k4 = math.floor(h / 16777216) % 256
	return { k1, k2, k3, k4 }
end

-- Hierarchical Tier 3: Recipe Seed Derivation
function KeySchedule.deriveRecipeSeed(protoKey, opIndex)
	protoKey = protoKey or { 17, 31, 53, 97 }
	opIndex = opIndex or 1
	local pk0 = (protoKey[1] * 16777213 + protoKey[2] * 65537 + protoKey[3] * 257 + protoKey[4]) % 4294967296
	local h = _mix32(pk0 + opIndex * 2246822519)
	return h % 65536
end

-- Hierarchical Tier 4: Register Layout Seed Derivation
function KeySchedule.deriveRegisterLayoutSeed(protoKey, regionId)
	protoKey = protoKey or { 17, 31, 53, 97 }
	regionId = regionId or 0
	local pk0 = (protoKey[3] * 16777213 + protoKey[4] * 65537 + protoKey[1] * 257 + protoKey[2]) % 4294967296
	local h = _mix32(pk0 + regionId * 3266489917)
	return h % 65536
end

-- Â§3.1: Dynamic Per-Prototype ALU Token Permutation Derivation
function KeySchedule.deriveAluMap(protoKey, seed)
	protoKey = protoKey or { 17, 31, 53, 97 }
	seed = tonumber(seed) or 1337
	local pk0 = (protoKey[1] * 16777213 + protoKey[2] * 65537 + seed * 257) % 4294967296
	local entropy = _mix32(pk0) % 65536

	local ops = { "ADD", "ADD_K", "SUB", "MUL", "DIV", "MOD", "POW", "UNM", "NOT", "LEN", "CONCAT" }
	local slots = {}
	for i = 1, #ops do table.insert(slots, i) end

	for i = #slots, 2, -1 do
		local j = ((entropy * 17 + i * 37) % i) + 1
		slots[i], slots[j] = slots[j], slots[i]
		entropy = (entropy * 53 + 71) % 65536
	end

	local kernels = {
		ADD = function(b, c) if type(b) == "number" and type(c) == "number" then return b - (-c) else return b + c end end,
		ADD_K = function(b, c) if type(b) == "number" and type(c) == "number" then return b - (-c) else return b + c end end,
		SUB = function(b, c) return b - c end,
		MUL = function(b, c) return b * c end,
		DIV = function(b, c) return b / c end,
		MOD = function(b, c) return b % c end,
		POW = function(b, c) return b ^ c end,
		UNM = function(b, c) return -b end,
		NOT = function(b, c) return (b == nil or b == false) end,
		LEN = function(b, c) return (b ~= nil and #b) or 0 end,
		CONCAT = function(b, c) return tostring(b or "") .. tostring(c or "") end,
	}

	local map = {}
	for i, op in ipairs(ops) do
		local slot = slots[i]
		map[op] = slot
		map[slot] = kernels[op]
	end
	return map
end

-- Â§3.2: Dynamic Per-Prototype Host Capability Token Permutation Derivation
function KeySchedule.deriveCapMap(protoKey, seed)
	protoKey = protoKey or { 17, 31, 53, 97 }
	seed = tonumber(seed) or 1337
	local pk0 = (protoKey[3] * 16777213 + protoKey[4] * 65537 + seed * 257) % 4294967296
	local entropy = _mix32(pk0) % 65536

	local caps = { "INVOKE", "CLOSURE", "RESOLVE_ENV", "VARARG", "CONSTANT", "SET_ENV", "NEW_TABLE" }
	local slots = {}
	for i = 1, #caps do table.insert(slots, i) end

	for i = #slots, 2, -1 do
		local j = ((entropy * 29 + i * 41) % i) + 1
		slots[i], slots[j] = slots[j], slots[i]
		entropy = (entropy * 61 + 83) % 65536
	end

	local map = {}
	for i, cap in ipairs(caps) do
		map[cap] = slots[i]
		map[slots[i]] = cap
	end
	return map
end

-- Â§12.1: Domain Separation Constants
KeySchedule.DOMAINS = {
	BUILD = 1,
	VM = 2,
	KEYS = 3,
	STRING = 4,
	CONSTANT = 5,
	REGISTER = 6,
	GRAPH = 7,
	DISPATCH = 8,
	SEMANTIC = 9,
	REGION = 10,
	CAPABILITY = 11,
	INTEGRITY = 12
}

-- Â§12.1: Domain-Specific Key Material Derivation
function KeySchedule.deriveDomainKey(material, domainName, context)
	local domainId = KeySchedule.DOMAINS[domainName] or 1
	local salt = (material and material.baseSalt) or 54321
	local entropy = (material and material.buildEntropy) or 101
	context = context or 0

	local seed0 = (domainId * 1664525 + salt * 1013904223 + context * 374761393 + entropy * 214013) % 4294967296
	local h = _mix32(seed0)
	local k1 = h % 256
	local k2 = math.floor(h / 256) % 256
	local k3 = math.floor(h / 65536) % 256
	local k4 = math.floor(h / 16777216) % 256
	return { k1, k2, k3, k4 }
end

-- Â§12.2: Context-Bound Semantic Binding Key Derivation
function KeySchedule.deriveSemanticBindingKey(protoKey, regionId, semanticClass)
	protoKey = protoKey or { 17, 31, 53, 97 }
	regionId = regionId or 0
	local classSalt = 1
	if type(semanticClass) == "string" then
		for i = 1, #semanticClass do
			classSalt = (classSalt * 31 + string.byte(semanticClass, i)) % 65536
		end
	elseif type(semanticClass) == "number" then
		classSalt = semanticClass % 65536
	end

	local pk0 = (protoKey[1] * 16777213 + protoKey[2] * 65537 + protoKey[3] * 257 + protoKey[4]) % 4294967296
	local seed0 = (pk0 + regionId * 1013904223 + classSalt * 2246822519) % 4294967296
	local h = _mix32(seed0)
	local k1 = h % 256
	local k2 = math.floor(h / 256) % 256
	local k3 = math.floor(h / 65536) % 256
	local k4 = math.floor(h / 16777216) % 256
	return { k1, k2, k3, k4 }
end

-- Â§12.2: Context-Bound PRF Key Construction
function KeySchedule.deriveContextKey(material, domainName, protoId, regionId, slot)
	local domainId = KeySchedule.DOMAINS[domainName] or 1
	local salt = (material and material.baseSalt) or 54321
	local entropy = (material and material.buildEntropy) or 101
	protoId = protoId or 0
	regionId = regionId or 0
	slot = slot or 0

	local seed0 = (salt * 1664525 + protoId * 1013904223 + regionId * 374761393 + slot * 2246822519 + domainId * 3266489917 + entropy) % 4294967296
	local h = _mix32(seed0)
	local k1 = h % 256
	local k2 = math.floor(h / 256) % 256
	local k3 = math.floor(h / 65536) % 256
	local k4 = math.floor(h / 16777216) % 256
	return { k1, k2, k3, k4 }
end

-- Â§12.3: Non-Linear 8-bit Keyed Dispatch Token Permutation (Balanced 4-Round Feistel PRF)
function KeySchedule.getDispatchToken(opVal, keyMaterial, seed)
	local salt = (keyMaterial and keyMaterial.baseSalt) or 54321
	local entropy = (keyMaterial and keyMaterial.buildEntropy) or 101
	seed = tonumber(seed) or 1337
	opVal = (tonumber(opVal) or 0) % 256

	local l = math.floor(opVal / 16) % 16
	local r = opVal % 16
	local k0 = (salt * 1664525 + seed * 1013904223 + entropy * 374761393) % 4294967296

	-- Round 1
	local f1 = _mix32(k0 + r * 2246822519 + 1) % 16
	l = (l + f1) % 16
	-- Round 2
	local f2 = _mix32(k0 + l * 3266489917 + 2) % 16
	r = (r + f2) % 16
	-- Round 3
	local f3 = _mix32(k0 + r * 2654435761 + 3) % 16
	l = (l + f3) % 16
	-- Round 4
	local f4 = _mix32(k0 + l * 1013904223 + 4) % 16
	r = (r + f4) % 16

	return (l * 16 + r)
end

return KeySchedule
