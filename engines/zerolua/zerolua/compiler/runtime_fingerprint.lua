-- This Script is Part of the Zero Lua Obfuscator v10
--
-- runtime_fingerprint.lua
--
-- P9: build-bound runtime fingerprint material for the hardened VM.
--
-- The audit's T2 finding was "the constants can be folded": the ChaCha20 nonce domain words
-- (0x50524F54 / 0x4F50454B / 0x4F504D53 / 0x53545253 / 0x4E4D5347), the guard attestation tokens
-- and the integrity offsets were all plain literals, so a metadata-only attacker could derive
-- expectedSig (`SS`) by folding `~=<literal>` pairs and then read every seed out of
-- `((offset + attestSig * mult) % mod)` expressions.
--
-- This module removes the *literal* form of that material. Both the compiler and the emitted
-- artifact derive the same build fingerprint `HK` by replaying a rolling commitment over a
-- per-build anchor block whose bytes are never published in plain form (they are masked with a
-- keystream derived from the build root key). Every derived value is then a function of `HK`:
--
--   domainWord(role) = (HK * 31 + role * 7919 + 104729) % 2^32        (5 nonce domain separators)
--   guardToken       = ((baseToken * 31) + (HK % stateMod) + dom) % stateMod
--
-- Limits, stated honestly (see HARDENING_ROADMAP Â§10): the artifact is client-side, so an attacker
-- willing to decode the anchor block and replay this rolling commitment can still recover `HK`.
-- What this removes is the *cheap* path: no single literal, no foldable `~=` pair, and no
-- integrity offset that reconstructs a seed without touching the emitted bytes.

local RuntimeFingerprint = {}

RuntimeFingerprint.HASH_MOD = 4294967291
RuntimeFingerprint.WORD_MOD = 4294967296

-- Anchor size in bytes. Large enough that recovering HK requires replaying a rolling commitment
-- over real emitted material rather than folding a handful of literals.
RuntimeFingerprint.ANCHOR_BYTES = 2048

-- Role ids. They are part of the wire contract between compiler and artifact: changing a number
-- invalidates every previously built artifact.
RuntimeFingerprint.ROLES = {
	proto = 1,
	recipeKey = 2,
	recipeMsg = 3,
	poolKey = 4,
	poolMsg = 5,
}

local ROLE_STEP = 7919
local ROLE_BIAS = 104729
local MASK_BYTE_MUL = 13
local MASK_POS_MUL = 7

local function rootKeyBytes(material)
	local rk = (material and material.rootKey) or ""
	if type(rk) ~= "string" or #rk < 32 then
		local km = material or {}
		rk = tostring(km.rootKey or "")
	end
	local out = {}
	for i = 1, 32 do
		out[i] = string.byte(rk, i) or 0
	end
	return out
end

-- Deterministic per-build anchor. Derived from the 128-bit key entropy instead of drawing from
-- the shared RNG stream, so adding P9 does not shift any existing per-build draw.
function RuntimeFingerprint.anchorBytes(material)
	local w = (material and material.entropy128) or {}
	local seed = tonumber(material and material.seed) or 1337
	local s = ((w[1] or 1) * 31 + (w[2] or 2) * 17 + (w[3] or 3) * 13 + (w[4] or 4) * 7 + seed * 1013904223) % RuntimeFingerprint.WORD_MOD
	local bytes = {}
	for i = 1, RuntimeFingerprint.ANCHOR_BYTES do
		s = (s * 1103515245 + 12345 + i * 37) % RuntimeFingerprint.WORD_MOD
		bytes[i] = (math.floor(s / 65536) + (s % 256)) % 256
	end
	return bytes
end

function RuntimeFingerprint.maskAt(keys, i)
	local b = keys[((i - 1) % 32) + 1] or 0
	return (b * MASK_BYTE_MUL + i * MASK_POS_MUL) % 256
end

-- The values published in the artifact: anchor byte + position/root-key-derived mask.
function RuntimeFingerprint.emitBytes(material)
	local keys = rootKeyBytes(material)
	local bytes = RuntimeFingerprint.anchorBytes(material)
	local out = {}
	for i = 1, #bytes do
		out[i] = (bytes[i] + RuntimeFingerprint.maskAt(keys, i)) % 256
	end
	return out
end

function RuntimeFingerprint.foldBytes(bytes, h)
	local acc = h or 0
	for i = 1, #bytes do
		acc = (acc * 65599 + bytes[i] * 257 + i * 19 + 1) % RuntimeFingerprint.HASH_MOD
	end
	return acc
end

-- The fingerprint mixes the anchor bytes and then the build root key, so it is bound to key
-- material as well as to the emitted anchor block. The artifact replays exactly this sequence.
function RuntimeFingerprint.foldKeys(keys, h, startIndex)
	local acc = h or 0
	local base = (startIndex or 0)
	for i = 1, 32 do
		acc = (acc * 65599 + (keys[i] or 0) * 257 + (base + i) * 19 + 1) % RuntimeFingerprint.HASH_MOD
	end
	return acc
end

function RuntimeFingerprint.fingerprint(material)
	if material and tonumber(material.fingerprint) then
		return tonumber(material.fingerprint)
	end
	return RuntimeFingerprint.compute(material)
end

-- Same value the emitted artifact computes. Kept as one function so compiler and artifact can
-- never drift: `material.fingerprint` is always produced here.
function RuntimeFingerprint.compute(material)
	local keys = rootKeyBytes(material)
	local anchor = RuntimeFingerprint.anchorBytes(material)
	return RuntimeFingerprint.foldKeys(keys, RuntimeFingerprint.foldBytes(anchor, 0), #anchor)
end

function RuntimeFingerprint.word(hk, roleId)
	local id = tonumber(roleId) or 0
	return ((tonumber(hk) or 0) * 31 + id * ROLE_STEP + ROLE_BIAS) % RuntimeFingerprint.WORD_MOD
end

function RuntimeFingerprint.roleWord(material, roleName)
	local id = RuntimeFingerprint.ROLES[roleName]
	if not id then
		error("[ZeroLua:P09] unknown fingerprint role '" .. tostring(roleName) .. "'", 2)
	end
	return RuntimeFingerprint.word(RuntimeFingerprint.fingerprint(material), id)
end

function RuntimeFingerprint.roleMap(material)
	local hk = RuntimeFingerprint.fingerprint(material)
	local out = {}
	for name, id in pairs(RuntimeFingerprint.ROLES) do
		out[name] = RuntimeFingerprint.word(hk, id)
	end
	return out
end

-- Runtime expression for a role word. The artifact never sees the numeric literal.
function RuntimeFingerprint.wordExpr(hkVar, roleName)
	local id = RuntimeFingerprint.ROLES[roleName]
	if not id then
		error("[ZeroLua:P09] unknown fingerprint role '" .. tostring(roleName) .. "'", 2)
	end
	return "((" .. hkVar .. " * 31 + " .. tostring(id * ROLE_STEP + ROLE_BIAS) .. ") % " .. tostring(RuntimeFingerprint.WORD_MOD) .. ")"
end

-- Runtime expression for one guard attestation token. `baseToken` is the legacy
-- `(bs * mul + add) % stateMod` value; it is no longer sufficient on its own.
function RuntimeFingerprint.tokenExpr(hkVar, baseToken, dom, stateMod)
	return "((" .. tostring(math.floor(tonumber(baseToken) or 0)) .. " * 31 + ("
		.. hkVar .. " % " .. tostring(math.floor(stateMod)) .. ") + " .. tostring(math.floor(dom or 1)) .. ") % " .. tostring(math.floor(stateMod)) .. ")"
end

function RuntimeFingerprint.tokenValue(hk, baseToken, dom, stateMod)
	return ((tonumber(baseToken) or 0) * 31 + ((tonumber(hk) or 0) % stateMod) + (dom or 1)) % stateMod
end

-- Emitted preamble: the masked anchor table plus the rolling commitment that reconstructs HK.
-- `byteFn` is the emitted string.byte accessor, `rootKeyVar` the emitted root key local.
function RuntimeFingerprint.emitPreamble(hkVar, anchorVar, rootKeyVar, byteFn, material)
	local NL = "\n"
	local T = string.char(9)
	local emitted = RuntimeFingerprint.emitBytes(material)
	local parts = {}
	for i = 1, #emitted do
		parts[i] = tostring(emitted[i])
	end
	local code = {}
	code[#code + 1] = "local " .. anchorVar .. " = {" .. table.concat(parts, ",") .. "}" .. NL
	code[#code + 1] = "local " .. hkVar .. " = (0)" .. NL
	code[#code + 1] = "do" .. NL
	code[#code + 1] = T .. "local _rk = " .. rootKeyVar .. NL
	code[#code + 1] = T .. "local _b" .. NL
	code[#code + 1] = T .. "for _i = 1, #" .. anchorVar .. " do" .. NL
	code[#code + 1] = T .. T .. "_b = (" .. anchorVar .. "[_i] - ((" .. byteFn .. "(_rk, ((_i - 1) % 32) + 1) * "
		.. tostring(MASK_BYTE_MUL) .. " + _i * " .. tostring(MASK_POS_MUL) .. ") % 256) + 256) % 256" .. NL
	code[#code + 1] = T .. T .. hkVar .. " = (" .. hkVar .. " * 65599 + _b * 257 + _i * 19 + 1) % "
		.. tostring(RuntimeFingerprint.HASH_MOD) .. NL
	code[#code + 1] = T .. "end" .. NL
	code[#code + 1] = T .. "local _n = #" .. anchorVar .. NL
	code[#code + 1] = T .. "for _i = 1, 32 do" .. NL
	code[#code + 1] = T .. T .. "_b = " .. byteFn .. "(_rk, _i)" .. NL
	code[#code + 1] = T .. T .. hkVar .. " = (" .. hkVar .. " * 65599 + _b * 257 + (_n + _i) * 19 + 1) % "
		.. tostring(RuntimeFingerprint.HASH_MOD) .. NL
	code[#code + 1] = T .. "end" .. NL
	code[#code + 1] = T .. anchorVar .. " = nil" .. NL
	code[#code + 1] = "end" .. NL
	return table.concat(code)
end

return RuntimeFingerprint