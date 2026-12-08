-- This Script is Part of the Zero Impact Obfuscator
--
-- graph_integrity.lua
--
-- Distributed Graph Integrity & Edge Validation Engine for Zero Impact.
-- Computes graph-building and serialized-wire integrity checksums.

local GraphIntegrity = {}

-- 32-bit Non-Linear Integer Avalanche Mixer (SplitMix32-style bit diffusion)
local function _mix32(h)
	h = (h or 0) % 4294967296
	local f1 = math.floor(h / 65536)
	h = ((h * 51831 + ((h % 65536) * 34283 % 65536) * 65536) + (f1 * 3266489917) + 374761393) % 4294967296
	local f2 = math.floor(h / 32768)
	h = ((h * 44605 + ((h % 65536) * 49842 % 65536) * 65536) + (f2 * 668265263) + 1013904223) % 4294967296
	local f3 = math.floor(h / 65536)
	h = ((h * 31153 + ((h % 65536) * 40503 % 65536) * 65536) + (f3 * 2246822519) + 214013) % 4294967296
	return h
end
GraphIntegrity.mix32 = _mix32

function GraphIntegrity.computeGraphHash(nodes, salt)
	salt = salt or 1337
	local h = _mix32(salt * 1664525 + 5381) % 65536
	for i, node in ipairs(nodes or {}) do
		local mop = node.mop or (type(node) == "table" and node[1]) or 0
		local tok = (node.token or (type(node) == "table" and node[2]) or i) % 65536
		h = _mix32(h * 2246822519 + mop * 3266489917 + tok * 2654435761 + i * 1013904223) % 65536
	end
	return h
end

-- Legacy semantic graph checksum, used by the compiler's graph-building prepass.
-- The final serialized region uses the wire checksum below instead.
function GraphIntegrity.computeDistributedCommitment(nodes, regionId, regionKey, stateVal, predCommitment)
	regionId = regionId or 0
	regionKey = regionKey or { 17, 31, 53, 97 }
	stateVal = stateVal or 0
	predCommitment = predCommitment or 1337

	local rk0 = regionKey[1] or 17
	local rk1 = regionKey[2] or 31
	local rk2 = regionKey[3] or 53
	local rk3 = regionKey[4] or 97

	local laneA = _mix32(predCommitment * 1664525 + regionId * 1013904223 + 5381) % 65536
	local laneB = _mix32(stateVal * 2246822519 + rk0 * 3266489917 + 31337) % 65536
	local laneC = _mix32(rk1 * 2654435761 + rk2 * 374761393 + 7919) % 65536

	for i, node in ipairs(nodes or {}) do
		local mop = node.mop or (type(node) == "table" and node[1]) or 0
		local tok = ((node.token or (type(node) == "table" and node[2]) or i) % 65536 + 65536) % 65536
		local s1  = (((type(node) == "table" and node[3]) or 0) % 65536 + 65536) % 65536
		local s2  = (((type(node) == "table" and node[4]) or 0) % 65536 + 65536) % 65536
		local pa  = (((type(node) == "table" and node[5]) or 0) % 256 + 256) % 256
		local pb  = (((type(node) == "table" and node[6]) or 0) % 65536 + 65536) % 65536
		local pkByte = regionKey[((i % 4) + 1)] or 17

		laneA = _mix32(laneA * 2246822519 + mop * 3266489917 + tok * 2654435761 + i * 1013904223) % 65536
		laneB = _mix32(laneB * 3266489917 + s1 * 2246822519 + s2 * 2654435761 + pa * 1013904223 + pb * 374761393 + mop * 214013) % 65536
		laneC = _mix32(laneC * 2654435761 + mop * 2246822519 + pkByte * 3266489917 + i * 374761393) % 65536
	end

	local commitment = _mix32(laneA * 2246822519 + laneB * 3266489917 + laneC * 2654435761 + rk3 * 1013904223) % 65536
	return {
		commitment = commitment,
		laneA = laneA,
		laneB = laneB,
		laneC = laneC
	}
end

-- A small, non-cryptographic wire integrity checksum. Its serialized result is
-- still only 16 bits: this detects corruption and binds interpretation context;
-- it is not a MAC and does not stop an attacker who can rewrite the interpreter.
-- Every multiply/add is below 2^49, so Lua integer and Luau double arithmetic
-- agree exactly. The runtime emits the same operations into its existing byte
-- consumption path; it never assembles semantic operands to validate a node.
local WIRE_MOD = 4294967291
local function wireField(h, value)
	return (h * 65599 + (value % WIRE_MOD) + 1) % WIRE_MOD
end

function GraphIntegrity.beginWireCommitment(baseSalt, regionIdx, codecMode, contextKey, regionState, regDomain, protoKey, chainToken, predCommitment, streamLen, chainWord)
	local h = 62423
	h = wireField(h, baseSalt)
	h = wireField(h, regionIdx)
	h = wireField(h, codecMode)
	h = wireField(h, contextKey)
	h = wireField(h, regionState)
	h = wireField(h, regDomain)
	h = wireField(h, chainToken)
	h = wireField(h, predCommitment or 1337)
	-- P11: the guard word of this region's built record (slot 28). It is published by the guard chain of
	-- the owning prototype, so a metadata-only checksum loop cannot reproduce the initial value.
	h = wireField(h, chainWord or 0)
	h = wireField(h, streamLen)
	h = wireField(h, #protoKey)
	for i = 1, #protoKey do h = wireField(h, protoKey[i]) end
	return h
end

function GraphIntegrity.absorbWireByte(h, encoded, raw)
	return (h * 65599 + encoded * 257 + raw + 1) % WIRE_MOD
end

function GraphIntegrity.finishWireCommitment(h)
	return (h % 65536 + math.floor(h / 65536) * 40503) % 65536
end

-- Generate straight-line runtime arithmetic, with no per-byte helper call,
-- allocation, decoded-node sweep, or semantic operand commitment rendezvous.
function GraphIntegrity.generateWireInitializer(chainWordExpr)
	local fields = { "baseSalt", "regionIdx", "codecMode", "contextKey", "regionState", "regDomain", "chainToken", "(predCommitment or 1337)", "(" .. (chainWordExpr or "0") .. ")", "streamLen", "_pkLen" }
	local lines = { "local _wire = 62423" }
	for _, field in ipairs(fields) do
		lines[#lines + 1] = "_wire = (_wire * 65599 + (" .. field .. " % 4294967291) + 1) % 4294967291"
	end
	lines[#lines + 1] = "for _wk = 1, _pkLen do _wire = (_wire * 65599 + (protoKey[_wk] % 4294967291) + 1) % 4294967291 end"
	return table.concat(lines, "\n")
end

function GraphIntegrity.generateWireByteStep(encoded, raw)
	return "_wire = (_wire * 65599 + " .. encoded .. " * 257 + " .. raw .. " + 1) % 4294967291"
end

function GraphIntegrity.generateWireFinish()
	return "local _calcComm = (_wire % 65536 + math.floor(_wire / 65536) * 40503) % 65536"
end

return GraphIntegrity
