-- This Script is Part of the ZeroLua Obfuscator v10 (P2 output hygiene)
--
-- error_opaquer.lua
--
-- Production builds replace every compiler-emitted diagnostic label
-- ("[ZeroLua ...]" messages, guard failures, debug phrases) with short
-- opaque payloads drawn from a per-build corpus keyed to the build seed.
-- Audit/profile builds (pipeline.opaqueErrors == false) skip the transform
-- so batteries keep seeing stable labels.
--
-- The transform is a single linear scan of the final artifact string:
--   * short-quoted string literals containing a marker are rewritten in
--     place (payload charset is [a-z0-9], so quoting/escaping is preserved),
--   * long strings, long comments and line comments are skipped verbatim,
--   * everything outside literals is copied byte-for-byte.
-- One payload is shared by many classes: the corpus has fewer entries than
-- call sites, so a payload never reveals which check fired.

local RandomDomains = require("zerolua.random_domains")

local ErrorOpaquer = {}

local PAYLOAD_COUNT = 16
local PAYLOAD_LEN = 12
-- P10: the corpus is a *stream*, not a fixed 16-entry pool. Every diagnostic occurrence draws
-- its own payload, so two guards carrying the same internal message no longer share one literal
-- (the audit removed 590 guards with a single regex because one payload covered them all).
local STREAM_BATCH = 64

-- Any literal containing one of these markers is a compiler diagnostic.
-- "[ZeroLua" covers the labeled diagnostics. The explicit messages below
-- carry no label but are still compiler/runtime diagnostics emitted into
-- the artifact (aead.lua bit-fallback, ChaCha20 guards, container_seal.lua
-- decoder guards, vm_runtime.lua container seal + traceback fallback):
-- opaque them as well so the production artifact is free of English
-- diagnostic phrases. Batteries gate on counts and Lua values, not on
-- message content, so message-agnostic callers are unaffected.
local MARKERS = {
	"[ZeroLua",
	"No bit library",
	"ChaCha20 key must be 32 bytes",
	"ChaCha20 nonce must be 12 bytes",
	"invalid container depth",
	"invalid container number",
	"invalid container key",
	"invalid container type",
	"container integrity mismatch",
	"traceback unavailable",
}

local cachedSeed = nil
local cachedPayloads = nil
local cachedRng = nil

local function freshPayload(rng)
	local chars = {}
	for j = 1, PAYLOAD_LEN do
		local v = rng:random(1, 36)
		if v <= 26 then
			chars[j] = string.char(96 + v)
		else
			chars[j] = tostring(v - 27)
		end
	end
	return table.concat(chars)
end

local function getStream(seedString)
	seedString = tostring(seedString or "1")
	if cachedSeed == seedString and cachedPayloads then
		return cachedPayloads
	end
	local rng = RandomDomains.get("ERROR")
	local payloads = {}
	for i = 1, PAYLOAD_COUNT do
		payloads[i] = freshPayload(rng)
	end
	cachedSeed, cachedPayloads = seedString, payloads
	cachedRng = rng
	return payloads
end

local function assignPayload(payloads, literal)
	-- Deterministic label -> payload mapping (rolling hash mod corpus size).
	-- Many labels share one payload, so a payload never reveals which check
	-- fired; the payload strings themselves come from the seeded corpus.
	local pick = 0
	for k = 1, #literal do
		pick = (pick * 33 + string.byte(literal, k)) % PAYLOAD_COUNT
	end
	return payloads[pick + 1]
end

-- Returns the index of the closing quote, or nil when the literal is not
-- terminated on this line (treated as malformed; left untouched).
local function skipShortString(code, i, n)
	local quote = string.sub(code, i, i)
	local j = i + 1
	while j <= n do
		local cj = string.sub(code, j, j)
		if cj == "\\" then
			j = j + 2
		elseif cj == quote then
			return j
		elseif cj == "\n" or cj == "\r" then
			return nil
		else
			j = j + 1
		end
	end
	return nil
end

-- Returns the position right after a long bracket "[[ ... ]]" / "[=[ ... ]=]"
-- starting at i, n + 1 for an unterminated one, or nil when i is not a long
-- bracket opener.
local function skipLongBracket(code, i, n)
	local eq = string.match(code, "^%[(=*)%[", i)
	if not eq then
		return nil
	end
	local close = "]" .. eq .. "]"
	local e = string.find(code, close, i + #eq + 2, true)
	if not e then
		return n + 1
	end
	return e + #close
end

function ErrorOpaquer.apply(code, seedString)
	local payloads = getStream(seedString)
	local out = {}
	local n = #code
	local i = 1
	local last = 1
	local changed = 0
	while i <= n do
		local c = string.sub(code, i, i)
		if c == '"' or c == "'" then
			local closeAt = skipShortString(code, i, n)
			if closeAt then
				local literal = string.sub(code, i + 1, closeAt - 1)
				local matched = false
				for k = 1, #MARKERS do
					if string.find(literal, MARKERS[k], 1, true) then
						matched = true
						break
					end
				end
				if matched then
					out[#out + 1] = string.sub(code, last, i)
					-- one payload per occurrence (deterministic: the scan order is fixed)
					out[#out + 1] = freshPayload(cachedRng)
					last = closeAt
					changed = changed + 1
				end
				i = closeAt + 1
			else
				i = i + 1
			end
		elseif c == "-" and string.sub(code, i, i + 1) == "--" then
			local nxt = skipLongBracket(code, i + 2, n)
			if nxt then
				i = nxt
			else
				local e = string.find(code, "\n", i, true)
				i = e and (e + 1) or (n + 1)
			end
		elseif c == "[" then
			local nxt = skipLongBracket(code, i, n)
			if nxt then
				i = nxt
			else
				i = i + 1
			end
		else
			i = i + 1
		end
	end
	out[#out + 1] = string.sub(code, last)
	return table.concat(out), changed
end

return ErrorOpaquer
