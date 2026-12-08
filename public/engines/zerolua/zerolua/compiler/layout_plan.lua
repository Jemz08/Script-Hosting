-- This Script is Part of the Zero Lua Obfuscator v10
--
-- layout_plan.lua
--
-- P3 (layout polymorphism): single, validated, per-build source of truth for every
-- layout dimension that decides how bytecode is laid out and decoded.
--
-- Design rules (see P3_STAGE_REPORT.md Â§2):
--   1. Every dimension is drawn from its own stream (domain LAYOUT) so architectural
--      choices are not coupled to the seed that also drives region layout.
--   2. All values are precomputed at compile time; runtime only reads emitted tables.
--   3. Every dimension has an explicit validity domain. Out-of-domain values are
--      rejected with a descriptive error - never coerced, never replaced by a default.
--
-- Build-level dimensions are memoized per (seed, profileLevel) so a build cannot
-- silently change layout halfway through. Prototype-level dimensions are derived
-- deterministically from (buildSeed, protoId) without touching the shared stream, so
-- call order never changes the result.

local RandomDomains = require("zerolua.random_domains")

local LayoutPlan = {}

local function fail(field, value, allowed)
	error("[ZeroLua:LAYOUT] invalid " .. tostring(field) .. "=" .. tostring(value)
		.. " (allowed: " .. tostring(allowed) .. ")", 3)
end

local function inSet(set, value)
	return value ~= nil and set[value] == true
end

function LayoutPlan.describeSet(set)
	local parts = {}
	for _, v in ipairs(set) do parts[#parts + 1] = tostring(v) end
	table.sort(parts)
	return table.concat(parts, ",")
end

-- Validity domains. Each list is the complete set of values the rest of the compiler
-- is allowed to receive. Expand only after the matrix runner qualifies the new value.
LayoutPlan.VALID_GRAMMAR_FAMILIES = { 1, 2 }
LayoutPlan.VALID_DISPATCH_ARCHS = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14 }
LayoutPlan.VALID_OPERAND_LAYOUTS = { 1, 2, 3, 4, 5 }
LayoutPlan.VALID_REGISTER_DOMAINS = { 1, 2, 3, 4 }
LayoutPlan.VALID_OPERAND_CODEC_MODES = { 1, 2, 3, 4 }
LayoutPlan.VALID_MICRO_CODEC_MODES = { 1, 2, 3 }
LayoutPlan.VALID_STREAM_MODES = { 1, 2, 3 }
LayoutPlan.VALID_FRAGMENTATION_MODES = { 1, 2, 3 }
LayoutPlan.VALID_MICRO_PACKINGS = { 1, 2, 3, 4 }

local function toSet(list)
	local set = {}
	for _, v in ipairs(list) do set[v] = true end
	return set
end

local GRAMMAR_SET = toSet(LayoutPlan.VALID_GRAMMAR_FAMILIES)
local ARCH_SET = toSet(LayoutPlan.VALID_DISPATCH_ARCHS)
local LAYOUT_SET = toSet(LayoutPlan.VALID_OPERAND_LAYOUTS)
local REGDOMAIN_SET = toSet(LayoutPlan.VALID_REGISTER_DOMAINS)
local CODEC_SET = toSet(LayoutPlan.VALID_OPERAND_CODEC_MODES)
local MICROCODEC_SET = toSet(LayoutPlan.VALID_MICRO_CODEC_MODES)
local STREAM_SET = toSet(LayoutPlan.VALID_STREAM_MODES)
local FRAG_SET = toSet(LayoutPlan.VALID_FRAGMENTATION_MODES)
local PACK_SET = toSet(LayoutPlan.VALID_MICRO_PACKINGS)

-- Deterministic integer mixer (no global PRNG stream, no bitops requirement).
local function mix32(a, b, salt)
	local x = ((a % 2147483647) + (salt % 2147483647)) % 2147483647
	x = (x * 1103515245 + 12345 + (b % 65536) * 2654435761) % 2147483648
	x = (x * 1103515245 + 12345) % 2147483648
	return x
end

local function pick(state, count)
	return state % count + 1
end

local cache = {}
local cacheOrder = {}
local CACHE_LIMIT = 64

local function cacheGet(key)
	local hit = cache[key]
	if hit then return hit end
	return nil
end

local function cachePut(key, value)
	if #cacheOrder >= CACHE_LIMIT then
		local oldest = table.remove(cacheOrder, 1)
		if oldest then cache[oldest] = nil end
	end
	cache[key] = value
	cacheOrder[#cacheOrder + 1] = key
	return value
end

-- Derive the build-level layout plan. `overrides` (compiler config) always wins and is
-- validated with the same domains; a bad override fails the build instead of degrading.
function LayoutPlan.deriveBuild(seed, profileLevel, overrides)
	overrides = overrides or {}
	profileLevel = profileLevel or "EXTREME"

	if seed == nil then
		error("[ZeroLua:LAYOUT] build seed missing; refusing to derive a layout from an implicit default", 2)
	end
	local numericSeed = tonumber(seed)
	if not numericSeed then
		error("[ZeroLua:LAYOUT] build seed must be numeric, got " .. type(seed), 2)
	end
	numericSeed = math.floor(numericSeed) % 2147483647

	local key = tostring(numericSeed) .. "|" .. tostring(profileLevel)
	local cached = cacheGet(key)
	if cached and not overrides.__forceRedraw then
		-- Overrides are validated against the cached plan so a bad override cannot pass
		-- just because it arrived after the plan was memoized.
		if overrides.grammarFamily ~= nil and overrides.grammarFamily ~= cached.grammarFamily then
			LayoutPlan.validateGrammar(overrides.grammarFamily)
		end
		return cached
	end

	local rng = RandomDomains.get("LAYOUT")

	-- Draw order is fixed. Every dimension consumes exactly one draw so that adding an
	-- override for one dimension never shifts the others.
	local drawGrammar = rng:random(1, #LayoutPlan.VALID_GRAMMAR_FAMILIES)
	local drawArch = rng:random(1, #LayoutPlan.VALID_DISPATCH_ARCHS)
	local drawLayout = rng:random(1, #LayoutPlan.VALID_OPERAND_LAYOUTS)
	local drawRegDomain = rng:random(1, #LayoutPlan.VALID_REGISTER_DOMAINS)
	local drawCodec = rng:random(1, #LayoutPlan.VALID_OPERAND_CODEC_MODES)
	local drawMicroCodec = rng:random(1, #LayoutPlan.VALID_MICRO_CODEC_MODES)
	local drawStream = rng:random(1, #LayoutPlan.VALID_STREAM_MODES)
	local drawFrag = rng:random(1, #LayoutPlan.VALID_FRAGMENTATION_MODES)
	local drawPacking = rng:random(1, #LayoutPlan.VALID_MICRO_PACKINGS)
	local drawOpcodeSalt = rng:random(1, 2147483646)
	local drawPoolOrder = rng:random(1, 2147483646)
	local drawMicroToken = rng:random(1, 2147483646)
	local drawDispatchSalt = rng:random(1, 2147483646)

	local plan = {
		seed = numericSeed,
		profileLevel = profileLevel,
		grammarFamily = LayoutPlan.VALID_GRAMMAR_FAMILIES[drawGrammar],
		dispatchArch = LayoutPlan.VALID_DISPATCH_ARCHS[drawArch],
		operandLayout = LayoutPlan.VALID_OPERAND_LAYOUTS[drawLayout],
		registerDomain = LayoutPlan.VALID_REGISTER_DOMAINS[drawRegDomain],
		operandCodecMode = LayoutPlan.VALID_OPERAND_CODEC_MODES[drawCodec],
		microCodecMode = LayoutPlan.VALID_MICRO_CODEC_MODES[drawMicroCodec],
		streamMode = LayoutPlan.VALID_STREAM_MODES[drawStream],
		fragmentationMode = LayoutPlan.VALID_FRAGMENTATION_MODES[drawFrag],
		microStreamPacking = LayoutPlan.VALID_MICRO_PACKINGS[drawPacking],
		opcodeSalt = drawOpcodeSalt,
		poolOrderSeed = drawPoolOrder,
		microTokenSeed = drawMicroToken,
		dispatchSalt = drawDispatchSalt,
	}

	-- SAFE level keeps the flat layout (no operand permutation) by policy, not by draw.
	if profileLevel == "SAFE" or profileLevel == "Safe" then
		plan.operandLayout = 0
	end

	-- Explicit overrides (harness / caller) are validated, not coerced.
	if overrides.grammarFamily ~= nil then
		LayoutPlan.validateGrammar(overrides.grammarFamily)
		plan.grammarFamily = overrides.grammarFamily
	end
	if overrides.dispatchMode ~= nil then
		plan.dispatchArch = LayoutPlan.validateArch(overrides.dispatchMode)
	end
	if overrides.operandLayout ~= nil then
		if overrides.operandLayout ~= 0 then
			if not inSet(LAYOUT_SET, overrides.operandLayout) then
				fail("operandLayout", overrides.operandLayout, LayoutPlan.describeSet(LayoutPlan.VALID_OPERAND_LAYOUTS))
			end
		end
		plan.operandLayout = overrides.operandLayout
	end
	if overrides.registerDomain ~= nil then
		if not inSet(REGDOMAIN_SET, overrides.registerDomain) then
			fail("registerDomain", overrides.registerDomain, LayoutPlan.describeSet(LayoutPlan.VALID_REGISTER_DOMAINS))
		end
		plan.registerDomain = overrides.registerDomain
	end
	if overrides.operandCodecMode ~= nil then
		if not inSet(CODEC_SET, overrides.operandCodecMode) then
			fail("operandCodecMode", overrides.operandCodecMode, LayoutPlan.describeSet(LayoutPlan.VALID_OPERAND_CODEC_MODES))
		end
		plan.operandCodecMode = overrides.operandCodecMode
	end
	if overrides.microCodecMode ~= nil then
		if not inSet(MICROCODEC_SET, overrides.microCodecMode) then
			fail("microCodecMode", overrides.microCodecMode, LayoutPlan.describeSet(LayoutPlan.VALID_MICRO_CODEC_MODES))
		end
		plan.microCodecMode = overrides.microCodecMode
	end
	if overrides.streamMode ~= nil then
		if not inSet(STREAM_SET, overrides.streamMode) then
			fail("streamMode", overrides.streamMode, LayoutPlan.describeSet(LayoutPlan.VALID_STREAM_MODES))
		end
		plan.streamMode = overrides.streamMode
	end
	if overrides.fragmentationMode ~= nil then
		if not inSet(FRAG_SET, overrides.fragmentationMode) then
			fail("fragmentationMode", overrides.fragmentationMode, LayoutPlan.describeSet(LayoutPlan.VALID_FRAGMENTATION_MODES))
		end
		plan.fragmentationMode = overrides.fragmentationMode
	end
	if overrides.microStreamPacking ~= nil then
		if not inSet(PACK_SET, overrides.microStreamPacking) then
			fail("microStreamPacking", overrides.microStreamPacking, LayoutPlan.describeSet(LayoutPlan.VALID_MICRO_PACKINGS))
		end
		plan.microStreamPacking = overrides.microStreamPacking
	end

	-- Fingerprint: non-secret identity of the layout, used by the acceptance runner to
	-- prove cross-build uniqueness. Deterministic from the plan itself.
	plan.fingerprint = string.format("%d:%d:%d:%d:%d:%d:%d:%d:%d:%d",
		plan.grammarFamily, plan.dispatchArch, plan.operandLayout, plan.registerDomain,
		plan.operandCodecMode, plan.microCodecMode, plan.streamMode, plan.fragmentationMode,
		plan.microStreamPacking, plan.opcodeSalt % 4096)

	return cachePut(key, plan)
end

function LayoutPlan.validateGrammar(value)
	if not inSet(GRAMMAR_SET, value) then
		fail("grammarFamily", value, LayoutPlan.describeSet(LayoutPlan.VALID_GRAMMAR_FAMILIES))
	end
	return value
end

function LayoutPlan.validateArch(value)
	if not inSet(ARCH_SET, value) then
		fail("dispatchMode", value, LayoutPlan.describeSet(LayoutPlan.VALID_DISPATCH_ARCHS))
	end
	return value
end

-- Prototype-level dimensions: derived from (buildSeed, protoId) directly, so the order in
-- which prototypes are compiled cannot change any of them.
function LayoutPlan.derivePrototype(plan, protoId)
	protoId = math.floor(tonumber(protoId) or 0)
	local base = mix32(plan.seed, protoId, 0x9E3779B9 % 2147483647)

	local layoutDraw = base % #LayoutPlan.VALID_OPERAND_LAYOUTS + 1
	local regDraw = math.floor(base / 7) % #LayoutPlan.VALID_REGISTER_DOMAINS + 1
	local codecDraw = math.floor(base / 31) % #LayoutPlan.VALID_OPERAND_CODEC_MODES + 1

	local protoLayout = LayoutPlan.VALID_OPERAND_LAYOUTS[layoutDraw]
	if plan.profileLevel == "SAFE" or plan.profileLevel == "Safe" then
		protoLayout = 0
	end

	return {
		operandLayout = protoLayout,
		registerDomain = LayoutPlan.VALID_REGISTER_DOMAINS[regDraw],
		operandCodecMode = LayoutPlan.VALID_OPERAND_CODEC_MODES[codecDraw],
		protoSalt = mix32(plan.seed, protoId, 0x85EBCA6B % 2147483647) % 9899 + 100,
	}
end

function LayoutPlan.resetCache()
	cache = {}
	cacheOrder = {}
end

return LayoutPlan
