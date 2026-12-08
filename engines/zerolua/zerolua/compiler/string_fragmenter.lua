-- string_fragmenter.lua
-- P4 Stage: Use-Site String Fragmentation with consumer-bound opening material
--
-- Recipe format v3. The pool entry carries ciphertext + fragment lengths ONLY:
--   { true, useSiteToken, byteLength, ciphertext, { len1, len2, ... }, topProtoSalt, 3 }
-- The per-string opening seed is never serialized into the pool entry. It is handed to
-- the consumer site encoder, which stores it in that site's policy record, so copying an
-- entry out of the artifact is no longer sufficient to open it (see P4_STAGE_REPORT.md).
--
-- Crypto: ChaCha20 keystream over the whole body, keyed by (build root key, opening seed,
-- prototype salt). No LCG masking, no public-salt formula.

local StringFragmenter = {}

local MAX_FRAGMENT_SIZE = 8
local MIN_FRAGMENT_SIZE = 4

function StringFragmenter.new(baseSalt, protoSalt, opts)
	local self = setmetatable({}, { __index = StringFragmenter })
	self.baseSalt = baseSalt or 1337
	self.protoSalt = protoSalt or 1337
	self.inventory = {} -- { [useSiteToken] = { original = string, recipe = Recipe } }
	self.fragmentPool = {} -- Flat list of unique fragments for the current scope
	self.seedProvider = (type(opts) == "table" and type(opts.seedProvider) == "function") and opts.seedProvider or nil
	if not self.seedProvider then
		error("StringFragmenter: a secure opening-seed provider is required (recipe format v3)", 2)
	end
	return self
end

function StringFragmenter:fragmentString(str, useSiteToken, minSize, maxSize)
	if type(str) ~= "string" or #str == 0 then
		return nil
	end

	minSize = minSize or MIN_FRAGMENT_SIZE
	maxSize = maxSize or MAX_FRAGMENT_SIZE

	-- Per-string opening seed from the secure build RNG domain. Uniqueness is enforced
	-- by the provider; the seed leaves the compiler through the site policy, not the pool.
	local openSeed = self.seedProvider(useSiteToken)
	if type(openSeed) ~= "number" or openSeed % 1 ~= 0 or openSeed < 1 or openSeed > 2147483646 then
		error("StringFragmenter: opening-seed provider returned an invalid seed", 2)
	end

	-- Fragment layout: drawn deterministically from the opening seed so a build stays
	-- reproducible. Lengths are layout data and are stored in the entry.
	local layoutSeed = (openSeed * 48271 + 12345) % 2147483647
	if layoutSeed <= 0 then layoutSeed = 1 end
	local function nextRandom(min, max)
		layoutSeed = (layoutSeed * 16807) % 2147483647
		local span = (max - min) + 1
		return min + (layoutSeed % span)
	end

	local lengths = {}
	local pos = 1
	while pos <= #str do
		local fragSize = nextRandom(minSize, maxSize)
		if pos + fragSize > #str then
			fragSize = #str - pos + 1
		end
		table.insert(lengths, fragSize)
		pos = pos + fragSize
	end
	if #lengths == 0 then
		error("[ZeroLua:P08] StringFragmenter: empty fragment layout", 2)
	end

	-- The body stays plaintext here: encryption happens in the K serializer, which is the
	-- only place that knows the final pool index the entry will occupy. The opening
	-- material is therefore never part of the entry itself.
	local recipe = {
		useSiteToken = useSiteToken,
		byteLength = #str,
		version = 3,
		lengths = lengths,
		plain = str,
		layoutSeed = openSeed, -- layout only; never emitted
	}

	self.inventory[useSiteToken] = {
		original = str,
		recipe = recipe
	}

	return recipe
end

function StringFragmenter:getInventory()
	return self.inventory
end

function StringFragmenter:getFragmentPool()
	return self.fragmentPool
end

return StringFragmenter
