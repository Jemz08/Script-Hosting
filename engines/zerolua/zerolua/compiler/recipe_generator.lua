-- This Script is Part of the Zero Lua Obfuscator v4.3
--
-- recipe_generator.lua
--
-- Dynamic Polymorphic Recipe Selection Engine for Zero Lua v4.3.
-- Selects distinct micro-graph recipes per prototype, region, and operation index
-- using non-linear hierarchical derivation, dynamic opcode indirection (Â§2.4),
-- and applies dynamic ALU/Cap mappings across decentralized kernel families (Â§2.1).

local RecipeCatalog = require("zerolua.compiler.recipe_catalog")
local KeySchedule = require("zerolua.compiler.key_schedule")
local MicroISA = require("zerolua.compiler.micro_isa")
local MicroOps = require("zerolua.compiler.micro_ops")

local RecipeGenerator = {}

-- Opcode Symbol Table Hash (Â§2.4 Indirection)
local function hashOpName(name, salt)
	local h = salt or 1337
	for i = 1, #name do
		h = (h * 31 + string.byte(name, i)) % 65536
	end
	return h
end

function RecipeGenerator.new(profile, keyMaterial)
	local self = setmetatable({}, { __index = RecipeGenerator })
	self.profile = profile or {}
	self.keyMaterial = keyMaterial or KeySchedule.generateKeyMaterial((profile and profile.seed) or 1337)
	local baseSalt = (self.keyMaterial and self.keyMaterial.baseSalt) or (profile and profile.seed) or 1337
	self.microOpMap = (profile and profile.microOpcodeMap) or MicroISA.getOpcodePermutation(baseSalt)
	if profile and not profile.microOpcodeMap then
		profile.microOpcodeMap = self.microOpMap
	end
	self.protoSalt = (profile and profile.protoSalt) or 1337
	self.protoKey = (profile and profile.protoKey) or KeySchedule.deriveProtoKey(self.keyMaterial, self.protoSalt, 64, (profile and profile.keyMode) or 1)
	self.aluMap = (profile and profile.aluMap) or KeySchedule.deriveAluMap(self.protoKey, (profile and profile.seed) or 1337)
	self.capMap = (profile and profile.capMap) or KeySchedule.deriveCapMap(self.protoKey, (profile and profile.seed) or 1337)
	self.opCounter = 0

	-- Build Indirect Opcode Resolution Table (Â§2.4)
	self.opcodeIndirection = {}
	for k, v in pairs(RecipeCatalog.RECIPES) do
		local hashedKey = hashOpName(k, self.protoSalt)
		local bucket = self.opcodeIndirection[hashedKey]
		if not bucket then
			bucket = {}
			self.opcodeIndirection[hashedKey] = bucket
		end
		bucket[k] = v
	end

	return self
end

function RecipeGenerator:resolveOpcodeVariants(opName)
	if not opName then return nil end
	local hashedKey = hashOpName(opName, self.protoSalt)
	local bucket = self.opcodeIndirection[hashedKey]
	local variants = bucket and bucket[opName]
	if not variants then
		variants = RecipeCatalog.RECIPES[opName]
	end
	return variants
end

function RecipeGenerator:generateRecipe(opName, A, B, C, regionId)
	self.opCounter = self.opCounter + 1
	local variants = self:resolveOpcodeVariants(opName)

	if not variants or #variants == 0 then
		return {}
	end

	-- Non-linear Feistel/Horner mixing for variant & kernel family selection (Â§2.1 & Â§3.4)
	local salt = self.protoSalt
	local base = (self.keyMaterial and self.keyMaterial.baseSalt) or 1337
	local entropy = (self.keyMaterial and self.keyMaterial.buildEntropy) or 101
	local k1 = self.protoKey[1] or 17
	local k2 = self.protoKey[2] or 31

	-- Multi-round non-linear hash with optional region binding and semantic profile strategy
	local sp = (self.profile and self.profile.semanticProfile) or {}
	local gStrat = sp.graphStrategy or 1
	local regTerm = (regionId and (regionId * 41)) or 0
	local h = (base * 37 + salt * 19 + self.opCounter * 53 + entropy * 11 + regTerm + gStrat * 313) % 65536
	local f1 = (h * k1 + 13) % 256
	local f2 = (f1 * k2 + salt * 7 + self.opCounter * 23 + (regionId or 0) * 17 + gStrat * 29) % 256
	local selector = ((f2 + gStrat * 13) % #variants) + 1
	local nodes
	if self.profile and (self.profile.profileLevel == "PERFORMANCE" or self.profile.profileLevel == "Performance") then
		-- A register move needs no intermediate scratch state. Keep the same
		-- encoded/permuted VM boundary while eliminating the paired dispatches.
		if opName == "MOVE" then
			nodes = { { 1, A, B, 0, 10, 0 } }
		end
		if opName == "LOADK" then
			local constCap = (self.capMap and self.capMap["CONSTANT"]) or 5
			-- Preserve scratch slot 1 and write the destination register in one node.
			-- A zero pb retains the existing scratch-only representation.
			nodes = { { MicroOps.MOP_READ_CONST, 1, B, 0, constCap, A + 1 } }
		end
		local directAlu = {
			ADD = "ADD", ADD_K = "ADD_K", SUB = "SUB", MUL = "MUL",
			DIV = "DIV", MOD = "MOD", POW = "POW",
		}
		local aluName = directAlu[opName]
		if aluName then
			local aluToken = (self.aluMap and self.aluMap[aluName]) or 1
			nodes = { { MicroOps.MOP_DIRECT_ALU or 15, A, B, C, aluToken, opName == "ADD_K" and 1 or 0 } }
		end
		-- Hot prototypes still vary their semantic recipe, but only among the
		-- cheapest equivalent forms. This removes redundant temp/move chains from
		-- frame-sensitive loops without changing the encrypted VM boundary.
		local candidates = {}
		local generated = {}
		local minCost = math.huge
		for index, variant in ipairs(nodes and {} or variants) do
			local candidate = variant(A, B, C, self.aluMap, self.capMap)
			generated[index] = candidate
			local cost = candidate and #candidate or math.huge
			if cost < minCost then minCost = cost end
		end
		for index, candidate in ipairs(generated) do
			if candidate and #candidate <= minCost + 1 then candidates[#candidates + 1] = index end
		end
		if not nodes then
			selector = candidates[(f2 % #candidates) + 1]
			nodes = generated[selector]
		end
	else
		nodes = variants[selector](A, B, C, self.aluMap, self.capMap)
	end

	-- Opaque Dead Trap Insertion (Fase 4: Disabled to avoid microbenchmark regressions and redundant nodes)
	-- local isHardOrExtreme = (self.profile and (self.profile.profileLevel == "HARD" or self.profile.profileLevel == "EXTREME" or self.profile.profileLevel == "Zero Lua"))

	if self.microOpMap and nodes then
		for _, node in ipairs(nodes) do
			if node and node[1] then
				node[1] = self.microOpMap[node[1]] or node[1]
			end
		end
	end

	return nodes
end

return RecipeGenerator
