-- This Script is Part of the Zero Lua Obfuscator v10
--
-- graph_lowerer.lua
--
-- Lowers high-level Micro-Graphs into opaque combinator tuple streams.
-- Implements Anti-Logic-Reconstruction transformations:
-- 1. Commutative operand permutations
-- 2. Dead-state / ephemeral scratch perturbations
-- 3. Independent node reordering to disrupt static Graph Edit Distance (GED)
-- 4. Opaque identity chain insertion
-- Completely destroys any trace of semantic strings, recipe names, and raw op identifiers.

local MicroOps = require("zerolua.compiler.micro_isa")
local MOP_READ_REG     = 1
local MOP_WRITE_REG    = 2
local MOP_READ_CONST   = 3
local MOP_CREATE_TEMP  = 4
local MOP_MOVE_STATE   = 5
local MOP_MERGE_STATE  = 6
local MOP_NORMALIZE    = 14

local GraphLowerer = {}

function GraphLowerer.new(profile, rng)
	local self = setmetatable({}, { __index = GraphLowerer })
	self.profile = profile or {}
	self.rng = rng
	self.seed = tonumber((profile and profile.seed) or 1337) or 1337
	self.counter = 0
	return self
end

function GraphLowerer:lowerGraph(microGraph)
	local nodes = microGraph.nodes or {}
	local isHardOrExtreme = self.profile and (
		self.profile.profileLevel == "HARD" or 
		self.profile.profileLevel == "EXTREME" or 
		self.profile.profileLevel == "Zero Lua"
	)

	self.counter = self.counter + 1
	local entropy = (self.seed * 37 + self.counter * 19 + #nodes * 13) % 256

	-- Copy nodes to transformable buffer
	local working = {}
	for _, n in ipairs(nodes) do
		table.insert(working, {
			comb = n.comb or (type(n[1]) == "number" and n[1]) or 1,
			dst = n.dst or n.dstState or (type(n[2]) == "number" and n[2]) or 0,
			s1 = n.s1 or n.src or n.srcState or (type(n[3]) == "number" and n[3]) or 0,
			s2 = n.s2 or n.kIdx or (type(n[4]) == "number" and n[4]) or 0,
			paramA = n.paramA or (type(n[5]) == "number" and n[5]) or 0,
			paramB = n.paramB or (type(n[6]) == "number" and n[6]) or 0,
		})
	end

	local mopMap = self.profile and self.profile.microOpcodeMap
	local mopReadReg = (mopMap and mopMap[1]) or 1
	local mopReadConst = (mopMap and mopMap[3]) or 3
	local mopCreateTemp = (mopMap and mopMap[4]) or 4

	-- Pass 1: Independent read reordering (commutative loads into disjoint destination slots)
	if #working >= 2 and (entropy % 2 == 1) then
		local n1 = working[1]
		local n2 = working[2]
		if (n1.comb == mopReadReg or n1.comb == mopReadConst) and
		   (n2.comb == mopReadReg or n2.comb == mopReadConst) and
		   n1.dst ~= n2.dst then
			working[1], working[2] = n2, n1
		end
	end

	-- Pass 2: Opaque dead perturbation injection on dead scratch slots (disrupts GED heuristics)
	if isHardOrExtreme and #working >= 3 and (entropy % 3 == 0) then
		local deadSlot = 13 + (entropy % 4)
		local deadNode = {
			comb = mopCreateTemp,
			dst = deadSlot,
			s1 = 0,
			s2 = 0,
			paramA = 0,
			paramB = 0
		}
		table.insert(working, 2, deadNode)
	end

	-- Pass 3: Pack into flat numeric 6-tuples [comb, dst, s1, s2, paramA, paramB]
	local loweredNodes = {}
	for _, node in ipairs(working) do
		table.insert(loweredNodes, {
			node.comb,
			node.dst,
			node.s1,
			node.s2,
			node.paramA,
			node.paramB
		})
	end

	return {
		strategy = microGraph.strategy or 1,
		nodes = loweredNodes
	}
end

return GraphLowerer
