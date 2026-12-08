-- This Script is Part of the Zero Lua Obfuscator v1.4
--
-- Vmify.lua
--
-- Compiles Lua AST into polymorphic register-based bytecode executed by an isolated runtime VM interpreter.

local Step = require("zerolua.step")
local BytecodeCompiler = require("zerolua.compiler.bytecode_compiler")

local Vmify = Step:extend()
Vmify.Description = "Compiles Lua AST into polymorphic register-based pure bytecode opcodes executed by an isolated runtime VM interpreter."
Vmify.Name = "Vmify"

Vmify.SettingsDescriptor = {}

function Vmify:init(settings)
	self.settings = settings or {}
end

local function inspectNode(node, seen, stats)
	if type(node) ~= "table" or seen[node] then return end
	seen[node] = true
	stats.nodes = stats.nodes + 1
	local kind = tostring(node.kind or "")
	if string.find(kind, "Function", 1, true) then stats.functions = stats.functions + 1 end
	if string.find(kind, "While", 1, true) or string.find(kind, "Repeat", 1, true)
		or string.find(kind, "ForStatement", 1, true) or string.find(kind, "ForIn", 1, true) then
		stats.loops = stats.loops + 1
	end
	if string.find(kind, "Call", 1, true) then stats.calls = stats.calls + 1 end
	for key, value in pairs(node) do
		if key ~= "scope" and key ~= "globalScope" and key ~= "parent" and type(value) == "table" then
			inspectNode(value, seen, stats)
		end
	end
end

function Vmify:apply(ast, pipeline)
	local stats = { nodes = 0, functions = 0, loops = 0, calls = 0 }
	inspectNode(ast, {}, stats)
	
	local ProtectionPolicy = require("zerolua.compiler.protection_policy")
	local policy, _ = ProtectionPolicy.resolvePolicy(self.settings, { stats = stats })
	
	local settings = {}
	for key, value in pairs(self.settings or {}) do settings[key] = value end
	settings.rawSeed = tonumber(self.settings.rawSeed or (pipeline and pipeline.rawSeed)) or self.settings.rawSeed
	settings.seed = tonumber(self.settings.seed or (pipeline and (pipeline.rawSeed or pipeline.Seed))) or 1337
	settings.workloadStats = stats
	settings.adaptive = policy.adaptive
	settings.largeWorkload = (stats.nodes >= 1800 or stats.functions >= 70 or stats.loops >= 24 or stats.calls >= 180)
	
	settings.stateCoupling = policy.stateCoupling
	settings.constantCacheCapacity = policy.constantCacheCapacity
	settings.cacheCapacity = policy.cacheCapacity
	settings.operandMaterialization = policy.operandMaterialization
	settings.formatVersion = "vNext"
	settings.instructionFormat = "vNext"
	
	-- Decoder Hardening Flags (Sophia Handoff Stage 14) - Mandatory Enforced
	settings.constantSiteBinding = (self.settings and self.settings.constantSiteBinding ~= nil) and self.settings.constantSiteBinding or true
	settings.instructionLeaseBinding = (self.settings and self.settings.instructionLeaseBinding ~= nil) and self.settings.instructionLeaseBinding or true
	settings.lazyChildMaterialization = (self.settings and self.settings.lazyChildMaterialization ~= nil) and self.settings.lazyChildMaterialization or true
	-- P3: grammar family is derived per build by layout_plan (validated {1,2}); the step
	-- no longer pins it. An explicit caller value still wins and is validated downstream.
	settings.grammarFamily = (self.settings and self.settings.grammarFamily) or nil
	settings.decoderGrammarFamily = (self.settings and self.settings.decoderGrammarFamily) or nil
	
	-- We do not downgrade to PERFORMANCE. We keep the requested profile (e.g. Zero Lua).
	-- The bytecode compiler will respect the policy.
	local rootProfile = policy.profileLevel
	
	local compiler = BytecodeCompiler:new(nil, rootProfile, settings, pipeline)
	return compiler:compile(ast)
end

return Vmify

