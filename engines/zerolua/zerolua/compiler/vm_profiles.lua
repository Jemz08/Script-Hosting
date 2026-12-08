-- This Script is Part of the Zero Lua Obfuscator v4.1
--
-- vm_profiles.lua
--
-- Manages per-prototype polymorphic VM profiles for Zero Lua v4.1
-- including randomized opcode vocabularies, multi-layout operand permutations,
-- multiple execution architectures (State-Threaded, Micro-Op Compositional,
-- Split-Vector Galois Scatter, Nested Decision Tree), scrambled register mappings,
-- outer ISA profiles, micro ISA profiles, hierarchical key derivation parameters,
-- and dynamic polymorphic ALU & Capability token mappings.

local RandomDomains = require("zerolua.random_domains")
local MicroOps = require("zerolua.compiler.micro_ops")
local SuperinstructionOptimizer = require("zerolua.compiler.superinstruction_optimizer")
local KeySchedule = require("zerolua.compiler.key_schedule")
local ISA = require("zerolua.compiler.isa")
local ProtectionPolicy = require("zerolua.compiler.protection_policy")
local LayoutPlan = require("zerolua.compiler.layout_plan")

local VMProfiles = {}

local BASE_OPCODE_NAMES = ISA.BASE_OPCODES

-- VM Execution Architectures (Poly-10 Core):
VMProfiles.ARCH_STATE_THREADED         = 1  -- Non-linear State-Evolving Morphing Dispatch
VMProfiles.ARCH_MICRO_OP_MACHINE       = 2  -- Compositional Micro-Operation Execution Machine
VMProfiles.ARCH_SPLIT_VECTOR_SCATTER   = 3  -- Dual-Token Galois Vector Scatter Dispatch
VMProfiles.ARCH_NESTED_DECISION_TREE   = 4  -- Non-Indexed Hierarchical Decision Tree Dispatch
VMProfiles.ARCH_3OP_REGISTER           = 5  -- 3-Operand Register Machine with Dynamic Permutations
VMProfiles.ARCH_STACK_EVAL             = 6  -- Stack-Based Forth/JVM Evaluation Engine
VMProfiles.ARCH_DUAL_ACCUMULATOR       = 7  -- Dual-Register Accumulator Engine (ACC/TMP)
VMProfiles.ARCH_INDIRECT_STATE_MACHINE = 8  -- Indirect State Transition Jump Engine
VMProfiles.ARCH_FUSED_SUPER_MACRO      = 9  -- Fused Superinstruction Macro Engine
VMProfiles.ARCH_EPHEMERAL_ZERO_ALLOC   = 10 -- Ephemeral Hybrid Zero-Allocation Engine
VMProfiles.ARCH_ACCELERATED_GALOIS      = 11 -- Accelerated Direct-Indexed Galois Engine
VMProfiles.ARCH_INDIRECT_JUMP_VECTOR   = 12 -- Zero Impact 9.0 Indirect Jump Vector Array
VMProfiles.ARCH_STATE_BOUND_CASCADED_FRAGMENTS = 13 -- Zero Impact 9.15 State-Bound Cascaded Fragments

-- Legacy aliases for backwards compatibility with test assertions
VMProfiles.DISPATCH_STATE   = VMProfiles.ARCH_STATE_THREADED
VMProfiles.DISPATCH_SPLIT   = VMProfiles.ARCH_SPLIT_VECTOR_SCATTER
VMProfiles.DISPATCH_SCATTER = VMProfiles.ARCH_NESTED_DECISION_TREE
VMProfiles.DISPATCH_DIRECT  = VMProfiles.ARCH_STATE_THREADED

-- Operand Layouts:
VMProfiles.LAYOUT_ABC = 0 -- [OP, A, B, C]
VMProfiles.LAYOUT_CAB = 1 -- [OP, C, A, B]
VMProfiles.LAYOUT_BCA = 2 -- [OP, B, C, A]
VMProfiles.LAYOUT_ACB = 3 -- [OP, A, C, B]
VMProfiles.LAYOUT_BAC = 4 -- [OP, B, A, C]
VMProfiles.LAYOUT_CBA = 5 -- [OP, C, B, A]

function VMProfiles.createProfile(protoId, seed, profileLevel, baseProfile, config)
	local rng = RandomDomains.get("VM")
	protoId = protoId or 0
	profileLevel = profileLevel or "EXTREME"

	-- P3: single validated source of truth for every layout dimension. The plan is
	-- build-level (memoized per seed) so a build cannot change layout halfway through,
	-- and prototype-level dimensions are order-independent.
	local planSeed = (config and (config.rawSeed or config.seed)) or seed
	if planSeed == nil then
		error("[ZeroLua:LAYOUT] profile seed missing; refusing an implicit layout default", 2)
	end
	local layoutPlan = LayoutPlan.deriveBuild(planSeed, profileLevel, config)
	local protoPlan = LayoutPlan.derivePrototype(layoutPlan, protoId)

	local opcodes
	local widths
	local dCoeff
	local dOffset
	local stateMul
	local stateAdd
	local regMul
	local regOffset
	local keyMode

	if baseProfile then
		opcodes = baseProfile.opcodes
		widths = baseProfile.opcodeWidths
		dCoeff = rng:random(11, 89) * 2 + 1
		dOffset = rng:random(7, 199)
		stateMul = rng:random(3, 17) * 2 + 1
		stateAdd = rng:random(11, 79)
		if profileLevel == "PERFORMANCE" or profileLevel == "Performance" then
			regMul = 23
			regOffset = 0
		else
			regMul = rng:random(11, 25) * 2 + 1
			regOffset = rng:random(3, 31)
		end
		keyMode = (baseProfile and baseProfile.keyMode) or rng:random(1, 3)
	else
		-- 1. Build-Specific Randomized Opcode Vocabulary
		local used = {}
		opcodes = {}
		widths = {}
		local allNames = {}

		for _, n in ipairs(BASE_OPCODE_NAMES) do
			table.insert(allNames, n)
		end

		-- Superinstruction synthesis per profile via Corpus-Driven Cost-Model (FusionScore)
		local superList = {}
		if not (config and config.superinstructions == false) then
			superList = SuperinstructionOptimizer.getOptimizedSuperinstructions(profileLevel, nil, config and config.trainingCorpus)
		end
		for _, n in ipairs(superList) do
			table.insert(allNames, n)
		end

		for _, name in ipairs(allNames) do
			local id
			repeat
				id = rng:random(11, 249)
			until not used[id]
			used[id] = true
			opcodes[name] = id
			widths[name] = (ISA.DEFAULT_OPCODE_WIDTHS and ISA.DEFAULT_OPCODE_WIDTHS[name]) or 4
		end

		-- 2. Non-linear Token Transformation Parameters (Modulo 256 Ring)
		dCoeff = rng:random(11, 89) * 2 + 1 -- guaranteed coprime to 256
		dOffset = rng:random(7, 199)
		stateMul = rng:random(3, 17) * 2 + 1
		stateAdd = rng:random(11, 79)

		-- 3. Scrambled Register Storage Parameters
		if profileLevel == "PERFORMANCE" or profileLevel == "Performance" or profileLevel == "SAFE" or profileLevel == "Safe" then
			regMul = 23
			regOffset = 0
		else
			regMul = rng:random(11, 25) * 2 + 1
			regOffset = rng:random(3, 31)
		end

		-- 4. Key Schedule Derivation Mode
		keyMode = rng:random(1, 3)
	end

	-- 5. Operand layout per prototype (P3: derived from the build layout plan; the
	-- validity domain lives in layout_plan.lua and SAFE keeps the flat layout by policy)
	local layout = protoPlan.operandLayout

	-- 6. Execution architecture (P3: drawn from the LAYOUT domain, not from the seed that
	-- also drives region layout; every value is qualified by the arch matrix runner)
	local numBuckets = rng:random(3, 6)
	local dispatchMode
	if config and config.dispatchMode then
		dispatchMode = LayoutPlan.validateArch(config.dispatchMode)
	elseif baseProfile and baseProfile.dispatchMode then
		dispatchMode = baseProfile.dispatchMode
	elseif profileLevel == "PERFORMANCE" or profileLevel == "Performance" or profileLevel == "SAFE" or profileLevel == "Safe" then
		dispatchMode = VMProfiles.ARCH_ACCELERATED_GALOIS
	else
		dispatchMode = layoutPlan.dispatchArch
	end

	local protoSalt = rng:random(100, 9999)
	local keyMaterial = (baseProfile and baseProfile.keyMaterial) or KeySchedule.generateKeyMaterial(seed)
	local protoKey = KeySchedule.deriveProtoKey(keyMaterial, protoSalt, 64, keyMode)

	-- Polymorphic Per-Build / Per-Prototype Mappings (Â§3.1 & Â§3.2)
	local aluMap = (baseProfile and baseProfile.aluMap) or KeySchedule.deriveAluMap(protoKey, seed or 1337)
	local capMap = (baseProfile and baseProfile.capMap) or KeySchedule.deriveCapMap(protoKey, seed or 1337)

	-- 7. Prototype-Specific Semantic Profile (v4.1 / v10)
	local SemanticProfiles = require("zerolua.compiler.semantic_profiles")
	local semanticProfile = SemanticProfiles.createSemanticProfile(protoId, seed or 1337, profileLevel)
	semanticProfile.strategy = rng:random(1, 4)
	semanticProfile.tokenDomain = rng:random(11, 241)
	semanticProfile.stateDisplacement = rng:random(3, 97)
	semanticProfile.resolverDomain = (protoSalt * 13 + protoId * 17) % 65536
	-- P3: register domain is limited to the four domains RegisterMapper implements.
	semanticProfile.registerDomain = protoPlan.registerDomain
	semanticProfile.operandCodecMode = protoPlan.operandCodecMode

	-- 8. Dual-Bytecode Nested VM Profiles (v4.1) â€” P3: stream/codec/packing/fragmentation
	-- modes come from the layout plan instead of independent per-prototype draws.
	local outerIsaProfile = {
		streamMode = layoutPlan.streamMode,
		regionSalt = (protoSalt * 19 + 77) % 256,
		stepFactor = rng:random(1, 5) * 2 + 1
	}

	local microIsaProfile = {
		stateSlotCount = rng:random(4, 8),
		codecMode = layoutPlan.microCodecMode,
		entropyToken = (protoSalt * 31 + protoId * 53) % 256
	}

	local regionProfile = {
		regionShuffleKey = rng:random(1000, 99999),
		microStreamPacking = layoutPlan.microStreamPacking
	}

	local constantProfile = {
		fragmentationMode = layoutPlan.fragmentationMode,
		xorMask = rng:random(1, 255),
		-- Decoded strings are plaintext while cached. Keep the default working set
		-- small outside the explicit performance profile; callers may select zero.
		cacheCapacity = (config and config.constantCacheCapacity ~= nil) and config.constantCacheCapacity
			or ((profileLevel == "PERFORMANCE" or profileLevel == "Performance") and 64 or 512)
	}

	local stateProfile = {
		initVal = (protoSalt * 37 + 101) % 256,
		evolver = rng:random(11, 89) * 2 + 1
	}
	local defaultStateCoupling = (profileLevel == "PERFORMANCE" or profileLevel == "Performance"
		or profileLevel == "SAFE" or profileLevel == "Safe") and "amortized_bb" or "per_instruction"

	local effectiveStateCoupling = (config and config.stateCoupling) or defaultStateCoupling
	local formatVersion = (config and (config.formatVersion or config.instructionFormat)) or "vNext"

	local InstructionSchemaVNext = require("zerolua.compiler.instruction_schema_vnext")
	local MicroISA = require("zerolua.compiler.micro_isa")
	local vNextOpMap = (config and config.vNextOpMap) or (baseProfile and baseProfile.vNextOpMap)
	if not vNextOpMap and (formatVersion == "vNext") then
		-- P3: the opcode vocabulary salt is drawn from the LAYOUT domain (no implicit
		-- 1337 fallback and no seed%65536 collision between seeds 65536 apart).
		vNextOpMap = InstructionSchemaVNext.getOpcodeMapping(layoutPlan.opcodeSalt, 17)
	end
	
	-- P3: resolved grammar family (validated; drives both encoder and decoder naming).
	local resolvedGrammarFamily
	if config and config.grammarFamily ~= nil then
		resolvedGrammarFamily = LayoutPlan.validateGrammar(config.grammarFamily)
	elseif baseProfile and baseProfile.grammarFamily ~= nil then
		resolvedGrammarFamily = baseProfile.grammarFamily
	else
		resolvedGrammarFamily = layoutPlan.grammarFamily
	end

	-- P3: micro-op token permutation is derived from the LAYOUT domain instead of the
	-- base salt, so it is independent from the region keystream seed.
	local microOpcodeMap = (config and config.microOpcodeMap)
		or (baseProfile and baseProfile.microOpcodeMap)
		or MicroISA.getOpcodePermutation(layoutPlan.microTokenSeed)

	-- P01.3: Audit manifest per prototype
	local auditManifest = {
		effectiveProfile = profileLevel,
		dispatchFamily = dispatchMode,
		stateCoupling = effectiveStateCoupling,
		constantCacheCapacity = constantProfile.cacheCapacity,
		cacheCapacity = (config and config.cacheCapacity) or 64,
		fallback = profileLevel == "PERFORMANCE",
		reason = "Resolved via VMProfiles config"
	}

	return {
		protoId = protoId,
		seed = seed or 0,
		formatVersion = formatVersion,
		instructionFormat = formatVersion,
		vNextOpMap = vNextOpMap,
		microOpcodeMap = microOpcodeMap,
		grammarFamily = resolvedGrammarFamily,
		constantSiteBinding = (config and config.constantSiteBinding ~= nil and config.constantSiteBinding)
			or (baseProfile and baseProfile.constantSiteBinding ~= nil and baseProfile.constantSiteBinding)
			or true,
		instructionLeaseBinding = (config and config.instructionLeaseBinding ~= nil and config.instructionLeaseBinding)
			or (baseProfile and baseProfile.instructionLeaseBinding ~= nil and baseProfile.instructionLeaseBinding)
			or true,
		lazyChildMaterialization = (config and config.lazyChildMaterialization ~= nil and config.lazyChildMaterialization)
			or (baseProfile and baseProfile.lazyChildMaterialization ~= nil and baseProfile.lazyChildMaterialization)
			or true,
		decoderGrammarFamily = (config and config.decoderGrammarFamily)
			or (baseProfile and baseProfile.decoderGrammarFamily)
			or ("vnext-family" .. tostring(resolvedGrammarFamily)),
		rawSeed = (config and config.rawSeed) or (baseProfile and baseProfile.rawSeed) or seed,
		profileLevel = profileLevel,
		opcodes = opcodes,
		opcodeWidths = widths,
		operandLayout = layout,
		dispatchMode = dispatchMode,
		numBuckets = numBuckets,
		dCoeff = dCoeff,
		dOffset = dOffset,
		stateMul = stateMul,
		stateAdd = stateAdd,
		regMul = regMul,
		regOffset = regOffset,
		protoSalt = protoSalt,
		keyMode = keyMode,
		keyMaterial = keyMaterial,
		protoKey = protoKey,
		aluMap = aluMap,
		capMap = capMap,
		semanticProfile = semanticProfile,
		outerIsaProfile = outerIsaProfile,
		microIsaProfile = microIsaProfile,
		regionProfile = regionProfile,
		constantProfile = constantProfile,
		stateProfile = stateProfile,
		stateCoupling = effectiveStateCoupling,
		operandMaterialization = (config and config.operandMaterialization ~= nil) and (config.operandMaterialization == true) or ((config == nil or config.operandMaterialization == nil) and true or false),
		helperDiversification = (config and config.helperDiversification ~= nil) and (config.helperDiversification == true) or ((config == nil or config.helperDiversification == nil) and true or false),
		boundedCache = (config and config.boundedCache ~= nil) and (config.boundedCache == true) or ((config == nil or config.boundedCache == nil) and true or false),
		cacheCapacity = (config and config.cacheCapacity ~= nil) and config.cacheCapacity or 64,
		constantCacheCapacity = constantProfile.cacheCapacity,
		profileBuild = (config and config.profileBuild == true) or false,
		production = (config and (config.production == true or config.release == true)) or false,
		release = (config and config.release == true) or false,
		adversaryTrace = (config and config.adversaryTrace == true) or false,
		leakageAudit = (config and (config.leakageAudit == true or config.LeakageAudit == true)) or false,
		opaqueErrors = ProtectionPolicy.resolveOpaqueErrors(config),
		layoutFingerprint = layoutPlan.fingerprint,
		auditManifest = auditManifest
	}
end

return VMProfiles
