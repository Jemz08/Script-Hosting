local RegionLayout = require("zerolua.compiler.region_layout")
-- This Script is Part of the ZeroLua Obfuscator
--
-- bytecode_compiler.lua
--
-- Pure Register Bytecode Compiler that transforms AST directly into
-- flat instruction quads [op, A, B, C] executed by an isolated opcode VM interpreter.

local Ast = require("zerolua.ast")
local AstKind = Ast.AstKind
local ISA = require("zerolua.compiler.isa")
local VMProfiles = require("zerolua.compiler.vm_profiles")
local BlockEncoder = require("zerolua.compiler.block_encoder")
local VMRuntime = require("zerolua.compiler.vm_runtime")
local Parser = require("zerolua.parser")
local Enums = require("zerolua.enums")
local visitast = require("zerolua.visitast")
local RandomDomains = require("zerolua.random_domains")
local KeySchedule = require("zerolua.compiler.key_schedule")
local StreamEncoder = require("zerolua.compiler.stream_encoder")
local SemanticIR = require("zerolua.compiler.semantic_ir")
local GraphSynthesizer = require("zerolua.compiler.graph_synthesizer")
local SemanticLowerer = require("zerolua.compiler.semantic_lowerer")
local GraphLowerer = require("zerolua.compiler.graph_lowerer")
local GraphIntegrity = require("zerolua.compiler.graph_integrity")
local IRVerifier = require("zerolua.compiler.ir_verifier")
local RegionEncoder = require("zerolua.compiler.region_encoder")
local OuterVM = require("zerolua.compiler.outer_vm")
local MicroVM = require("zerolua.compiler.micro_vm")
local MicroISA = require("zerolua.compiler.micro_isa")
local OperandCodec = require("zerolua.compiler.operand_codec")
local RegisterMapper = require("zerolua.compiler.register_mapper")
local ConstantRuntime = require("zerolua.compiler.constant_runtime")
local RuntimeFingerprint = require("zerolua.compiler.runtime_fingerprint")

-- P8/P7: the load-bearing guard word and its residue contract. Declared once so the publisher
-- (the region getter, P8) and every consumer (the getK residue check, and the P7\n-- execution-bound opening bind) can never disagree about what the word is.
local GUARD_WORD_SLOT = 28
local GUARD_WORD_MOD = 149796
local GUARD_WORD_RESIDUE = 7
local GUARD_WORD_OFFSET = 3

local BytecodeCompiler = {}

function BytecodeCompiler:new(parent, profileLevel, compilerConfig, pipeline)
	compilerConfig = compilerConfig or (parent and parent.compilerConfig) or {}
	local curPipeline = pipeline or (parent and parent.pipeline)
	local profile
	local pSeed = tonumber((compilerConfig and compilerConfig.seed) or (curPipeline and (curPipeline.rawSeed or curPipeline.Seed)) or (parent and (parent.seed or (parent.profile and parent.profile.seed))) or 0) or 0
	if parent then
		local subId = #parent.K + 1
		profile = VMProfiles.createProfile(subId, pSeed, profileLevel or parent.profileLevel or "Zero Lua", parent.profile, compilerConfig)
	else
		profile = VMProfiles.createProfile(1, pSeed, profileLevel or "STRONG", nil, compilerConfig)
	end

	local keyMaterial
	if parent and parent.profile and parent.profile.keyMaterial then
		keyMaterial = parent.profile.keyMaterial
	elseif profile.keyMaterial then
		keyMaterial = profile.keyMaterial
	else
		keyMaterial = KeySchedule.generateKeyMaterial(profile.seed or 1337)
	end
	local protoSalt = profile.protoSalt or 1337
	local dCoeff = (protoSalt * 31 + 17) % 256
	if dCoeff % 2 == 0 then dCoeff = dCoeff + 1 end
	local dOffset = (protoSalt * 43 + 71) % 256
	profile.dCoeff = dCoeff
	profile.dOffset = dOffset
	profile.keyMaterial = keyMaterial

	local topProtoKey = KeySchedule.deriveProtoKey(keyMaterial, protoSalt, 64, profile.keyMode or 1)
	profile.protoKey = topProtoKey
	profile.aluMap = (parent and parent.profile and parent.profile.aluMap) or profile.aluMap or KeySchedule.deriveAluMap(topProtoKey, profile.seed or 1337)
	profile.capMap = (parent and parent.profile and parent.profile.capMap) or profile.capMap or KeySchedule.deriveCapMap(topProtoKey, profile.seed or 1337)

	local vmRng = RandomDomains.get("VM")
	local synthesizer = GraphSynthesizer.new(vmRng, profile)

	if curPipeline and curPipeline.apiHashCoeffs then
		profile.apiHashCoeffs = curPipeline.apiHashCoeffs
	elseif parent and parent.profile and parent.profile.apiHashCoeffs then
		profile.apiHashCoeffs = parent.profile.apiHashCoeffs
	end

	local compiler = {
		executionRepresentation = "REGIONS",
		profile = profile,
		profileLevel = profileLevel or (parent and parent.profileLevel) or "STRONG",
		compilerConfig = compilerConfig,
		pipeline = curPipeline,
		opcodes = profile.opcodes,
		opcodeWidths = profile.opcodeWidths,
		operandLayout = profile.operandLayout,
		synthesizer = synthesizer,
		code = {},
		instrOffsets = {},
		K = {},
		kLookup = {},
		regCount = 0,
		numLocals = 0,
		varMap = {},
		upvalues = {},
		upvalueMap = {},
		loopStack = {},
		parentCompiler = parent,
	}
	setmetatable(compiler, { __index = BytecodeCompiler })

	-- vNext wire format can only express the tag-decoder op set. Fused
	-- load+call / load+move / constant-store superinstructions lose their
	-- extra half on the vNext wire, so withhold them here and let the
	-- compiler fall back to the equivalent base-op sequences.
	if profile.formatVersion == "vNext" or profile.instructionFormat == "vNext" then
		local vNextUnsupported = {
			MOVE_CALL = true, LOADK_CALL = true, GETTABLE_CALL = true,
			GETUPVAL_CALL = true, GETGLOBAL_CALL = true,
			LOADK_MOVE = true, ADD_MOVE = true, CONCAT_MOVE = true,
			LOADK_SETTABLE = true, ADD_SETTABLE = true, GETTABLE_SETTABLE = true,
		}
		local filteredOpcodes = {}
		local dropped = false
		for name, id in pairs(profile.opcodes or {}) do
			if vNextUnsupported[name] then
				dropped = true
			else
				filteredOpcodes[name] = id
			end
		end
		if dropped then
			compiler.opcodes = filteredOpcodes
		end
	end
	
	if profile.leakageAudit and profile.auditManifest then
		local Logger = require("zerolua").Logger
		if Logger then
			Logger:info("Audit Manifest [Proto " .. tostring(parent and (#parent.K + 1) or 1) .. "]: " ..
				"Effective=" .. tostring(profile.auditManifest.effectiveProfile) .. " " ..
				"Dispatch=" .. tostring(profile.auditManifest.dispatchFamily) .. " " ..
				"Coupling=" .. tostring(profile.auditManifest.stateCoupling) .. " " ..
				"Fallback=" .. tostring(profile.auditManifest.fallback) .. " " ..
				"Reason=" .. tostring(profile.auditManifest.reason) .. " " ..
				"Family=" .. tostring(profile.auditManifest.family) .. " " ..
				"DiversityCoverage=" .. tostring(profile.auditManifest.diversityCoverage)
			)
		end
	end
	
	return compiler
end

function BytecodeCompiler:randName(len)
	len = len or 5
	local chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	local tail = chars .. "0123456789_"
	local attempt = 0
	while true do
		attempt = attempt + 1
		local want = len
		if attempt > 24 then want = len + math.floor(attempt / 24) end
		local name = chars:sub(math.random(1, 52), math.random(1, 52))
		for _ = 2, want do
			local idx = math.random(1, #tail)
			name = name .. tail:sub(idx, idx)
		end
		name = "_" .. name
		if RandomDomains.reserveName(name) then return name end
	end
end

function BytecodeCompiler:pushLoop()
	local lc = { breakJmps = {}, continueJmps = {}, blockDepth = #(self.blockStack or {}) }
	table.insert(self.loopStack, lc)
	return lc
end

function BytecodeCompiler:popLoop()
	return table.remove(self.loopStack)
end

function BytecodeCompiler:currentLoop()
	return self.loopStack[#self.loopStack]
end

function BytecodeCompiler:getRootCompiler()
	local c = self
	while c.parentCompiler do
		c = c.parentCompiler
	end
	return c
end

local function computeApiHash(s, baseSalt)
	if type(s) ~= "string" then return 0 end
	baseSalt = baseSalt or 1337
	local h = ((baseSalt % 99991 + 10007) * 31 + 2166136261) % 2147483647
	for i = 1, #s do
		h = ((h * 16777619 + string.byte(s, i) * 31 + (baseSalt % 97 + 13)) % 2147483647)
	end
	return h
end

function BytecodeCompiler:getBaseSalt()
	local root = self:getRootCompiler()
	if root.profile and root.profile.keyMaterial and root.profile.keyMaterial.baseSalt then
		return root.profile.keyMaterial.baseSalt
	end
	if root.profile and root.profile.baseSalt then
		return root.profile.baseSalt
	end
	return 1337
end

local function modInverse256(a)
	for x = 1, 255 do
		if (a * x) % 256 == 1 then
			return x
		end
	end
	return 1
end

function BytecodeCompiler:setConstant(kIdx, val)
	self.K[kIdx + 1] = val
end

-- Fixed-size binary nonce words: domain separator + full 32-bit values, never truncated text prefixes.
local function nonceWord(value)
	local v = tonumber(value) or 0
	if v < 0 then v = -v end
	v = math.floor(v) % 4294967296
	return string.char(v % 256, math.floor(v / 256) % 256, math.floor(v / 65536) % 256, math.floor(v / 16777216) % 256)
end

function BytecodeCompiler:encodePolymorphicString(val, idx, baseSalt, protoSalt)
	local pLen = #val
	if pLen == 0 then return {} end
	protoSalt = protoSalt or (self.profile and self.profile.protoSalt) or (self:getRootCompiler().profile and self:getRootCompiler().profile.protoSalt) or 1337
	
	local Aead = require("zerolua.compiler.aead")
	-- P9: domain separators come from this build's runtime fingerprint, so the artifact's own
	-- derivation (anchor + root key rolling commitment) must be replayed to open pool strings.
	local keyMaterial = (self.profile and self.profile.keyMaterial)
		or (self:getRootCompiler().profile and self:getRootCompiler().profile.keyMaterial)
	local rootKey = (self.profile and self.profile.keyMaterial and self.profile.keyMaterial.rootKey)
		or (self:getRootCompiler().profile and self:getRootCompiler().profile.keyMaterial and self:getRootCompiler().profile.keyMaterial.rootKey)
	if not rootKey or #rootKey ~= 32 then
		local km = KeySchedule.generateKeyMaterial(self.profile and self.profile.seed or 1337)
		keyMaterial = km
		rootKey = km.rootKey
	end
	
	local nonceKey = nonceWord(KeySchedule.runtimeDomain(keyMaterial, "poolKey")) .. nonceWord(idx) .. nonceWord(protoSalt)
	
	local stringKey = Aead.chacha20_crypt(rootKey, nonceKey, 0, string.rep("\0", 32))
	
	local nonceMsg = nonceWord(KeySchedule.runtimeDomain(keyMaterial, "poolMsg")) .. nonceWord(idx) .. nonceWord(protoSalt)
	
	local ciphertext = Aead.chacha20_crypt(stringKey, nonceMsg, 0, val)
	local packed = {}
	for i = 1, #ciphertext do
		packed[i] = string.byte(ciphertext, i)
	end
	
	return packed
end

function BytecodeCompiler:addConstant(val, useSiteToken)
	useSiteToken = useSiteToken or ((self.code and #self.code + 1) or 1)

	if val == nil then
		val = false
	end
	

	local StdApiNames = require("zerolua.std_api_names")
	if type(val) == "string" and StdApiNames.set[val] then
		local root = self:getRootCompiler()
		local baseSalt = self:getBaseSalt()
		local apiCoeffs = (self.profile and self.profile.apiHashCoeffs) or (root.profile and root.profile.apiHashCoeffs) or StdApiNames.getCoeffs(baseSalt)
		local hash = StdApiNames.computeHash(val, apiCoeffs.mult, apiCoeffs.mod, apiCoeffs.offset)
		return self:addConstant(hash, useSiteToken)
	end

	local root = self:getRootCompiler()
	local useFrag = (root.profile and root.profile.useStringFragmentation) or (root.compilerConfig and root.compilerConfig.useStringFragmentation) or false
	
	local key = type(val) .. ":" .. tostring(val)
	if type(val) == "string" and #val > 0 then
		if useFrag and useSiteToken then
			key = "string:" .. val .. ":site:" .. tostring(useSiteToken)
		elseif root.compilerConfig and root.compilerConfig.largeWorkload then
			-- Large applications often repeat service names, UI labels and table
			-- keys hundreds of times. One context-bound encoded entry avoids
			-- tripling the container and startup decode/index work.
			key = "string:" .. val
		else
			self.kFreq = self.kFreq or {}
			local count = self.kFreq[val] or 0
			self.kFreq[val] = count + 1
			local variant = count % 3
			key = "string:" .. val .. "@" .. tostring(variant)
		end
	end

	if self.kLookup[key] ~= nil then
		return self.kLookup[key]
	end

	local entry = val
	if type(val) == "string" then
		local baseSalt = self:getBaseSalt()
		local closureSalt = self.profile.protoSalt or 1337
		local root = self:getRootCompiler()
		local topProtoSalt = (root.profile and root.profile.protoSalt) or 1337
		
		if useFrag and #val > 0 then
			if not self.stringFragmenter then
				local StringFragmenter = require("zerolua.compiler.string_fragmenter")
				self.stringFragmenter = StringFragmenter.new(baseSalt, closureSalt, {
					seedProvider = function() return self:drawRecipeSeed() end,
				})
			end
			local actualUseSite = useSiteToken or (#self.K + 1)
			local recipe = self.stringFragmenter:fragmentString(val, actualUseSite)
			entry = { _isRecipe = true, recipe = recipe }
		else
			local idx = #self.K + 1
			local packed = self:encodePolymorphicString(val, idx, baseSalt, topProtoSalt)
			entry = { _arith = packed, _str = val }
		end
	end

	local idx = #self.K
	table.insert(self.K, entry)
	self.kLookup[key] = idx
	return idx
end

function BytecodeCompiler:addK(val, useSiteToken)
	return self:addConstant(val, useSiteToken)
end

-- Recipe format v2: per-string seed drawn from the dedicated RECIPE domain
-- (HKDF-SHA-256 crypto PRNG keyed by the build seed). Uniqueness is enforced
-- build-wide so no two protected strings ever share a recipe seed.
function BytecodeCompiler:drawRecipeSeed()
	local root = self:getRootCompiler()
	local used = root._recipeSeeds
	if not used then
		used = {}
		root._recipeSeeds = used
	end
	local rng = require("zerolua.random_domains").get("RECIPE")
	for _ = 1, 32 do
		local seed = rng:random(1, 2147483646)
		if not used[seed] then
			used[seed] = true
			return seed
		end
	end
	error("Recipe seed exhaustion: uniqueness guarantee violated", 2)
end

function BytecodeCompiler:getArgSlotOffset(argPos, w)
	return OperandCodec.getArgSlotOffset(self.operandLayout, argPos, w)
end

local function modInverse256(a)
	local x = a
	for i = 1, 4 do
		x = (x * (2 - a * x)) % 256
	end
	return (x + 256) % 256
end

local function getOperandWhitening(dip, slot, protoSalt)
	protoSalt = protoSalt or 1337
	slot = slot or 1
	return ((dip * (37 + slot * 18) + protoSalt * 53 + slot * 97) % 1024) - 512
end

function BytecodeCompiler:emit(opName, A, B, C)
	self.debugInstructions = self.debugInstructions or {}
	table.insert(self.debugInstructions, { op = opName, A = A, B = B, C = C, ip = #self.code + 1 })
	-- ZeroLua v4.4: Dynamic Multi-Dispatch Opcode Aliasing
	self.emitCount = (self.emitCount or 0) + 1
	local effectiveOpName = opName
	local altName = opName .. "_ALT"
	if self.opcodes[altName] and ((self.emitCount + (self.profile.protoSalt or 1337)) % 2 == 1) then
		effectiveOpName = altName
	end

	local root = self:getRootCompiler()
	local baseOp = root.opcodes[effectiveOpName] or root.opcodes[opName]
	if not baseOp then
		error("ZeroLua ISA Invariant Violation: Opcode '" .. tostring(opName) .. "' is not in active opcode vocabulary!", 0)
	end

	local targetTok = KeySchedule.getDispatchToken(baseOp, root.profile.keyMaterial, root.profile.seed)

	local protoSalt = self.profile.protoSalt or 1337
	local protoCoeff = (protoSalt * 31 + 17) % 256
	if protoCoeff % 2 == 0 then protoCoeff = protoCoeff + 1 end
	local protoOffset = (protoSalt * 43 + 71) % 256
	local inv = modInverse256(protoCoeff)

	local dipPos = (#self.code * 2 + 1)
	local dipMod = (dipPos * 13) % 256
	local op = (((targetTok - protoOffset - dipMod + 65536) % 256) * inv) % 256

	local w = (self.opcodeWidths and (self.opcodeWidths[effectiveOpName] or self.opcodeWidths[opName])) or 4
	local wTag = w - 2
	local opWord = op * 4 + wTag
	local startIdx = #self.code + 1
	table.insert(self.code, opWord)

	local layout = self.operandLayout or 0
	A = A or 0
	B = B or 0
	C = C or 0

	local w1 = getOperandWhitening(dipPos, 1, protoSalt)
	local w2 = getOperandWhitening(dipPos, 2, protoSalt)
	local w3 = getOperandWhitening(dipPos, 3, protoSalt)

	if w == 2 then
		table.insert(self.code, A + w1)
	elseif w == 3 then
		if layout == 1 or layout == 2 or layout == 4 then
			table.insert(self.code, B + w1)
			table.insert(self.code, A + w2)
		else
			table.insert(self.code, A + w1)
			table.insert(self.code, B + w2)
		end
	else
		if layout == 1 then
			table.insert(self.code, C + w1)
			table.insert(self.code, A + w2)
			table.insert(self.code, B + w3)
		elseif layout == 2 then
			table.insert(self.code, B + w1)
			table.insert(self.code, C + w2)
			table.insert(self.code, A + w3)
		elseif layout == 3 then
			table.insert(self.code, A + w1)
			table.insert(self.code, C + w2)
			table.insert(self.code, B + w3)
		elseif layout == 4 then
			table.insert(self.code, B + w1)
			table.insert(self.code, A + w2)
			table.insert(self.code, C + w3)
		elseif layout == 5 then
			table.insert(self.code, C + w1)
			table.insert(self.code, B + w2)
			table.insert(self.code, A + w3)
		else
			table.insert(self.code, A + w1)
			table.insert(self.code, B + w2)
			table.insert(self.code, C + w3)
		end
		for p = 5, w do
			local vmRng = RandomDomains.get("VM")
			table.insert(self.code, (vmRng and vmRng:random(0, 255)) or 0)
		end
	end

	table.insert(self.instrOffsets, startIdx)
	return #self.instrOffsets
end

function BytecodeCompiler:nextInstrIdx()
	return #self.instrOffsets + 1
end

function BytecodeCompiler:fixupJmp(instrIdx, targetInstrIdx, argPos)
	if not instrIdx or instrIdx < 1 then return end
	self.jumpTargets = self.jumpTargets or {}
	self.jumpEdges = self.jumpEdges or {}
	if targetInstrIdx then
		self.jumpTargets[targetInstrIdx] = true
		self.jumpEdges[instrIdx] = targetInstrIdx
	end
	local fromOffset = self.instrOffsets[instrIdx]
	if not fromOffset then return end
	local targetOffset = (targetInstrIdx and targetInstrIdx <= #self.instrOffsets and self.instrOffsets[targetInstrIdx]) or (#self.code + 1)
	local opWord = self.code[fromOffset]
	local w = (opWord % 4) + 2
	local byteDelta = targetOffset - fromOffset - w
	local slotOffset = self:getArgSlotOffset(argPos or 1, w)
	local slotIdx = fromOffset + slotOffset
	if slotIdx >= 1 and slotIdx <= #self.code then
		local protoSalt = self.profile.protoSalt or 1337
		local fromDip = (fromOffset - 1) * 2 + 1
		self.code[slotIdx] = byteDelta + getOperandWhitening(fromDip, slotOffset, protoSalt)
	end
end

function BytecodeCompiler:allocReg()
	self.regCount = self.regCount or 0
	local minReg = self.numLocals or 0
	if self.regCount < minReg then
		self.regCount = minReg
	end
	local r = self.regCount
	self.regCount = self.regCount + 1
	return r
end

function BytecodeCompiler:getVarReg(scope, id)
	local key = tostring(scope) .. ":" .. tostring(id)
	if self.varMap[key] == nil then
		local r = self.numLocals or 0
		self.varMap[key] = r
		self.numLocals = r + 1
		if self.numLocals > (self.regCount or 0) then
			self.regCount = self.numLocals
		end
	end
	return self.varMap[key]
end

function BytecodeCompiler:resolveUpvalue(scope, id)
	if not self.parentCompiler or not scope or scope.isGlobal then
		return nil
	end

	local key = tostring(scope) .. ":" .. tostring(id)
	if self.upvalueMap[key] ~= nil then
		return self.upvalueMap[key]
	end

	local parentReg = self.parentCompiler.varMap[key]
	local uvDesc = nil

	if parentReg ~= nil then
		uvDesc = { 0, parentReg, isUpval = 0, index = parentReg }
	else
		local pUvIdx = self.parentCompiler:resolveUpvalue(scope, id)
		if pUvIdx ~= nil then
			uvDesc = { 1, pUvIdx, isUpval = 1, index = pUvIdx }
		end
	end

	if uvDesc == nil then
		return nil
	end

	local uvIdx = #self.upvalues
	table.insert(self.upvalues, uvDesc)
	self.upvalueMap[key] = uvIdx
	return uvIdx
end

function BytecodeCompiler:compileSubProto(block, args)
	local subConfig = self.compilerConfig
	local subProfileLevel = self.profileLevel
	
	if self.compilerConfig and self.compilerConfig.adaptive then
		local loopCount, nodeCount, seen = 0, 0, {}
		local function scan(node)
			if type(node) ~= "table" or seen[node] then return end
			seen[node] = true
			nodeCount = nodeCount + 1
			local kind = tostring(node.kind or "")
			if string.find(kind, "While", 1, true) or string.find(kind, "Repeat", 1, true)
				or string.find(kind, "ForStatement", 1, true) or string.find(kind, "ForIn", 1, true) then
				loopCount = loopCount + 1
			end
			for key, value in pairs(node) do
				if key ~= "scope" and key ~= "globalScope" and key ~= "parent" and type(value) == "table" then scan(value) end
			end
		end
		scan(block)
		
		local ProtectionPolicy = require("zerolua.compiler.protection_policy")
		local stats = { nodes = nodeCount, loops = loopCount }
		
		-- Start from parent config but allow it to be re-evaluated
		local baseSettings = {}
		for key, value in pairs(self.compilerConfig) do baseSettings[key] = value end
		
		local policy, _ = ProtectionPolicy.resolvePolicy(baseSettings, { stats = stats })
		
		subConfig = {}
		for key, value in pairs(baseSettings) do subConfig[key] = value end
		
		subConfig.stateCoupling = policy.stateCoupling
		subConfig.constantCacheCapacity = policy.constantCacheCapacity
		subConfig.cacheCapacity = policy.cacheCapacity
		subConfig.operandMaterialization = policy.operandMaterialization
		subConfig.hotPrototype = policy.hotPrototype
		
		-- Decoder Hardening Flags propagation
		local _cfg = self.compilerConfig or self.config or {}
		subConfig.constantSiteBinding = (_cfg.constantSiteBinding ~= nil) and _cfg.constantSiteBinding or true
		subConfig.instructionLeaseBinding = (_cfg.instructionLeaseBinding ~= nil) and _cfg.instructionLeaseBinding or true
		subConfig.lazyChildMaterialization = (_cfg.lazyChildMaterialization ~= nil) and _cfg.lazyChildMaterialization or true
		subConfig.grammarFamily = _cfg.grammarFamily
		subConfig.decoderGrammarFamily = _cfg.decoderGrammarFamily
		
		-- Use the safe base profile level, not forcing PERFORMANCE downgrade unless specifically allowed
		subProfileLevel = policy.profileLevel
	end
	local sub = BytecodeCompiler:new(self, subProfileLevel, subConfig)
	local numFixed = 0
	if args then
		for _, argNode in ipairs(args) do
			if type(argNode) == "table" and argNode.kind == AstKind.VarargExpression then
				-- Vararg is not a fixed param
			else
				numFixed = numFixed + 1
				if type(argNode) == "table" and argNode.kind == AstKind.VariableExpression then
					sub:getVarReg(argNode.scope, argNode.id)
				elseif (type(argNode) == "number" or type(argNode) == "string") and block and block.scope then
					sub:getVarReg(block.scope, argNode)
				else
					sub:allocReg()
				end
			end
		end
	end
	sub.numFixedParams = numFixed
	sub.numParams = numFixed
	if block then
		sub:compileBlock(block)
	end
	sub:emit("RETURN", 0, -1, 0)
	local keyMat = (self.profile and self.profile.keyMaterial) or KeySchedule.generateKeyMaterial((self.profile and self.profile.seed) or 1337)
	sub.profile.protoSalt = sub.profile.protoSalt or ((#self.K + 1) * 37 + 101) % 65536
	sub.profile.parentProtoSalt = self.profile.protoSalt or 1337
	sub.profile.closureIndex = #self.K + 1
	sub:buildRegions(keyMat)
	return sub
end

function BytecodeCompiler:compileSubCallForExpand(rSub, subNode)
	local subMode = 0
	local subArgs = subNode.args or {}
	local numSlots = (subNode.kind == AstKind.PassSelfFunctionCallExpression) and (#subArgs + 2) or (#subArgs + 1)
	self.regCount = math.max(self.regCount, rSub + numSlots)
	if subNode.kind == AstKind.PassSelfFunctionCallExpression then
		local rSelf = rSub + 1
		self:compileExprToReg(subNode.base, rSelf)
		local nameNode = subNode.passSelfFunctionName or subNode.name
		local nameVal = (type(nameNode) == "table" and nameNode.value) or (type(nameNode) == "string" and nameNode)
		local kMethod = self:addConstant(nameVal)
		local isVNext = self.profile and (self.profile.formatVersion == "vNext" or self.profile.instructionFormat == "vNext")
		if isVNext then
			local rMethod = self:allocReg()
			self:emit("LOADK", rMethod, kMethod, 0)
			self:emit("GETTABLE", rSub, rSelf, rMethod)
		else
			self:emit("GETTABLE_K", rSub, rSelf, kMethod)
		end
		if #subArgs == 1 and subArgs[1].kind == AstKind.VarargExpression then
			subMode = 32 + 1
		elseif #subArgs > 1 and subArgs[#subArgs].kind == AstKind.VarargExpression then
			local sNumFixed = #subArgs - 1
			for si = 1, sNumFixed do
				self:compileExprToReg(subArgs[si], rSub + 1 + si)
			end
			subMode = 32 + (sNumFixed + 1)
		else
			for si, sArg in ipairs(subArgs) do
				self:compileExprToReg(sArg, rSub + 1 + si)
			end
			subMode = #subArgs + 1
		end
	else
		self:compileExprToReg(subNode.base, rSub)
		if #subArgs == 1 and subArgs[1].kind == AstKind.VarargExpression then
			subMode = 31
		elseif #subArgs > 1 and subArgs[#subArgs].kind == AstKind.VarargExpression then
			local sNumFixed = #subArgs - 1
			for si = 1, sNumFixed do
				self:compileExprToReg(subArgs[si], rSub + si)
			end
			subMode = 32 + sNumFixed
		else
			for si, sArg in ipairs(subArgs) do
				self:compileExprToReg(sArg, rSub + si)
			end
			subMode = #subArgs
		end
	end
	return subMode
end

function BytecodeCompiler:compileExprToReg(node, targetReg)
	if not node then
		self:emit("LOADNIL", targetReg, targetReg, 0)
		return targetReg
	end

	local k = node.kind

	if k == AstKind.NumberExpression then
		local kIdx = self:addConstant(node.value)
		self:emit("LOADK", targetReg, kIdx, 0)
	elseif k == AstKind.StringExpression then
		local kIdx = self:addConstant(node.value)
		self:emit("LOADK", targetReg, kIdx, 0)
	elseif k == AstKind.BooleanExpression then
		self:emit("LOADBOOL", targetReg, node.value and 1 or 0, 0)
	elseif k == AstKind.NilExpression then
		self:emit("LOADNIL", targetReg, targetReg, 0)
	elseif k == AstKind.VarargExpression then
		self:emit("VARARG", targetReg, 1, 0)
	elseif k == AstKind.VariableExpression or k == AstKind.AssignmentVariable then
		if node.scope and node.scope.isGlobal then
			local name = node.scope:getVariableName(node.id) or tostring(node.id)
			local constVal = (node.apiHash ~= nil and node.apiHash) or name
			local kIdx = self:addConstant(constVal)
			self:emit("GETGLOBAL", targetReg, kIdx, 0)
		else
			local varKey = tostring(node.scope) .. ":" .. tostring(node.id)
			local varReg = self.varMap[varKey]
			if varReg ~= nil then
				if targetReg ~= varReg then
					self:emit("MOVE", targetReg, varReg, 0)
				end
			else
				local uvIdx = self:resolveUpvalue(node.scope, node.id)
				if uvIdx ~= nil then
					self:emit("GETUPVAL", targetReg, uvIdx, 0)
				else
					local name = (node.scope and node.scope:getVariableName(node.id)) or tostring(node.id)
					local constVal = (node.apiHash ~= nil and node.apiHash) or name
					local kIdx = self:addConstant(constVal)
					self:emit("GETGLOBAL", targetReg, kIdx, 0)
				end
			end
		end
	elseif k == AstKind.AddExpression then
		local vmRng = RandomDomains.get("VM")
		local useAlt = (vmRng and vmRng:random(1, 100) > 60)
		local isVNext = self.profile and (self.profile.formatVersion == "vNext" or self.profile.instructionFormat == "vNext")
		if not isVNext and node.rhs.kind == AstKind.NumberExpression and not useAlt then
			local kIdx = self:addConstant(node.rhs.value)
			local rL = self:compileExpr(node.lhs)
			self:emit("ADD_K", targetReg, rL, kIdx)
		else
			local rL = self:compileExpr(node.lhs)
			local rR = self:compileExpr(node.rhs)
			local opName = (useAlt and self.opcodes["ADD_ALT"]) and "ADD_ALT" or "ADD"
			self:emit(opName, targetReg, rL, rR)
		end
	elseif k == AstKind.SubExpression or k == AstKind.MulExpression or k == AstKind.DivExpression or k == AstKind.ModExpression or k == AstKind.PowExpression then
		local vmRng = RandomDomains.get("VM")
		local useAlt = (vmRng and vmRng:random(1, 100) > 60)
		local rL = self:compileExpr(node.lhs)
		local rR = self:compileExpr(node.rhs)
		local opMap = {
			[AstKind.SubExpression] = (useAlt and self.opcodes["SUB_ALT"]) and "SUB_ALT" or "SUB",
			[AstKind.MulExpression] = "MUL",
			[AstKind.DivExpression] = "DIV",
			[AstKind.ModExpression] = "MOD",
			[AstKind.PowExpression] = "POW",
		}
		self:emit(opMap[k], targetReg, rL, rR)
	elseif k == AstKind.EqualsExpression then
		local rL = self:compileExpr(node.lhs)
		local rR = self:compileExpr(node.rhs)
		self:emit("LOADBOOL", targetReg, 0, 0)
		self:emit("EQ", 0, rL, rR)
		local jmpIdx = self:emit("JMP", 0, 0, 0)
		self:emit("LOADBOOL", targetReg, 1, 0)
		self:fixupJmp(jmpIdx, self:nextInstrIdx())
	elseif k == AstKind.NotEqualsExpression then
		local rL = self:compileExpr(node.lhs)
		local rR = self:compileExpr(node.rhs)
		self:emit("LOADBOOL", targetReg, 0, 0)
		self:emit("EQ", 1, rL, rR)
		local jmpIdx = self:emit("JMP", 0, 0, 0)
		self:emit("LOADBOOL", targetReg, 1, 0)
		self:fixupJmp(jmpIdx, self:nextInstrIdx())
	elseif k == AstKind.LessThanExpression then
		local rL = self:compileExpr(node.lhs)
		local rR = self:compileExpr(node.rhs)
		self:emit("LOADBOOL", targetReg, 0, 0)
		self:emit("LT", 0, rL, rR)
		local jmpIdx = self:emit("JMP", 0, 0, 0)
		self:emit("LOADBOOL", targetReg, 1, 0)
		self:fixupJmp(jmpIdx, self:nextInstrIdx())
	elseif k == AstKind.GreaterThanExpression then
		local rL = self:compileExpr(node.lhs)
		local rR = self:compileExpr(node.rhs)
		self:emit("LOADBOOL", targetReg, 0, 0)
		self:emit("LT", 0, rR, rL)
		local jmpIdx = self:emit("JMP", 0, 0, 0)
		self:emit("LOADBOOL", targetReg, 1, 0)
		self:fixupJmp(jmpIdx, self:nextInstrIdx())
	elseif k == AstKind.LessThanOrEqualsExpression then
		local rL = self:compileExpr(node.lhs)
		local rR = self:compileExpr(node.rhs)
		self:emit("LOADBOOL", targetReg, 0, 0)
		self:emit("LE", 0, rL, rR)
		local jmpIdx = self:emit("JMP", 0, 0, 0)
		self:emit("LOADBOOL", targetReg, 1, 0)
		self:fixupJmp(jmpIdx, self:nextInstrIdx())
	elseif k == AstKind.GreaterThanOrEqualsExpression then
		local rL = self:compileExpr(node.lhs)
		local rR = self:compileExpr(node.rhs)
		self:emit("LOADBOOL", targetReg, 0, 0)
		self:emit("LE", 0, rR, rL)
		local jmpIdx = self:emit("JMP", 0, 0, 0)
		self:emit("LOADBOOL", targetReg, 1, 0)
		self:fixupJmp(jmpIdx, self:nextInstrIdx())
	elseif k == AstKind.NotExpression then
		local rR = self:compileExpr(node.rhs)
		self:emit("NOT", targetReg, rR, 0)
	elseif k == AstKind.NegateExpression then
		local rR = self:compileExpr(node.rhs)
		self:emit("UNM", targetReg, rR, 0)
	elseif k == AstKind.LenExpression then
		local rR = self:compileExpr(node.rhs)
		self:emit("LEN", targetReg, rR, 0)
	elseif k == AstKind.OrExpression then
		self:compileExprToReg(node.lhs, targetReg)
		local rNot = self:allocReg()
		self:emit("NOT", rNot, targetReg, 0)
		local rTrue = self:allocReg()
		self:emit("LOADBOOL", rTrue, 1, 0)
		self:emit("EQ", 0, rNot, rTrue)
		local jmpToEnd = self:emit("JMP", 0, 0, 0)
		self:compileExprToReg(node.rhs, targetReg)
		self:fixupJmp(jmpToEnd, self:nextInstrIdx())
	elseif k == AstKind.AndExpression then
		self:compileExprToReg(node.lhs, targetReg)
		local rNot = self:allocReg()
		self:emit("NOT", rNot, targetReg, 0)
		local rTrue = self:allocReg()
		self:emit("LOADBOOL", rTrue, 1, 0)
		self:emit("EQ", 1, rNot, rTrue)
		local jmpToEnd = self:emit("JMP", 0, 0, 0)
		self:compileExprToReg(node.rhs, targetReg)
		self:fixupJmp(jmpToEnd, self:nextInstrIdx())
	elseif k == AstKind.IfElseExpression then
		local endJmps = {}
		local rCond = self:compileExpr(node.condition)
		local rNot = self:allocReg()
		self:emit("NOT", rNot, rCond, 0)
		local rTrue = self:allocReg()
		self:emit("LOADBOOL", rTrue, 1, 0)
		self:emit("EQ", 1, rNot, rTrue)
		local jmpElse = self:emit("JMP", 0, 0, 0)

		self:compileExprToReg(node.true_value, targetReg)
		table.insert(endJmps, self:emit("JMP", 0, 0, 0))

		self:fixupJmp(jmpElse, self:nextInstrIdx())

		if node.elseifs and #node.elseifs > 0 then
			for _, clause in ipairs(node.elseifs) do
				local rClauseCond = self:compileExpr(clause.condition)
				local rClauseNot = self:allocReg()
				self:emit("NOT", rClauseNot, rClauseCond, 0)
				self:emit("EQ", 1, rClauseNot, rTrue)
				local jmpNext = self:emit("JMP", 0, 0, 0)

				self:compileExprToReg(clause.value, targetReg)
				table.insert(endJmps, self:emit("JMP", 0, 0, 0))

				self:fixupJmp(jmpNext, self:nextInstrIdx())
			end
		end

		self:compileExprToReg(node.false_value, targetReg)
		local finalExitPos = self:nextInstrIdx()
		for _, jmpIdx in ipairs(endJmps) do
			self:fixupJmp(jmpIdx, finalExitPos)
		end
	elseif k == AstKind.StrCatExpression then
		local rL = self:compileExpr(node.lhs)
		local rR = self:compileExpr(node.rhs)
		self:emit("CONCAT", targetReg, rL, rR)
	elseif k == AstKind.IndexExpression then
		local isVNext = self.profile and (self.profile.formatVersion == "vNext" or self.profile.instructionFormat == "vNext")
		if not isVNext and (node.index.kind == AstKind.StringExpression or node.index.kind == AstKind.NumberExpression) then
			local kIdx = self:addConstant(node.index.value)
			local rB = self:compileExpr(node.base)
			self:emit("GETTABLE_K", targetReg, rB, kIdx)
		else
			local rB = self:compileExpr(node.base)
			local rI = self:compileExpr(node.index)
			self:emit("GETTABLE", targetReg, rB, rI)
		end
	elseif k == AstKind.TableConstructorExpression then
		self:emit("NEWTABLE", targetReg, 0, 0)
		local savedReg = math.max(self.regCount, self.numLocals or 0)
		local arrayIdx = 1
		for i, entry in ipairs(node.entries or {}) do
			self.regCount = savedReg
			if type(entry) == "table" and entry.kind == AstKind.KeyedTableEntry then
				local keyNode = entry.key
				local isConstKey = false
				local kIdx = nil
				if type(keyNode) == "table" and keyNode.kind == AstKind.StringExpression then
					kIdx = self:addConstant(keyNode.value)
					isConstKey = true
				elseif type(keyNode) == "string" then
					kIdx = self:addConstant(keyNode)
					isConstKey = true
				end
				local valNode = entry.value
				if type(valNode) == "string" then valNode = Ast.StringExpression(valNode)
				elseif type(valNode) == "number" then valNode = Ast.NumberExpression(valNode)
				elseif type(valNode) == "boolean" then valNode = Ast.BooleanExpression(valNode) end
				local rV = self:compileExpr(valNode)
				local isVNext = self.profile and (self.profile.formatVersion == "vNext" or self.profile.instructionFormat == "vNext")
				if isConstKey and kIdx ~= nil and not isVNext and self.opcodes["TABLE_SET_CHAIN"] then
					self:emit("TABLE_SET_CHAIN", targetReg, kIdx, rV)
				elseif isConstKey and kIdx ~= nil and not isVNext and self.opcodes["SETTABLE_K"] then
					self:emit("SETTABLE_K", targetReg, kIdx, rV)
				else
					local rK = self:compileExpr(keyNode)
					self:emit("SETTABLE", targetReg, rK, rV)
				end
			else
				local valNode = entry
				if type(entry) == "table" and entry.kind == AstKind.TableEntry and entry.value ~= nil then
					valNode = entry.value
				end
				if i == #node.entries and type(valNode) == "table" and valNode.kind == AstKind.VarargExpression then
					self:emit("VARARG", targetReg, -1, arrayIdx)
				elseif i == #node.entries and type(valNode) == "table" and (valNode.kind == AstKind.FunctionCallExpression or valNode.kind == AstKind.PassSelfFunctionCallExpression) and self.opcodes["CALL_TABLE_APPEND"] then
					if valNode.kind == AstKind.PassSelfFunctionCallExpression then
						local rSelf = self:compileExpr(valNode.base)
						local nameNode = valNode.passSelfFunctionName or valNode.name
						if type(nameNode) == "string" then nameNode = Ast.StringExpression(nameNode) end
						local rName = self:compileExpr(nameNode)
						local args = valNode.args or {}
						local rFunc = self:allocReg()
						if #args == 1 and args[1].kind == AstKind.VarargExpression then
							self.regCount = math.max(self.numLocals or 0, rFunc + 2)
							self:emit("GETTABLE", rFunc, rSelf, rName)
							self:emit("MOVE", rFunc + 1, rSelf, 0)
							local opC = arrayIdx * 32 + (16 + 1)
							self:emit("CALL_TABLE_APPEND", targetReg, rFunc, opC)
						elseif #args > 1 and args[#args].kind == AstKind.VarargExpression then
							local numFixed = #args - 1
							self.regCount = math.max(self.numLocals or 0, rFunc + 2 + numFixed)
							self:emit("GETTABLE", rFunc, rSelf, rName)
							self:emit("MOVE", rFunc + 1, rSelf, 0)
							for ai = 1, numFixed do self:compileExprToReg(args[ai], rFunc + 1 + ai) end
							local opC = arrayIdx * 32 + (16 + numFixed + 1)
							self:emit("CALL_TABLE_APPEND", targetReg, rFunc, opC)
						else
							self.regCount = math.max(self.numLocals or 0, rFunc + 2 + #args)
							self:emit("GETTABLE", rFunc, rSelf, rName)
							self:emit("MOVE", rFunc + 1, rSelf, 0)
							for ai, arg in ipairs(args) do self:compileExprToReg(arg, rFunc + 1 + ai) end
							local numArgs = #args + 1
							local opC = arrayIdx * 32 + (numArgs % 16)
							self:emit("CALL_TABLE_APPEND", targetReg, rFunc, opC)
						end
					else
						local args = valNode.args or {}
						local rFunc = self:allocReg()
						self:compileExprToReg(valNode.base, rFunc)
						if #args == 1 and args[1].kind == AstKind.VarargExpression then
							local opC = arrayIdx * 32 + 31
							self:emit("CALL_TABLE_APPEND", targetReg, rFunc, opC)
						elseif #args > 1 and args[#args].kind == AstKind.VarargExpression then
							local numFixed = #args - 1
							self.regCount = math.max(self.numLocals or 0, rFunc + 1 + numFixed)
							for ai = 1, numFixed do self:compileExprToReg(args[ai], rFunc + ai) end
							local opC = arrayIdx * 32 + (16 + numFixed)
							self:emit("CALL_TABLE_APPEND", targetReg, rFunc, opC)
						else
							self.regCount = math.max(self.numLocals or 0, rFunc + 1 + #args)
							for ai, arg in ipairs(args) do self:compileExprToReg(arg, rFunc + ai) end
							local numArgs = #args
							local opC = arrayIdx * 32 + (numArgs % 16)
							self:emit("CALL_TABLE_APPEND", targetReg, rFunc, opC)
						end
					end
				else
					local kIdx = self:addConstant(arrayIdx)
					if type(valNode) == "string" then
						valNode = Ast.StringExpression(valNode)
					elseif type(valNode) == "number" then
						valNode = Ast.NumberExpression(valNode)
					elseif type(valNode) == "boolean" then
						valNode = Ast.BooleanExpression(valNode)
					end
					local rV = self:compileExpr(valNode)
					local isVNext = self.profile and (self.profile.formatVersion == "vNext" or self.profile.instructionFormat == "vNext")
					if not isVNext and self.opcodes["TABLE_SET_CHAIN"] then
						self:emit("TABLE_SET_CHAIN", targetReg, kIdx, rV)
					elseif not isVNext and self.opcodes["SETTABLE_K"] then
						self:emit("SETTABLE_K", targetReg, kIdx, rV)
					else
						local rK = self:allocReg()
						self:emit("LOADK", rK, kIdx, 0)
						self:emit("SETTABLE", targetReg, rK, rV)
					end
					arrayIdx = arrayIdx + 1
				end
			end
		end
		self.regCount = savedReg

	elseif k == AstKind.PassSelfFunctionCallExpression then
		local rSelf = self:compileExpr(node.base)
		local nameNode = node.passSelfFunctionName or node.name
		local args = node.args or {}
		if type(nameNode) == "string" then
			nameNode = Ast.StringExpression(nameNode)
		end
		local rName = self:compileExpr(nameNode)
		local rFunc = self:allocReg()
			local lastArg = #args > 0 and args[#args]
			if #args == 1 and args[1].kind == AstKind.VarargExpression then
				self.regCount = math.max(self.numLocals or 0, rFunc + 2)
				self:emit("GETTABLE", rFunc, rSelf, rName)
				self:emit("MOVE", rFunc + 1, rSelf, 0)
				self:emit("CALL", rFunc, -101, 1)
			elseif #args > 1 and args[#args].kind == AstKind.VarargExpression then
				local numFixed = #args - 1
				self.regCount = math.max(self.numLocals or 0, rFunc + 2 + numFixed)
				self:emit("GETTABLE", rFunc, rSelf, rName)
				self:emit("MOVE", rFunc + 1, rSelf, 0)
				for i = 1, numFixed do
					self:compileExprToReg(args[i], rFunc + 1 + i)
				end
				self:emit("CALL", rFunc, -100 - (numFixed + 1), 1)
			elseif lastArg and type(lastArg) == "table" and (lastArg.kind == AstKind.FunctionCallExpression or lastArg.kind == AstKind.PassSelfFunctionCallExpression) and self.opcodes["CALL_EXPAND"] then
				local numFixed = #args - 1
				self.regCount = math.max(self.numLocals or 0, rFunc + 2 + numFixed)
				self:emit("GETTABLE", rFunc, rSelf, rName)
				self:emit("MOVE", rFunc + 1, rSelf, 0)
				for i = 1, numFixed do
					self:compileExprToReg(args[i], rFunc + 1 + i)
				end
				local rSub = rFunc + 1 + (numFixed + 1)
				local subMode = self:compileSubCallForExpand(rSub, lastArg)
				self:emit("CALL_EXPAND", rFunc, (numFixed + 1) * 64 + subMode, 1)
			else
				self.regCount = math.max(self.numLocals or 0, rFunc + 2 + #args)
				self:emit("GETTABLE", rFunc, rSelf, rName)
				self:emit("MOVE", rFunc + 1, rSelf, 0)
				for i, arg in ipairs(args) do
					self:compileExprToReg(arg, rFunc + 1 + i)
				end
				self:emit("CALL", rFunc, #args + 1, 1)
			end
			if targetReg ~= rFunc then
				self:emit("MOVE", targetReg, rFunc, 0)
			end
	elseif k == AstKind.FunctionCallExpression then
		local rFunc = self:allocReg()
		self:compileExprToReg(node.base, rFunc)
		local args = node.args or {}
		local lastArg = #args > 0 and args[#args]
		if #args == 1 and args[1].kind == AstKind.VarargExpression then
			self:emit("CALL", rFunc, -1, 1)
		elseif #args > 1 and args[#args].kind == AstKind.VarargExpression then
			local numFixed = #args - 1
			self.regCount = math.max(self.numLocals or 0, rFunc + 1 + numFixed)
			for i = 1, numFixed do
				self:compileExprToReg(args[i], rFunc + i)
			end
			self:emit("CALL", rFunc, -100 - numFixed, 1)
		elseif lastArg and type(lastArg) == "table" and (lastArg.kind == AstKind.FunctionCallExpression or lastArg.kind == AstKind.PassSelfFunctionCallExpression) and self.opcodes["CALL_EXPAND"] then
			local numFixed = #args - 1
			self.regCount = math.max(self.numLocals or 0, rFunc + 1 + numFixed)
			for i = 1, numFixed do
				self:compileExprToReg(args[i], rFunc + i)
			end
			local rSub = rFunc + numFixed + 1
			local subMode = self:compileSubCallForExpand(rSub, lastArg)
			self:emit("CALL_EXPAND", rFunc, numFixed * 64 + subMode, 1)
		else
			self.regCount = math.max(self.numLocals or 0, rFunc + 1 + #args)
			for i, arg in ipairs(args) do
				self:compileExprToReg(arg, rFunc + i)
			end
			self:emit("CALL", rFunc, #args, 1)
		end
		if targetReg ~= rFunc then
			self:emit("MOVE", targetReg, rFunc, 0)
		end
	elseif k == AstKind.FunctionLiteralExpression then
		local kIdx = self:addConstant({ code = {} })
		local subCompiler = self:compileSubProto(node.body, node.args)
		local uvList = {}
		for _, uvDesc in ipairs(subCompiler.upvalues) do
			table.insert(uvList, { uvDesc.isUpval, uvDesc.index })
		end
		self:setConstant(kIdx, { code = subCompiler.code, upvalues = uvList, numParams = subCompiler.numFixedParams, profile = subCompiler.profile, encodedRegions = subCompiler.encodedRegions, regions = subCompiler.regions, K = subCompiler.K, sitePolicies = subCompiler.sitePolicies })
		self:emit("CLOSURE", targetReg, kIdx, #uvList)
	elseif k == AstKind.VarargExpression then
		self:emit("VARARG", targetReg, 1, 0)
	else
		-- Fallback load nil
		self:emit("LOADNIL", targetReg, targetReg, 0)
	end

	return targetReg
end

function BytecodeCompiler:compileExpr(node)
	local r = self:allocReg()
	self:compileExprToReg(node, r)
	return r
end

function BytecodeCompiler:compileStatement(stat)
	if not stat then return end

	local k = stat.kind

	if k == AstKind.LocalVariableDeclaration then
		local exprs = stat.expressions or {}
		local numIds = #stat.ids
		local numExprs = #exprs

		local varRegs = {}
		for i, id in ipairs(stat.ids) do
			varRegs[i] = self:getVarReg(stat.scope, id)
			self:detachBinding(stat.scope, id, varRegs[i])
		end

		if numIds == 1 and numExprs == 1 then
			self:compileExprToReg(exprs[1], varRegs[1])
			return
		end

		local rhsRegs = {}
		for i = 1, numExprs do
			local expr = exprs[i]
			if i == numExprs and numIds > numExprs and (expr.kind == AstKind.FunctionCallExpression or expr.kind == AstKind.PassSelfFunctionCallExpression) then
				local numNeeded = numIds - numExprs + 1
				local rFunc = self:allocReg()
				self.regCount = math.max(self.numLocals or 0, rFunc + math.max(numNeeded, 10))
				if expr.kind == AstKind.PassSelfFunctionCallExpression then
					local rSelf = self:compileExpr(expr.base)
					local nameNode = expr.passSelfFunctionName or expr.name
					local args = expr.args or {}
					if type(nameNode) == "string" then
						nameNode = Ast.StringExpression(nameNode)
					end
					local rName = self:compileExpr(nameNode)
					local lastArg = #args > 0 and args[#args]
					if #args == 1 and args[1].kind == AstKind.VarargExpression then
						self.regCount = math.max(self.numLocals or 0, rFunc + 2 + numNeeded)
						self:emit("GETTABLE", rFunc, rSelf, rName)
						self:emit("MOVE", rFunc + 1, rSelf, 0)
						self:emit("CALL", rFunc, -101, numNeeded)
					elseif #args > 1 and args[#args].kind == AstKind.VarargExpression then
						local numFixed = #args - 1
						self.regCount = math.max(self.numLocals or 0, rFunc + 2 + numFixed + numNeeded)
						self:emit("GETTABLE", rFunc, rSelf, rName)
						self:emit("MOVE", rFunc + 1, rSelf, 0)
						for ai = 1, numFixed do
							self:compileExprToReg(args[ai], rFunc + 1 + ai)
						end
						self:emit("CALL", rFunc, -100 - (numFixed + 1), numNeeded)
					elseif lastArg and type(lastArg) == "table" and (lastArg.kind == AstKind.FunctionCallExpression or lastArg.kind == AstKind.PassSelfFunctionCallExpression) and self.opcodes["CALL_EXPAND"] then
						local numFixed = #args - 1
						self.regCount = math.max(self.numLocals or 0, rFunc + 2 + numFixed + numNeeded)
						self:emit("GETTABLE", rFunc, rSelf, rName)
						self:emit("MOVE", rFunc + 1, rSelf, 0)
						for ai = 1, numFixed do
							self:compileExprToReg(args[ai], rFunc + 1 + ai)
						end
						local rSub = rFunc + 1 + (numFixed + 1)
						local subMode = self:compileSubCallForExpand(rSub, lastArg)
						self:emit("CALL_EXPAND", rFunc, (numFixed + 1) * 64 + subMode, numNeeded)
					else
						self.regCount = math.max(self.numLocals or 0, rFunc + 2 + #args + numNeeded)
						self:emit("GETTABLE", rFunc, rSelf, rName)
						self:emit("MOVE", rFunc + 1, rSelf, 0)
						for ai, arg in ipairs(args) do
							self:compileExprToReg(arg, rFunc + 1 + ai)
						end
						self:emit("CALL", rFunc, #args + 1, numNeeded)
					end
				else
					self:compileExprToReg(expr.base, rFunc)
					local args = expr.args or {}
					local lastArg = #args > 0 and args[#args]
					if #args == 1 and args[1].kind == AstKind.VarargExpression then
						self:emit("CALL", rFunc, -1, numNeeded)
					elseif #args > 1 and args[#args].kind == AstKind.VarargExpression then
						local numFixed = #args - 1
						self.regCount = math.max(self.numLocals or 0, rFunc + 1 + numFixed + numNeeded)
						for ai = 1, numFixed do
							self:compileExprToReg(args[ai], rFunc + ai)
						end
						self:emit("CALL", rFunc, -100 - numFixed, numNeeded)
					elseif lastArg and type(lastArg) == "table" and (lastArg.kind == AstKind.FunctionCallExpression or lastArg.kind == AstKind.PassSelfFunctionCallExpression) and self.opcodes["CALL_EXPAND"] then
						local numFixed = #args - 1
						self.regCount = math.max(self.numLocals or 0, rFunc + 1 + numFixed + numNeeded)
						for ai = 1, numFixed do
							self:compileExprToReg(args[ai], rFunc + ai)
						end
						local rSub = rFunc + numFixed + 1
						local subMode = self:compileSubCallForExpand(rSub, lastArg)
						self:emit("CALL_EXPAND", rFunc, numFixed * 64 + subMode, numNeeded)
					else
						self.regCount = math.max(self.numLocals or 0, rFunc + 1 + #args + numNeeded)
						for ai, arg in ipairs(args) do
							self:compileExprToReg(arg, rFunc + ai)
						end
						self:emit("CALL", rFunc, #args, numNeeded)
					end
				end
				for ri = 1, numNeeded do
					rhsRegs[i + ri - 1] = rFunc + ri - 1
				end
			elseif i == numExprs and numIds > numExprs and expr.kind == AstKind.VarargExpression then
				local numNeeded = numIds - numExprs + 1
				local rVa = self:allocReg()
				self.regCount = math.max(self.numLocals or 0, rVa + numNeeded)
				self:emit("VARARG", rVa, numNeeded, 0)
				for ri = 1, numNeeded do
					rhsRegs[i + ri - 1] = rVa + ri - 1
				end
			else
				rhsRegs[i] = self:compileExpr(expr)
			end
		end

		for i, varReg in ipairs(varRegs) do
			if rhsRegs[i] ~= nil then
				self:emit("MOVE", varReg, rhsRegs[i], 0)
			else
				self:emit("LOADNIL", varReg, varReg, 0)
			end
		end
	elseif k == AstKind.AssignmentStatement then
		local numLhs = #(stat.lhs or {})
		local exprs = stat.rhs or {}
		local numExprs = #exprs

		if numLhs == 1 and numExprs == 1 then
			local lhs = stat.lhs[1]
			local expr = exprs[1]
			if self.opcodes["LOADK_SETTABLE"] and lhs.kind == AstKind.AssignmentIndexing and (lhs.index.kind == AstKind.StringExpression or lhs.index.kind == AstKind.NumberExpression) and (expr.kind == AstKind.StringExpression or expr.kind == AstKind.NumberExpression or expr.kind == AstKind.BooleanExpression) then
				local rB = self:compileExpr(lhs.base)
				local kIdxKey = self:addConstant(lhs.index.value)
				local kIdxVal = self:addConstant(expr.value)
				self:emit("LOADK_SETTABLE", rB, kIdxKey, kIdxVal)
				return
			elseif lhs.kind == AstKind.AssignmentVariable and not (lhs.scope and lhs.scope.isGlobal) and (expr.kind == AstKind.NumberExpression or expr.kind == AstKind.StringExpression or expr.kind == AstKind.BooleanExpression or expr.kind == AstKind.NilExpression) then
				local varKey = tostring(lhs.scope) .. ":" .. tostring(lhs.id)
				local varReg = self.varMap[varKey]
				if varReg ~= nil then
					self:compileExprToReg(expr, varReg)
					return
				end
			end
		end

		local rhsRegs = {}
		for i = 1, numExprs do
			local expr = exprs[i]
			if i == numExprs and numLhs > numExprs and (expr.kind == AstKind.FunctionCallExpression or expr.kind == AstKind.PassSelfFunctionCallExpression) then
				local numNeeded = numLhs - numExprs + 1
				local rFunc = self:allocReg()
				self.regCount = math.max(self.numLocals or 0, rFunc + math.max(numNeeded, 10))
				if expr.kind == AstKind.PassSelfFunctionCallExpression then
					local rSelf = self:compileExpr(expr.base)
					local nameNode = expr.passSelfFunctionName or expr.name
					local args = expr.args or {}
					local lastArg = #args > 0 and args[#args]
					if type(nameNode) == "string" then
						nameNode = Ast.StringExpression(nameNode)
					end
					local rName = self:compileExpr(nameNode)
					if #args == 1 and args[1].kind == AstKind.VarargExpression then
						self.regCount = math.max(self.numLocals or 0, rFunc + 2 + numNeeded)
						self:emit("GETTABLE", rFunc, rSelf, rName)
						self:emit("MOVE", rFunc + 1, rSelf, 0)
						self:emit("CALL", rFunc, -101, numNeeded)
					elseif #args > 1 and args[#args].kind == AstKind.VarargExpression then
						local numFixed = #args - 1
						self.regCount = math.max(self.numLocals or 0, rFunc + 2 + numFixed + numNeeded)
						self:emit("GETTABLE", rFunc, rSelf, rName)
						self:emit("MOVE", rFunc + 1, rSelf, 0)
						for ai = 1, numFixed do
							self:compileExprToReg(args[ai], rFunc + 1 + ai)
						end
						self:emit("CALL", rFunc, -100 - (numFixed + 1), numNeeded)
					elseif lastArg and type(lastArg) == "table" and (lastArg.kind == AstKind.FunctionCallExpression or lastArg.kind == AstKind.PassSelfFunctionCallExpression) and self.opcodes["CALL_EXPAND"] then
						local numFixed = #args - 1
						self.regCount = math.max(self.numLocals or 0, rFunc + 2 + numFixed + numNeeded)
						self:emit("GETTABLE", rFunc, rSelf, rName)
						self:emit("MOVE", rFunc + 1, rSelf, 0)
						for ai = 1, numFixed do
							self:compileExprToReg(args[ai], rFunc + 1 + ai)
						end
						local rSub = rFunc + 1 + (numFixed + 1)
						local subMode = self:compileSubCallForExpand(rSub, lastArg)
						self:emit("CALL_EXPAND", rFunc, (numFixed + 1) * 64 + subMode, numNeeded)
					else
						self.regCount = math.max(self.numLocals or 0, rFunc + 2 + #args + numNeeded)
						self:emit("GETTABLE", rFunc, rSelf, rName)
						self:emit("MOVE", rFunc + 1, rSelf, 0)
						for ai, arg in ipairs(args) do
							self:compileExprToReg(arg, rFunc + 1 + ai)
						end
						self:emit("CALL", rFunc, #args + 1, numNeeded)
					end
				else
					self:compileExprToReg(expr.base, rFunc)
					local args = expr.args or {}
					local lastArg = #args > 0 and args[#args]
					if #args == 1 and args[1].kind == AstKind.VarargExpression then
						self:emit("CALL", rFunc, -1, numNeeded)
					elseif #args > 1 and args[#args].kind == AstKind.VarargExpression then
						local numFixed = #args - 1
						self.regCount = math.max(self.numLocals or 0, rFunc + 1 + numFixed + numNeeded)
						for ai = 1, numFixed do
							self:compileExprToReg(args[ai], rFunc + ai)
						end
						self:emit("CALL", rFunc, -100 - numFixed, numNeeded)
					elseif lastArg and type(lastArg) == "table" and (lastArg.kind == AstKind.FunctionCallExpression or lastArg.kind == AstKind.PassSelfFunctionCallExpression) and self.opcodes["CALL_EXPAND"] then
						local numFixed = #args - 1
						self.regCount = math.max(self.numLocals or 0, rFunc + 1 + numFixed + numNeeded)
						for ai = 1, numFixed do
							self:compileExprToReg(args[ai], rFunc + ai)
						end
						local rSub = rFunc + numFixed + 1
						local subMode = self:compileSubCallForExpand(rSub, lastArg)
						self:emit("CALL_EXPAND", rFunc, numFixed * 64 + subMode, numNeeded)
					else
						self.regCount = math.max(self.numLocals or 0, rFunc + 1 + #args + numNeeded)
						for ai, arg in ipairs(args) do
							self:compileExprToReg(arg, rFunc + ai)
						end
						self:emit("CALL", rFunc, #args, numNeeded)
					end
				end
				for ri = 1, numNeeded do
					rhsRegs[i + ri - 1] = rFunc + ri - 1
				end
			elseif i == numExprs and numLhs > numExprs and expr.kind == AstKind.VarargExpression then
				local numNeeded = numLhs - numExprs + 1
				local rVa = self:allocReg()
				self.regCount = math.max(self.numLocals or 0, rVa + numNeeded)
				self:emit("VARARG", rVa, numNeeded, 0)
				for ri = 1, numNeeded do
					rhsRegs[i + ri - 1] = rVa + ri - 1
				end
			else
				rhsRegs[i] = self:compileExpr(expr)
			end
		end

		for i, lhs in ipairs(stat.lhs or {}) do
			local valReg = rhsRegs[i]
			if not valReg then
				valReg = self:allocReg()
				self:emit("LOADNIL", valReg, valReg, 0)
			end

			if lhs.kind == AstKind.AssignmentVariable then
				if lhs.scope and lhs.scope.isGlobal then
					local name = lhs.scope:getVariableName(lhs.id) or tostring(lhs.id)
					local constVal = (lhs.apiHash ~= nil and lhs.apiHash) or name
					local kIdx = self:addConstant(constVal)
					self:emit("SETGLOBAL", valReg, kIdx, 0)
				else
					local varKey = tostring(lhs.scope) .. ":" .. tostring(lhs.id)
					local varReg = self.varMap[varKey]
					if varReg ~= nil then
						if varReg ~= valReg then
							self:emit("MOVE", varReg, valReg, 0)
						end
					else
						local uvIdx = self:resolveUpvalue(lhs.scope, lhs.id)
						if uvIdx ~= nil then
							self:emit("SETUPVAL", valReg, uvIdx, 0)
						else
							local vReg = self:getVarReg(lhs.scope, lhs.id)
							if vReg ~= valReg then
								self:emit("MOVE", vReg, valReg, 0)
							end
						end
					end
				end
			elseif lhs.kind == AstKind.AssignmentIndexing then
				local isVNext = self.profile and (self.profile.formatVersion == "vNext" or self.profile.instructionFormat == "vNext")
				if not isVNext and (lhs.index.kind == AstKind.StringExpression or lhs.index.kind == AstKind.NumberExpression) then
					local kIdx = self:addConstant(lhs.index.value)
					local rB = self:compileExpr(lhs.base)
					self:emit("SETTABLE_K", rB, kIdx, valReg)
				else
					local rB = self:compileExpr(lhs.base)
					local rI = self:compileExpr(lhs.index)
					self:emit("SETTABLE", rB, rI, valReg)
				end
			end
		end
	elseif k == AstKind.CompoundAddStatement or k == AstKind.CompoundSubStatement or k == AstKind.CompoundMulStatement or k == AstKind.CompoundDivStatement or k == AstKind.CompoundModStatement or k == AstKind.CompoundPowStatement or k == AstKind.CompoundConcatStatement then
		local opMap = {
			[AstKind.CompoundAddStatement] = Ast.AddExpression,
			[AstKind.CompoundSubStatement] = Ast.SubExpression,
			[AstKind.CompoundMulStatement] = Ast.MulExpression,
			[AstKind.CompoundDivStatement] = Ast.DivExpression,
			[AstKind.CompoundModStatement] = Ast.ModExpression,
			[AstKind.CompoundPowStatement] = Ast.PowExpression,
			[AstKind.CompoundConcatStatement] = Ast.StrCatExpression,
		}
		local readLhs = nil
		if stat.lhs.kind == AstKind.AssignmentVariable then
			readLhs = Ast.VariableExpression(stat.lhs.scope, stat.lhs.id)
		elseif stat.lhs.kind == AstKind.AssignmentIndexing then
			readLhs = Ast.IndexExpression(stat.lhs.base, stat.lhs.index)
		end
		if readLhs and opMap[k] then
			local binExpr = opMap[k](readLhs, stat.rhs)
			self:compileStatement(Ast.AssignmentStatement({ stat.lhs }, { binExpr }))
		end
	elseif k == AstKind.PassSelfFunctionCallStatement then
		local rSelf = self:compileExpr(stat.base)
		local nameNode = stat.passSelfFunctionName or stat.name
		local args = stat.args or {}
		if type(nameNode) == "string" then
			nameNode = Ast.StringExpression(nameNode)
		end
		local rName = self:compileExpr(nameNode)
		local rFunc = self:allocReg()
			local lastArg = #args > 0 and args[#args]
			if #args == 1 and args[1].kind == AstKind.VarargExpression then
				self.regCount = math.max(self.numLocals or 0, rFunc + 2)
				self:emit("GETTABLE", rFunc, rSelf, rName)
				self:emit("MOVE", rFunc + 1, rSelf, 0)
				self:emit("CALL", rFunc, -101, 0)
			elseif #args > 1 and args[#args].kind == AstKind.VarargExpression then
				local numFixed = #args - 1
				self.regCount = math.max(self.numLocals or 0, rFunc + 2 + numFixed)
				self:emit("GETTABLE", rFunc, rSelf, rName)
				self:emit("MOVE", rFunc + 1, rSelf, 0)
				for i = 1, numFixed do
					self:compileExprToReg(args[i], rFunc + 1 + i)
				end
				self:emit("CALL", rFunc, -100 - (numFixed + 1), 0)
			elseif lastArg and type(lastArg) == "table" and (lastArg.kind == AstKind.FunctionCallExpression or lastArg.kind == AstKind.PassSelfFunctionCallExpression) and self.opcodes["CALL_EXPAND"] then
				local numFixed = #args - 1
				self.regCount = math.max(self.numLocals or 0, rFunc + 2 + numFixed)
				self:emit("GETTABLE", rFunc, rSelf, rName)
				self:emit("MOVE", rFunc + 1, rSelf, 0)
				for i = 1, numFixed do
					self:compileExprToReg(args[i], rFunc + 1 + i)
				end
				local rSub = rFunc + 1 + (numFixed + 1)
				local subMode = self:compileSubCallForExpand(rSub, lastArg)
				self:emit("CALL_EXPAND", rFunc, (numFixed + 1) * 64 + subMode, 0)
			else
				self.regCount = math.max(self.numLocals or 0, rFunc + 2 + #args)
				self:emit("GETTABLE", rFunc, rSelf, rName)
				self:emit("MOVE", rFunc + 1, rSelf, 0)
				for i, arg in ipairs(args) do
					self:compileExprToReg(arg, rFunc + 1 + i)
				end
				self:emit("CALL", rFunc, #args + 1, 0)
			end
	elseif k == AstKind.FunctionCallStatement then
		local args = stat.args or {}
		local lastArg = #args > 0 and args[#args]
		if #args == 0 and stat.base.kind == AstKind.IndexExpression and (stat.base.index.kind == AstKind.StringExpression or stat.base.index.kind == AstKind.NumberExpression) and self.opcodes["GETTABLE_CALL"] then
			local rBase = self:compileExpr(stat.base.base)
			local kIdx = self:addConstant(stat.base.index.value)
			local rFunc = self:allocReg()
			self:emit("GETTABLE_CALL", rFunc, rBase, kIdx)
		elseif #args == 0 and stat.base.kind == AstKind.VariableExpression and not (stat.base.scope and stat.base.scope.isGlobal) and self.opcodes["MOVE_CALL"] then
			local varKey = tostring(stat.base.scope) .. ":" .. tostring(stat.base.id)
			local varReg = self.varMap[varKey]
			if varReg ~= nil then
				local rFunc = self:allocReg()
				self:emit("MOVE_CALL", rFunc, varReg, 0)
			else
				local rFunc = self:allocReg()
				self:compileExprToReg(stat.base, rFunc)
				self:emit("CALL", rFunc, 0, 0)
			end
		elseif stat.base.kind == AstKind.VariableExpression and stat.base.scope and stat.base.scope.isGlobal and #args == 1 and args[1].kind == AstKind.StringExpression and self.opcodes["GETGLOBAL_CALL"] then
			local funcName = stat.base.scope:getVariableName(stat.base.id) or tostring(stat.base.id)
			local constVal = (stat.base.apiHash ~= nil and stat.base.apiHash) or funcName
			local kFunc = self:addConstant(constVal)
			local kArg = self:addConstant(args[1].value)
			local rFunc = self:allocReg()
			self.regCount = math.max(self.numLocals or 0, rFunc + 2)
			self:emit("LOADK", rFunc + 1, kArg, 0)
			self:emit("GETGLOBAL_CALL", rFunc, kFunc, 1)
		else
			local rFunc = self:allocReg()
			self:compileExprToReg(stat.base, rFunc)
			if #args == 1 and args[1].kind == AstKind.VarargExpression then
				self:emit("CALL", rFunc, -1, 0)
			elseif #args > 1 and args[#args].kind == AstKind.VarargExpression then
				local numFixed = #args - 1
				self.regCount = math.max(self.numLocals or 0, rFunc + 1 + numFixed)
				for i = 1, numFixed do
					self:compileExprToReg(args[i], rFunc + i)
				end
				self:emit("CALL", rFunc, -100 - numFixed, 0)
			elseif lastArg and type(lastArg) == "table" and (lastArg.kind == AstKind.FunctionCallExpression or lastArg.kind == AstKind.PassSelfFunctionCallExpression) and self.opcodes["CALL_EXPAND"] then
				local numFixed = #args - 1
				self.regCount = math.max(self.numLocals or 0, rFunc + 1 + numFixed)
				for i = 1, numFixed do
					self:compileExprToReg(args[i], rFunc + i)
				end
				local rSub = rFunc + numFixed + 1
				local subMode = self:compileSubCallForExpand(rSub, lastArg)
				self:emit("CALL_EXPAND", rFunc, numFixed * 64 + subMode, 0)
			else
				self.regCount = math.max(self.numLocals or 0, rFunc + 1 + #args)
				for i, arg in ipairs(args) do
					self:compileExprToReg(arg, rFunc + i)
				end
				self:emit("CALL", rFunc, #args, 0)
			end
		end
	elseif k == AstKind.IfStatement then
		local rCond = self:compileExpr(stat.condition)

		local rNot = self:allocReg()
		self:emit("NOT", rNot, rCond, 0)
		local rTrue = self:allocReg()
		self:emit("LOADBOOL", rTrue, 1, 0)
		self:emit("EQ", 1, rNot, rTrue)
		local jmpToElse = self:emit("JMP", 0, 0, 0)
		self:compileBlock(stat.body)

		local endJmps = {}
		table.insert(endJmps, self:emit("JMP", 0, 0, 0))

		local currentPos = self:nextInstrIdx()
		self:fixupJmp(jmpToElse, currentPos)

		for _, eif in ipairs(stat.elseifs or {}) do
			local rEifCond = self:compileExpr(eif.condition)
			local rEifNot = self:allocReg()
			self:emit("NOT", rEifNot, rEifCond, 0)
			local rEifTrue = self:allocReg()
			self:emit("LOADBOOL", rEifTrue, 1, 0)
			self:emit("EQ", 1, rEifNot, rEifTrue)
			local jmpNext = self:emit("JMP", 0, 0, 0)
			self:compileBlock(eif.body)
			table.insert(endJmps, self:emit("JMP", 0, 0, 0))
			self:fixupJmp(jmpNext, self:nextInstrIdx())
		end

		if stat.elsebody then
			self:compileBlock(stat.elsebody)
		end

		local finalPos = self:nextInstrIdx()
		for _, jmpIdx in ipairs(endJmps) do
			self:fixupJmp(jmpIdx, finalPos)
		end
	elseif k == AstKind.WhileStatement then
		local lc = self:pushLoop()
		local startPos = self:nextInstrIdx()
		local rCond = self:compileExpr(stat.condition)
		local rNot = self:allocReg()
		self:emit("NOT", rNot, rCond, 0)
		local rTrue = self:allocReg()
		self:emit("LOADBOOL", rTrue, 1, 0)
		self:emit("EQ", 1, rNot, rTrue)
		local jmpEnd = self:emit("JMP", 0, 0, 0)
		self:compileBlock(stat.body)
		local jmpLoop = self:emit("JMP", 0, 0, 0)
		self:fixupJmp(jmpLoop, startPos)
		local exitPos = self:nextInstrIdx()
		self:fixupJmp(jmpEnd, exitPos)
		for _, jmpIdx in ipairs(lc.continueJmps or {}) do
			self:fixupJmp(jmpIdx, startPos)
		end
		for _, jmpIdx in ipairs(lc.breakJmps or {}) do
			self:fixupJmp(jmpIdx, exitPos)
		end
		self:popLoop()
	elseif k == AstKind.RepeatStatement then
		local lc = self:pushLoop()
	lc.repeatBody = stat.body
		local startPos = self:nextInstrIdx()
		self:compileBlock(stat.body, true)
		local condPos = self:nextInstrIdx()
		for _, jmpIdx in ipairs(lc.continueJmps or {}) do
			self:fixupJmp(jmpIdx, condPos)
		end
		local rCond = self:compileExpr(stat.condition)
	self:detachBlock(stat.body)
		local rNot = self:allocReg()
		self:emit("NOT", rNot, rCond, 0)
		local rTrue = self:allocReg()
		self:emit("LOADBOOL", rTrue, 1, 0)
		self:emit("EQ", 0, rNot, rTrue)
		local jmpExit = self:emit("JMP", 0, 0, 0)
		local jmpLoop = self:emit("JMP", 0, 0, 0)
		self:fixupJmp(jmpLoop, startPos)
		local exitPos = self:nextInstrIdx()
		self:fixupJmp(jmpExit, exitPos)
		for _, jmpIdx in ipairs(lc.breakJmps or {}) do
			self:fixupJmp(jmpIdx, exitPos)
		end
		self:popLoop()
	elseif k == AstKind.ForStatement then
		local lc = self:pushLoop()
		local rBase = self.numLocals or 0
		self.numLocals = rBase + 4
		self.regCount = self.numLocals
		self:compileExprToReg(stat.initialValue, rBase)
		self:compileExprToReg(stat.finalValue, rBase + 1)
		if stat.incrementBy then
			self:compileExprToReg(stat.incrementBy, rBase + 2)
		else
			local kIdx = self:addConstant(1)
			self:emit("LOADK", rBase + 2, kIdx, 0)
		end

		self:detachBinding(stat.scope, stat.id, rBase + 3)
		local prepIdx = self:emit("FORPREP", rBase, 0, 0)
		local loopStart = self:nextInstrIdx()
		self.varMap[tostring(stat.scope) .. ":" .. tostring(stat.id)] = rBase + 3

		self:compileBlock(stat.body)
		local continuePos = self:nextInstrIdx()
		self:detachBinding(stat.scope, stat.id, rBase + 3)
		local loopIdx = self:emit("FORLOOP", rBase, 0, 0)
		self:fixupJmp(prepIdx, loopIdx, 2)
		self:fixupJmp(loopIdx, loopStart, 2)
		local exitPos = self:nextInstrIdx()
		self:detachBinding(stat.scope, stat.id, rBase + 3)
		for _, jmpIdx in ipairs(lc.continueJmps or {}) do
			self:fixupJmp(jmpIdx, continuePos)
		end
		for _, jmpIdx in ipairs(lc.breakJmps or {}) do
			self:fixupJmp(jmpIdx, exitPos)
		end
		self:popLoop()
	elseif k == AstKind.ForInStatement then
		local lc = self:pushLoop()
		local rIter = self.numLocals or 0
		local rState = rIter + 1
		local rVar = rIter + 2
		self.numLocals = rIter + 3
		self.regCount = self.numLocals

		local exprs = stat.expressions or {}
		if #exprs == 1 and (exprs[1].kind == AstKind.FunctionCallExpression or exprs[1].kind == AstKind.PassSelfFunctionCallExpression) then
			local callNode = exprs[1]
			local rFunc = self:allocReg()
			if callNode.kind == AstKind.PassSelfFunctionCallExpression then
				local rSelf = self:compileExpr(callNode.base)
				local nameNode = callNode.passSelfFunctionName or callNode.name
				if type(nameNode) == "string" then
					nameNode = Ast.StringExpression(nameNode)
				end
				local rName = self:compileExpr(nameNode)
				local args = callNode.args or {}
				if #args == 1 and args[1].kind == AstKind.VarargExpression then
					self.regCount = math.max(self.numLocals or 0, rFunc + 2 + 3)
					self:emit("GETTABLE", rFunc, rSelf, rName)
					self:emit("MOVE", rFunc + 1, rSelf, 0)
					self:emit("CALL", rFunc, -101, 3)
				elseif #args > 1 and args[#args].kind == AstKind.VarargExpression then
					local numFixed = #args - 1
					self.regCount = math.max(self.numLocals or 0, rFunc + 2 + numFixed + 3)
					self:emit("GETTABLE", rFunc, rSelf, rName)
					self:emit("MOVE", rFunc + 1, rSelf, 0)
					for i = 1, numFixed do
						self:compileExprToReg(args[i], rFunc + 1 + i)
					end
					self:emit("CALL", rFunc, -100 - (numFixed + 1), 3)
				else
					self.regCount = math.max(self.numLocals or 0, rFunc + 2 + #args + 3)
					self:emit("GETTABLE", rFunc, rSelf, rName)
					self:emit("MOVE", rFunc + 1, rSelf, 0)
					for i, arg in ipairs(args) do
						self:compileExprToReg(arg, rFunc + 1 + i)
					end
					self:emit("CALL", rFunc, #args + 1, 3)
				end
			else
				self:compileExprToReg(callNode.base, rFunc)
				local args = callNode.args or {}
				if #args == 1 and args[1].kind == AstKind.VarargExpression then
					self:emit("CALL", rFunc, -1, 3)
				elseif #args > 1 and args[#args].kind == AstKind.VarargExpression then
					local numFixed = #args - 1
					self.regCount = math.max(self.numLocals or 0, rFunc + 1 + numFixed + 3)
					for i = 1, numFixed do
						self:compileExprToReg(args[i], rFunc + i)
					end
					self:emit("CALL", rFunc, -100 - numFixed, 3)
				else
					self.regCount = math.max(self.numLocals or 0, rFunc + 1 + #args + 3)
					for i, arg in ipairs(args) do
						self:compileExprToReg(arg, rFunc + i)
					end
					self:emit("CALL", rFunc, #args, 3)
				end
			end
			self:emit("MOVE", rIter, rFunc, 0)
			self:emit("MOVE", rState, rFunc + 1, 0)
			self:emit("MOVE", rVar, rFunc + 2, 0)
		else
			if exprs[1] then self:compileExprToReg(exprs[1], rIter) else self:emit("LOADNIL", rIter, rIter, 0) end
			if exprs[2] then self:compileExprToReg(exprs[2], rState) else self:emit("LOADNIL", rState, rState, 0) end
			if exprs[3] then self:compileExprToReg(exprs[3], rVar) else self:emit("LOADNIL", rVar, rVar, 0) end
		end

		if self.opcodes["FORIN_PREP"] then
			self:emit("FORIN_PREP", rIter, rState, rVar)
		end

		local varRegs = {}
		for i, id in ipairs(stat.ids or {}) do
			varRegs[i] = self:getVarReg(stat.scope, id)
		end

		local loopStart = self:nextInstrIdx()

		local rCall = self:allocReg()
		self.regCount = math.max(self.numLocals or 0, rCall + math.max(3, #varRegs))
		self:emit("MOVE", rCall, rIter, 0)
		self:emit("MOVE", rCall + 1, rState, 0)
		self:emit("MOVE", rCall + 2, rVar, 0)
		self:emit("CALL", rCall, 2, #varRegs)

		for i = 1, #varRegs do
			self:detachBinding(stat.scope, stat.ids[i], varRegs[i])
			self:emit("MOVE", varRegs[i], rCall + i - 1, 0)
		end

		if #varRegs > 0 then
			self:emit("MOVE", rVar, varRegs[1], 0)
		end

		local rNil = self:allocReg()
		self:emit("LOADNIL", rNil, rNil, 0)
		self:emit("EQ", 1, varRegs[1] or rNil, rNil)
		local jmpExit = self:emit("JMP", 0, 0, 0)

		self:compileBlock(stat.body)

		local jmpLoop = self:emit("JMP", 0, 0, 0)
		self:fixupJmp(jmpLoop, loopStart)
		local exitPos = self:nextInstrIdx()
		for i, reg in ipairs(varRegs) do self:detachBinding(stat.scope, stat.ids[i], reg) end
		self:fixupJmp(jmpExit, exitPos)
		for _, jmpIdx in ipairs(lc.continueJmps or {}) do
			self:fixupJmp(jmpIdx, loopStart)
		end
		for _, jmpIdx in ipairs(lc.breakJmps or {}) do
			self:fixupJmp(jmpIdx, exitPos)
		end
		self:popLoop()
	elseif k == AstKind.BreakStatement then
		local lc = self:currentLoop()
		if lc then
			for i = #(self.blockStack or {}), lc.blockDepth + 1, -1 do
				local block = self.blockStack[i]
				if k ~= AstKind.ContinueStatement or block ~= lc.repeatBody then self:detachBlock(block) end
			end
			local jmpIdx = self:emit("JMP", 0, 0, 0)
			table.insert(lc.breakJmps, jmpIdx)
		end
	elseif k == AstKind.ContinueStatement then
		local lc = self:currentLoop()
		if lc then
			for i = #(self.blockStack or {}), lc.blockDepth + 1, -1 do
				local block = self.blockStack[i]
				if k ~= AstKind.ContinueStatement or block ~= lc.repeatBody then self:detachBlock(block) end
			end
			local jmpIdx = self:emit("JMP", 0, 0, 0)
			table.insert(lc.continueJmps, jmpIdx)
		end
	elseif k == AstKind.DoStatement then
		self:compileBlock(stat.body)
	elseif k == AstKind.LocalFunctionDeclaration then
		local varReg = self:getVarReg(stat.scope, stat.id)
		self:detachBinding(stat.scope, stat.id, varReg)
		local kIdx = self:addConstant({ code = {} })
		local subCompiler = self:compileSubProto(stat.body, stat.args)
		local uvList = {}
		for _, uvDesc in ipairs(subCompiler.upvalues) do
			table.insert(uvList, { uvDesc.isUpval, uvDesc.index })
		end
		self:setConstant(kIdx, { code = subCompiler.code, upvalues = uvList, numParams = subCompiler.numFixedParams, profile = subCompiler.profile, encodedRegions = subCompiler.encodedRegions, regions = subCompiler.regions, K = subCompiler.K, sitePolicies = subCompiler.sitePolicies })
		self:emit("CLOSURE", varReg, kIdx, #uvList)
	elseif k == AstKind.FunctionDeclaration then
		local kIdx = self:addConstant({ code = {} })
		local funcArgs = stat.args or {}
		local subCompiler = self:compileSubProto(stat.body, funcArgs)
		local uvList = {}
		for _, uvDesc in ipairs(subCompiler.upvalues) do
			table.insert(uvList, { uvDesc.isUpval, uvDesc.index })
		end
		self:setConstant(kIdx, { code = subCompiler.code, upvalues = uvList, numParams = subCompiler.numFixedParams, profile = subCompiler.profile, encodedRegions = subCompiler.encodedRegions, regions = subCompiler.regions, K = subCompiler.K, sitePolicies = subCompiler.sitePolicies })
		local cReg = self:allocReg()
		self:emit("CLOSURE", cReg, kIdx, #uvList)

		local indices = stat.indices or {}
		if #indices > 0 then
			local rTbl = self:allocReg()
			if stat.scope and stat.scope.isGlobal then
				local name = stat.scope:getVariableName(stat.id) or tostring(stat.id)
				local constVal = (stat.apiHash ~= nil and stat.apiHash) or name
				local kName = self:addConstant(constVal)
				self:emit("GETGLOBAL", rTbl, kName, 0)
			else
				local varKey = tostring(stat.scope) .. ":" .. tostring(stat.id)
				local varReg = self.varMap[varKey]
				if varReg ~= nil then
					self:emit("MOVE", rTbl, varReg, 0)
				else
					local uvIdx = self:resolveUpvalue(stat.scope, stat.id)
					if uvIdx ~= nil then
						self:emit("GETUPVAL", rTbl, uvIdx, 0)
					else
						local name = (stat.scope and stat.scope:getVariableName(stat.id)) or tostring(stat.id)
						local constVal = (stat.apiHash ~= nil and stat.apiHash) or name
						local kName = self:addConstant(constVal)
						self:emit("GETGLOBAL", rTbl, kName, 0)
					end
				end
			end

			for i = 1, #indices - 1 do
				local idxNode = indices[i]
				if type(idxNode) == "string" then idxNode = Ast.StringExpression(idxNode) end
				local rIdx = self:compileExpr(idxNode)
				self:emit("GETTABLE", rTbl, rTbl, rIdx)
			end

			local lastIdxNode = indices[#indices]
			if type(lastIdxNode) == "string" then lastIdxNode = Ast.StringExpression(lastIdxNode) end
			local rLastIdx = self:compileExpr(lastIdxNode)
			self:emit("SETTABLE", rTbl, rLastIdx, cReg)
		else
			if stat.scope and stat.scope.isGlobal then
				local name = stat.scope:getVariableName(stat.id) or tostring(stat.id)
				local constVal = (stat.apiHash ~= nil and stat.apiHash) or name
				local kNameIdx = self:addConstant(constVal)
				self:emit("SETGLOBAL", cReg, kNameIdx, 0)
			else
				local varKey = tostring(stat.scope) .. ":" .. tostring(stat.id)
				local varReg = self.varMap[varKey]
				if varReg ~= nil then
					self:emit("MOVE", varReg, cReg, 0)
				else
					local uvIdx = self:resolveUpvalue(stat.scope, stat.id)
					if uvIdx ~= nil then
						self:emit("SETUPVAL", cReg, uvIdx, 0)
					else
						local vReg = self:getVarReg(stat.scope, stat.id)
						self:emit("MOVE", vReg, cReg, 0)
					end
				end
			end
		end
	elseif k == AstKind.ReturnStatement then
		local args = stat.args or {}
		if #args == 0 then
			if self.opcodes["LOADNIL_RET"] then
				self:emit("LOADNIL_RET", 0, 0, 0)
			else
				self:emit("RETURN", 0, -1, 0)
			end
		elseif #args == 1 and args[1].kind == AstKind.VariableExpression then
			local varKey = tostring(args[1].scope) .. ":" .. tostring(args[1].id)
			local varReg = self.varMap[varKey]
			if varReg ~= nil and self.opcodes["MOVE_RET"] then
				self:emit("MOVE_RET", 0, varReg, 0)
			else
				local rStart = self:allocReg()
				self:compileExprToReg(args[1], rStart)
				self:emit("RETURN", rStart, rStart, 0)
			end
		elseif #args == 1 and (args[1].kind == AstKind.FunctionCallExpression or args[1].kind == AstKind.PassSelfFunctionCallExpression) and self.opcodes["CALL_RET"] then
			local callNode = args[1]
			local rFunc = self:allocReg()
			if callNode.kind == AstKind.PassSelfFunctionCallExpression then
				local rSelf = self:compileExpr(callNode.base)
				local nameNode = callNode.passSelfFunctionName or callNode.name
				if type(nameNode) == "string" then nameNode = Ast.StringExpression(nameNode) end
				local rName = self:compileExpr(nameNode)
				local cArgs = callNode.args or {}
				if #cArgs == 1 and cArgs[1].kind == AstKind.VarargExpression then
					self.regCount = math.max(self.numLocals or 0, rFunc + 2)
					self:emit("GETTABLE", rFunc, rSelf, rName)
					self:emit("MOVE", rFunc + 1, rSelf, 0)
					self:emit("CALL_RET", rFunc, -101, 0)
				elseif #cArgs > 1 and cArgs[#cArgs].kind == AstKind.VarargExpression then
					local numFixed = #cArgs - 1
					self.regCount = math.max(self.numLocals or 0, rFunc + 2 + numFixed)
					self:emit("GETTABLE", rFunc, rSelf, rName)
					self:emit("MOVE", rFunc + 1, rSelf, 0)
					for i = 1, numFixed do
						self:compileExprToReg(cArgs[i], rFunc + 1 + i)
					end
					self:emit("CALL_RET", rFunc, -100 - (numFixed + 1), 0)
				else
					self.regCount = math.max(self.numLocals or 0, rFunc + 2 + #cArgs)
					self:emit("GETTABLE", rFunc, rSelf, rName)
					self:emit("MOVE", rFunc + 1, rSelf, 0)
					for i, arg in ipairs(cArgs) do
						self:compileExprToReg(arg, rFunc + 1 + i)
					end
					self:emit("CALL_RET", rFunc, #cArgs + 1, 0)
				end
			else
				self:compileExprToReg(callNode.base, rFunc)
				local cArgs = callNode.args or {}
				if #cArgs == 1 and cArgs[1].kind == AstKind.VarargExpression then
					self:emit("CALL_RET", rFunc, -1, 0)
				elseif #cArgs > 1 and cArgs[#cArgs].kind == AstKind.VarargExpression then
					local numFixed = #cArgs - 1
					self.regCount = math.max(self.numLocals or 0, rFunc + 1 + numFixed)
					for i = 1, numFixed do
						self:compileExprToReg(cArgs[i], rFunc + i)
					end
					self:emit("CALL_RET", rFunc, -100 - numFixed, 0)
				else
					self.regCount = math.max(self.numLocals or 0, rFunc + 1 + #cArgs)
					for i, arg in ipairs(cArgs) do
						self:compileExprToReg(arg, rFunc + i)
					end
					self:emit("CALL_RET", rFunc, #cArgs, 0)
				end
			end
		elseif #args > 1 and (args[#args].kind == AstKind.FunctionCallExpression or args[#args].kind == AstKind.PassSelfFunctionCallExpression) and self.opcodes["CALL_EXPAND_RET"] then
			local numFixed = #args - 1
			local rStart = self:allocReg()
			self.regCount = math.max(self.numLocals or 0, rStart + numFixed)
			for i = 1, numFixed do
				self:compileExprToReg(args[i], rStart + i - 1)
			end
			local rSub = rStart + numFixed
			local subMode = self:compileSubCallForExpand(rSub, args[#args])
			self:emit("CALL_EXPAND_RET", rStart, numFixed * 64 + subMode, 0)
		elseif #args == 1 and args[1].kind == AstKind.VarargExpression then
			self:emit("RETURN", 0, -2, 0)
		elseif #args > 1 and args[#args].kind == AstKind.VarargExpression then
			local rStart = self:allocReg()
			local numFixed = #args - 1
			self.regCount = math.max(self.numLocals or 0, rStart + numFixed)
			for i = 1, numFixed do
				self:compileExprToReg(args[i], rStart + i - 1)
			end
			self:emit("RETURN", rStart, -100 - numFixed, 0)
		else
			local rStart = self:allocReg()
			self.regCount = math.max(self.numLocals or 0, rStart + #args)
			for i, arg in ipairs(args) do
				self:compileExprToReg(arg, rStart + i - 1)
			end
			self:emit("RETURN", rStart, rStart + #args - 1, 0)
		end
	end
end

function BytecodeCompiler:detachBlock(block)
	for _, stat in ipairs(block.statements or {}) do
		local ids = stat.kind == AstKind.LocalVariableDeclaration and stat.ids
			or stat.kind == AstKind.LocalFunctionDeclaration and {stat.id}
		for _, id in ipairs(ids or {}) do
			local reg = self.varMap[tostring(stat.scope) .. ":" .. tostring(id)]
			if reg then self:detachBinding(stat.scope, id, reg) end
		end
	end
end

function BytecodeCompiler:compileBlock(block, deferDetach)
	if not block or not block.statements then return end
	self.blockStack = self.blockStack or {}
	table.insert(self.blockStack, block)
	for _, stat in ipairs(block.statements) do
		if stat.kind ~= AstKind.NopStatement then
			self.regCount = self.numLocals or 0
			self:compileStatement(stat)
			self.regCount = self.numLocals or 0
		end
	end
	if not deferDetach then self:detachBlock(block) end
	table.remove(self.blockStack)
end

function BytecodeCompiler:buildRegions(keyMaterial)
	local vmRng = RandomDomains.get("VM")
	local lowerer = SemanticLowerer.new(self.profile, vmRng)
	local graphLowerer = GraphLowerer.new(self.profile, vmRng)
	local baseSalt = (keyMaterial and keyMaterial.baseSalt) or (self.profile and (self.profile.baseSalt or (self.profile.keyMaterial and self.profile.keyMaterial.baseSalt))) or 1337
	local protoSalt = self.profile.protoSalt or 1337
	self.profile.protoSalt = protoSalt
	local protoKey = KeySchedule.deriveProtoKey(keyMaterial, protoSalt, #self.code * 2, self.profile.keyMode or 1)
	self.profile.protoKey = protoKey
	local regEncoder = RegionEncoder.new(self.profile, vmRng, baseSalt)

	local leaderSet = { [1] = true }
	for targetIdx, _ in pairs(self.jumpTargets or {}) do
		leaderSet[targetIdx] = true
	end
	local debugInstrs = self.debugInstructions or {}
	for idx, instr in ipairs(debugInstrs) do
		local op = instr.op
		if op == "JMP" or op == "FORPREP" or op == "FORLOOP" or op == "CALL" or op == "RETURN" or op == "FORIN_PREP" then
			if idx + 1 <= #debugInstrs then
				leaderSet[idx + 1] = true
			end
		end
	end

	local regions = {}
	local currentRegion = { id = 1, microNodes = {}, regA = 0, regB = 0, regC = 0, startInstr = 1, opCodes = {}, opNames = {} }
	table.insert(regions, currentRegion)
	local maxRegionNodes = (self.profile and (self.profile.largeWorkload or self.profile.profileLevel == "EXTREME") and 96) or 32

	local prevCommitment = 1337

	for idx = 1, #debugInstrs - 1 do
		local cur = debugInstrs[idx]
		local nxt = debugInstrs[idx + 1]
		if (cur.op == "EQ" or cur.op == "LT" or cur.op == "LE" or cur.op == "TEST" or cur.op == "TESTSET") and nxt.op == "JMP" then
			if self.jumpEdges and self.jumpEdges[idx + 1] and not self.jumpEdges[idx] then
				self.jumpEdges[idx] = self.jumpEdges[idx + 1]
			end
		end
	end

	local isVNext = self.profile and (self.profile.formatVersion == "vNext" or self.profile.instructionFormat == "vNext")
	local vNextTmpReg = isVNext and self:allocReg()
	for idx, instr in ipairs(debugInstrs) do
		local prevInstr = idx > 1 and debugInstrs[idx - 1]
		local isPairedJmp = prevInstr and (prevInstr.op == "EQ" or prevInstr.op == "LT" or prevInstr.op == "LE" or prevInstr.op == "TEST" or prevInstr.op == "TESTSET") and instr.op == "JMP"
		local canSplit = not isPairedJmp
		if canSplit and ((idx > 1 and leaderSet[idx]) or #currentRegion.microNodes >= maxRegionNodes) then
			local predComm = prevCommitment
			local commData = GraphIntegrity.computeDistributedCommitment(
				currentRegion.microNodes,
				currentRegion.id,
				protoKey,
				(currentRegion.id * 31 + 101) % 65536,
				predComm
			)
			currentRegion.commitment = commData.commitment
			prevCommitment = commData.commitment

			currentRegion = { id = #regions + 1, microNodes = {}, regA = instr.A or 0, regB = instr.B or 0, regC = instr.C or 0, startInstr = idx, opCodes = {}, opNames = {} }
			table.insert(regions, currentRegion)
		end

		if isVNext then
			local op = instr.op
			if type(op) == "string" and op:sub(-4) == "_ALT" then
				op = op:sub(1, -5)
			end
			currentRegion.vNextInstructions = currentRegion.vNextInstructions or {}
			if op == "MOVE" then
				table.insert(currentRegion.vNextInstructions, { op = "MOVE", dst = instr.A, src = instr.B })
			elseif op == "RETURN" then
				if instr.B == -2 then
					table.insert(currentRegion.vNextInstructions, { op = "RETURN", mode = 3 })
				elseif instr.B <= -100 then
					table.insert(currentRegion.vNextInstructions, { op = "RETURN", mode = 4, reg = instr.A, count = (-instr.B) - 100 })
				elseif instr.B == -1 or instr.B < instr.A then
					table.insert(currentRegion.vNextInstructions, { op = "RETURN", mode = 0 })
				elseif instr.B == instr.A then
					table.insert(currentRegion.vNextInstructions, { op = "RETURN", mode = 1, reg = instr.A })
				else
					local cnt = (instr.B - instr.A) + 1
					table.insert(currentRegion.vNextInstructions, { op = "RETURN", mode = 2, reg = instr.A, count = cnt })
				end
			elseif op == "LOADK" then
				table.insert(currentRegion.vNextInstructions, { op = "LOADK", dst = instr.A, kIdx = instr.B })
			elseif op == "LOADBOOL" then
				table.insert(currentRegion.vNextInstructions, { op = "LOADBOOL", dst = instr.A, val = (instr.B == 1) })
			elseif op == "LOADNIL" then
				local cnt = (instr.B == -1 and 0) or ((instr.B >= instr.A) and (instr.B - instr.A + 1) or 1)
				table.insert(currentRegion.vNextInstructions, { op = "LOADNIL", dst = instr.A, count = cnt })
			elseif op == "GETGLOBAL" then
				table.insert(currentRegion.vNextInstructions, { op = "GETGLOBAL", dst = instr.A, kIdx = instr.B })
			elseif op == "SETGLOBAL" then
				table.insert(currentRegion.vNextInstructions, { op = "SETGLOBAL", src = instr.A, kIdx = instr.B })
			elseif op == "GETUPVAL" then
				table.insert(currentRegion.vNextInstructions, { op = "GETUPVAL", dst = instr.A, uv = instr.B })
			elseif op == "SETUPVAL" then
				table.insert(currentRegion.vNextInstructions, { op = "SETUPVAL", src = instr.A, uv = instr.B })
			elseif op == "GETTABLE" then
				table.insert(currentRegion.vNextInstructions, { op = "GETTABLE", dst = instr.A, tbl = instr.B, key = instr.C })
			elseif op == "SETTABLE" then
				table.insert(currentRegion.vNextInstructions, { op = "SETTABLE", tbl = instr.A, key = instr.B, val = instr.C })
			elseif op == "NEWTABLE" then
				table.insert(currentRegion.vNextInstructions, { op = "NEWTABLE", dst = instr.A, arrSize = instr.B, hashSize = instr.C })
			elseif op == "ADD" or op == "SUB" or op == "MUL" or op == "DIV" or op == "MOD" or op == "POW" or op == "CONCAT" then
				table.insert(currentRegion.vNextInstructions, { op = op, dst = instr.A, src1 = instr.B, src2 = instr.C })
			elseif op == "UNM" or op == "NOT" or op == "LEN" then
				table.insert(currentRegion.vNextInstructions, { op = op, dst = instr.A, src = instr.B })
			elseif op == "CALL" then
				table.insert(currentRegion.vNextInstructions, { op = "CALL", func = instr.A, numArgs = instr.B, numResults = instr.C })
			elseif op == "JMP" then
				table.insert(currentRegion.vNextInstructions, { op = "JMP", offset = instr.A })
			elseif op == "EQ" or op == "LT" or op == "LE" then
				table.insert(currentRegion.vNextInstructions, { op = op, left = instr.B, right = instr.C, sense = instr.A, offset = 1 })
			elseif op == "FORLOOP" then
				table.insert(currentRegion.vNextInstructions, { op = "FORLOOP", base = instr.A, offset = instr.B })
			elseif op == "FORPREP" then
				table.insert(currentRegion.vNextInstructions, { op = "FORPREP", base = instr.A, offset = instr.B })
			elseif op == "CLOSURE" then
				table.insert(currentRegion.vNextInstructions, { op = "CLOSURE", dst = instr.A, siteId = idx, childIdx = (instr.B or 0) + 1, upvals = instr.upvals or {} })
			elseif op == "CALL_EXPAND_RET" then
				table.insert(currentRegion.vNextInstructions, { op = "CALL_EXPAND_RET", func = instr.A, numArgs = instr.B, numResults = instr.C })
			elseif op == "CALL_EXPAND" then
				table.insert(currentRegion.vNextInstructions, { op = "CALL_EXPAND", func = instr.A, numArgs = instr.B, numResults = instr.C })
			elseif op == "CALL_RET" then
				table.insert(currentRegion.vNextInstructions, { op = "CALL_RET", func = instr.A, numArgs = instr.B, numResults = instr.C })
			elseif op == "CALL_TABLE_APPEND" then
				table.insert(currentRegion.vNextInstructions, { op = "CALL_TABLE_APPEND", target = instr.A, func = instr.B, opC = instr.C })
			elseif op == "FORIN_PREP" then
				table.insert(currentRegion.vNextInstructions, { op = "FORIN_PREP", base = instr.A, state = instr.B, ctrl = instr.C })
			elseif op == "VARARG" then
				table.insert(currentRegion.vNextInstructions, { op = "VARARG", dst = instr.A, count = instr.B, arrIdx = instr.C })
			elseif op == "ROBLOX_GETSERVICE" then
				local tmpReg = vNextTmpReg or self:allocReg()
				table.insert(currentRegion.vNextInstructions, { op = "LOADK", dst = tmpReg, kIdx = instr.C })
				table.insert(currentRegion.vNextInstructions, { op = "GETTABLE", dst = instr.A, tbl = instr.B, key = tmpReg })
			elseif op == "TABLE_SET_CHAIN" then
				table.insert(currentRegion.vNextInstructions, { op = "TABLE_SET_CHAIN", tbl = instr.A, key = instr.B, val = instr.C })
			elseif op == "JMP_COND" then
				table.insert(currentRegion.vNextInstructions, { op = "JMP", offset = instr.A })
			elseif op == "GETTABLE_K" then
				local tmpReg = vNextTmpReg or self:allocReg()
				table.insert(currentRegion.vNextInstructions, { op = "LOADK", dst = tmpReg, kIdx = instr.C })
				table.insert(currentRegion.vNextInstructions, { op = "GETTABLE", dst = instr.A, tbl = instr.B, key = tmpReg })
			elseif op == "SETTABLE_K" then
				local tmpReg = vNextTmpReg or self:allocReg()
				table.insert(currentRegion.vNextInstructions, { op = "LOADK", dst = tmpReg, kIdx = instr.B })
				table.insert(currentRegion.vNextInstructions, { op = "SETTABLE", tbl = instr.A, key = tmpReg, val = instr.C })
			elseif op == "ADD_K" then
				local kVal = self.K and self.K[instr.C + 1]
				if type(kVal) == "number" and kVal % 1 == 0 and kVal >= -32768 and kVal <= 32767 then
					table.insert(currentRegion.vNextInstructions, { op = "FUSED_ADD_IMM", dst = instr.A, src = instr.B, imm = kVal })
				else
					local tmpReg = vNextTmpReg or self:allocReg()
					table.insert(currentRegion.vNextInstructions, { op = "LOADK", dst = tmpReg, kIdx = instr.C })
					table.insert(currentRegion.vNextInstructions, { op = "ADD", dst = instr.A, src1 = instr.B, src2 = tmpReg })
				end
			elseif op == "LOADK_SETTABLE" then
				table.insert(currentRegion.vNextInstructions, { op = "LOADK_SETTABLE", tbl = instr.A, kKey = instr.B, kVal = instr.C })
			elseif op == "ADD_SETTABLE" then
				table.insert(currentRegion.vNextInstructions, { op = "ADD_SETTABLE", tbl = instr.A, key = instr.B, val = instr.C })
			elseif op == "LOADK_MOVE" then
				table.insert(currentRegion.vNextInstructions, { op = "LOADK_MOVE", dst = instr.A, kIdx = instr.B, src = instr.C })
			elseif op == "LOADK_CALL" then
				table.insert(currentRegion.vNextInstructions, { op = "LOADK_CALL", dst = instr.A, kIdx = instr.B, numArgs = instr.C })
			elseif op == "GETTABLE_CALL" then
				table.insert(currentRegion.vNextInstructions, { op = "GETTABLE_CALL", dst = instr.A, tbl = instr.B, key = instr.C })
			elseif op == "GETUPVAL_CALL" then
				table.insert(currentRegion.vNextInstructions, { op = "GETUPVAL_CALL", dst = instr.A, uv = instr.B, numArgs = instr.C })
			elseif op == "GETGLOBAL_CALL" then
				table.insert(currentRegion.vNextInstructions, { op = "GETGLOBAL_CALL", dst = instr.A, kIdx = instr.B, numArgs = instr.C })
			elseif op == "GETTABLE_SETTABLE" then
				table.insert(currentRegion.vNextInstructions, { op = "GETTABLE_SETTABLE", tbl = instr.A, key = instr.B, val = instr.C })
			elseif op == "ADD_MOVE" then
				table.insert(currentRegion.vNextInstructions, { op = "ADD_MOVE", dst = instr.A, src1 = instr.B, src2 = instr.C })
			elseif op == "MOVE_CALL" then
				table.insert(currentRegion.vNextInstructions, { op = "MOVE_CALL", dst = instr.A, src = instr.B, numArgs = instr.C })
			elseif op == "CONCAT_MOVE" then
				table.insert(currentRegion.vNextInstructions, { op = "CONCAT_MOVE", dst = instr.A, src1 = instr.B, src2 = instr.C })
			elseif op == "LOADNIL_RET" then
				table.insert(currentRegion.vNextInstructions, { op = "RETURN", mode = 0 })
			elseif op == "MOVE_RET" then
				table.insert(currentRegion.vNextInstructions, { op = "RETURN", mode = 1, reg = instr.A })
			else
				error(string.format("[ZeroLua vNext] Unsupported operation in experimental slice: %s", tostring(op)), 0)
			end
		end

		local opToLower = instr.op
		if opToLower == "JMP" and isPairedJmp then
			opToLower = "JMP_COND"
		end
		local recipe = lowerer:lowerOp(opToLower, instr.A, instr.B, instr.C, currentRegion.id)
		local lowered = graphLowerer:lowerGraph({ nodes = recipe or {} })
		for _, node in ipairs(lowered.nodes or {}) do
			table.insert(currentRegion.microNodes, node)
		end
		currentRegion.opCodes = currentRegion.opCodes or {}
		table.insert(currentRegion.opCodes, (self.opcodes and self.opcodes[opToLower]) or 0)
		currentRegion.opNames = currentRegion.opNames or {}
		table.insert(currentRegion.opNames, opToLower)
	end

	if currentRegion then
		local predComm = prevCommitment
		local commData = GraphIntegrity.computeDistributedCommitment(
			currentRegion.microNodes,
			currentRegion.id,
			protoKey,
			(currentRegion.id * 31 + 101) % 65536,
			predComm
		)
		currentRegion.commitment = commData.commitment
		prevCommitment = commData.commitment
	end

	local instrToRegion = {}
	for idx, tr in ipairs(regions) do
		local trEnd = (idx < #regions and regions[idx + 1].startInstr - 1) or #debugInstrs
		for ins = tr.startInstr, trEnd do
			instrToRegion[ins] = tr.id
		end
	end

	for i = 1, #regions do
		local r = regions[i]
		local startOffset = (self.instrOffsets and self.instrOffsets[r.startInstr]) or 1
		r.startDip = (startOffset - 1) * 2 + 1
		if i < #regions then
			local nextStartOffset = (self.instrOffsets and self.instrOffsets[regions[i + 1].startInstr]) or (#self.code + 1)
			r.endDip = (nextStartOffset - 1) * 2 + 1
			r.nextId = regions[i + 1].id
		else
			r.endDip = #self.code * 2 + 1
			r.nextId = 0
		end

		r.jumpId = 0
		local endInstr = (i < #regions and regions[i + 1].startInstr - 1) or #debugInstrs
		for insIdx = endInstr, r.startInstr, -1 do
			local targetInstr = self.jumpEdges and self.jumpEdges[insIdx]
			if targetInstr then
				local targetId = instrToRegion[targetInstr]
				if targetId and targetId ~= r.id then
					r.jumpId = targetId
					break
				end
			end
		end
		
		if #regions < 15 and #regions > 3 then
			-- print removed
		end
	end
	
	IRVerifier.verifyRegions(regions, self.profile.subId, "BytecodeCompiler")
	self.regions = regions
	local Logger = require("zerolua").Logger
	if Logger then Logger:info('[BUILD_REGIONS_COUNT] #regions=' .. tostring(#regions) .. ' subId=' .. tostring(self.profile and self.profile.subId)) end
	if self.profile and self.profile.adversaryTrace then
		_G.__ZERO_REGIONS = regions
	else
		_G.__ZERO_REGIONS = nil
	end
	self.encodedRegions = regEncoder:encodeRegionStream(regions)
	self.sitePolicies = {}
	for idx, r in ipairs(regions or {}) do
		if r.sitePolicy then
			self.sitePolicies[r.id or idx] = r.sitePolicy
		end
	end
	return self.encodedRegions
end

function BytecodeCompiler:serializeRegions(encodedRegions, regions, encCodeBytes, permutedAlphabet, baseSalt, vNames, ownerProtoSalt)
	baseSalt = baseSalt or 1337
	permutedAlphabet = permutedAlphabet or StreamEncoder.BASE85_ALPHABET
	local v_auth = (vNames and vNames.secretAuth) or "_secretAuth"
	local v_afT = (vNames and vNames.activeFrameTicket) or "_activeFrameTicket"
	local v_afER = (vNames and vNames.activeFrameExpectedRegion) or "_activeFrameExpectedRegion"
	local regionEntries = {}
	local dynCoeffs = RegionLayout.getDynCoeffs(baseSalt)

	for idx, r in ipairs(regions or {}) do
		local rPack = encodedRegions and encodedRegions[idx]
		local startDip = r.startDip or 1
		local endDip = r.endDip or ((encCodeBytes and #encCodeBytes + 1) or 1)
		local nextId = r.nextId or 0
		local numNodes = (rPack and rPack.numNodes) or #(r.microNodes or {})
		local commitment = (rPack and rPack.commitment) or (r.commitment or 0)
		local jumpId = (rPack and rPack.jumpId) or (r.jumpId or 0)
		local packedContext = (rPack and (rPack.packedContext or rPack.regContext)) or (r.packedContext or 1101300)

		local codeB85 = ""
		if self.executionRepresentation ~= "REGIONS" then
			local rolling = (baseSalt * dynCoeffs.rollBase + (r.id or idx) * dynCoeffs.rollReg) % 256
			local regCodeStream = {}
			for p = startDip, endDip - 1 do
				local b = (encCodeBytes and encCodeBytes[p]) or 0
				local bPos = p - startDip + 1
				local enc = (b + rolling * dynCoeffs.encRoll + baseSalt * dynCoeffs.encSalt + bPos * dynCoeffs.encPos) % 256
				rolling = (rolling * dynCoeffs.updRoll + enc * dynCoeffs.updEnc + b * dynCoeffs.updDec + bPos * dynCoeffs.updPos) % 256
				table.insert(regCodeStream, enc)
			end
			codeB85 = StreamEncoder.encodeBase85(regCodeStream, permutedAlphabet)
		end
		local nodeB85 = StreamEncoder.encodeBase85((rPack and rPack.stream) or {}, permutedAlphabet)
		local aluMask = math.floor((rPack and rPack.aluMask) or 0)
		local commInt = math.floor(commitment)

		local regId = r.id or idx
		local encRegId = (regId + commInt * dynCoeffs.regComm + baseSalt * dynCoeffs.regSalt) % 65536
		local encNumNodes = (numNodes + commInt * dynCoeffs.nodesComm + baseSalt * dynCoeffs.nodesSalt) % 65536
		local encStartDip = (startDip + commInt * dynCoeffs.dipComm + baseSalt * dynCoeffs.dipSalt) % 65536
		local encEndDip = (endDip + commInt * dynCoeffs.endComm + baseSalt * dynCoeffs.endSalt) % 65536
		local encNextId = (nextId + commInt * dynCoeffs.nextComm + baseSalt * dynCoeffs.nextSalt + regId * dynCoeffs.nextReg) % 65536
		local encJumpId = (jumpId + commInt * dynCoeffs.jumpComm + baseSalt * dynCoeffs.jumpSalt + regId * dynCoeffs.jumpReg) % 65536

		local fields = {
			tostring(encRegId), '"' .. codeB85 .. '"', '"' .. nodeB85 .. '"',
			tostring(encNumNodes), tostring(encStartDip), tostring(encEndDip),
			tostring(encJumpId), tostring(packedContext), string.format("%.0f", aluMask),
			tostring(encNextId), string.format("%.0f", commInt)
		}
		if self.profile and self.profile.profileBuild then
			local quoted = {}
			for _, name in ipairs(r.opNames or {}) do quoted[#quoted + 1] = '"' .. tostring(name) .. '"' end
			local payload = (#quoted > 0 and table.concat(quoted, ",")) or table.concat(r.opCodes or {}, ",")
			fields[13] = "{" .. payload .. "}"
		end
		local rSlots = RegionLayout.forSalt(baseSalt, idx)
		local entry = RegionLayout.serialize(fields, rSlots)
		table.insert(regionEntries, entry)
	end

	local p_a = self:randName(4)
	local p_t = self:randName(4)
	local p_r = self:randName(4)
	-- P10: the getter guard is different at every prototype. Four semantically identical shapes
	-- are emitted under a deterministic per-prototype choice, and the guard carries a unique
	-- diagnostic literal so one pattern/regex cannot strip the guard layer wholesale.
	-- (serializeRegions has no proto salt argument: fold the build salt, the prototype's
	-- region count and its profile proto salt into a deterministic per-prototype key.)
	-- P11: the owner prototype's salt is authoritative (the encoder that sealed these regions used its own
	-- per-prototype profile). Callers pass it explicitly; the fallback keeps root-prototype behaviour identical.
	local guardSeedKey = ((baseSalt or 0) + #regionEntries * 7919 + (ownerProtoSalt or (self.profile and self.profile.protoSalt) or 0)) % 1048576
	local protoAuthToken = ((baseSalt or 0) * 37 + (ownerProtoSalt or (self.profile and self.profile.protoSalt) or 0) * 1013 + 57) % 2147483647
	local kA = (guardSeedKey * 13 + 17) % 65536 + 1
	local kB = (protoAuthToken * kA) % 2147483647
	local diffExpr = "(((((" .. p_a .. "[1] or 0) * " .. tostring(kA) .. ") % 2147483647) - " .. tostring(kB) .. "))"
	local passExpr = "((" .. p_a .. " == " .. v_auth .. ") and (" .. diffExpr .. " == 0) and (" .. p_t .. " ~= nil) and (" .. p_t .. " == " .. v_afT .. ") and (" .. p_r .. " ~= nil) and ((" .. p_r .. " == " .. v_afER .. ") or (" .. p_r .. " == (" .. v_afER .. " - 1))))"

	local guardTag = "[ZeroLua:R01#" .. tostring(guardSeedKey) .. "]"
	-- P8: the guard is load-bearing. It publishes a word that the constant decoder later requires
	-- (checked in getK), so deleting the guard does not merely skip a check: every constant
	-- resolution in that prototype fails closed. The word keeps a build-constant residue so the
	-- runtime can verify it without knowing per-prototype constants.
	local GW_SLOT = GUARD_WORD_SLOT
	local GW_MOD = GUARD_WORD_MOD
	local GW_RESIDUE = GUARD_WORD_RESIDUE
	local GW_OFFSET = GUARD_WORD_OFFSET
	local p_gw = self:randName(3)
	local gwVal = "((((" .. tostring(guardSeedKey) .. " % " .. tostring(GW_MOD) .. ") * " .. tostring(GW_RESIDUE) .. ") + " .. tostring(GW_OFFSET) .. "))"
	local guardStr = "if not " .. passExpr .. " then error('" .. guardTag .. "', 0) end; local " .. p_gw .. " = " .. passExpr .. " and " .. gwVal .. " or nil; if not " .. passExpr .. " then return nil end;"
	if #regionEntries <= 30 then
		return "((function() local _all = {" .. table.concat(regionEntries, ",") .. "}; return function(" .. p_a .. "," .. p_t .. "," .. p_r .. ") " .. guardStr
			.. " if " .. p_r .. " and " .. passExpr .. " then local _rec = _all[" .. p_r .. " + " .. diffExpr .. "]; return _rec, " .. p_gw .. " end; return nil end end)())"
	else
		local chunkFns = {}
		local chunkSize = 30
		for c = 1, #regionEntries, chunkSize do
			local cEnd = math.min(c + chunkSize - 1, #regionEntries)
			local inner = {}
			for i = c, cEnd do
				inner[#inner + 1] = "if (" .. p_r .. " + " .. diffExpr .. ") == " .. i .. " and " .. passExpr .. " then return " .. regionEntries[i] .. ", " .. p_gw .. " end"
			end
			chunkFns[#chunkFns + 1] = "if " .. p_r .. " <= " .. cEnd .. " and " .. passExpr .. " then " .. table.concat(inner, "; ") .. " end"
		end
		return "function(" .. p_a .. "," .. p_t .. "," .. p_r .. ") " .. guardStr .. " if " .. p_r .. " and " .. passExpr .. " then " .. table.concat(chunkFns, ";\n") .. " end; return nil end"
	end
end

-- A lexical binding must detach its previous captured cell before reuse.
-- LOADNIL with B=-1 is an internal single-register detach, preserving its value.
function BytecodeCompiler:detachBinding(scope, id, reg)
	local root = self:getRootCompiler()
	local key = tostring(scope) .. ":" .. tostring(id)
	if root.capturedBindings and root.capturedBindings[key] then
		self:emit("LOADNIL", reg, -1, 0)
	end
end

function BytecodeCompiler:compile(ast)
	-- Automatic Register Spilling for Scopes with > 150 Local Declarations
	-- Prevents 8-bit register frame overflow and wraparound (registers >= 256 clobbering lower registers).
	local MAX_SAFE_LOCALS = 150
	local function spillScopeExcessLocals(block)
		if not block or not block.statements or not block.scope then return end
		local scope = block.scope
		local declCount = 0
		local spilledKeys = {}
		for _, stat in ipairs(block.statements) do
			if stat.kind == AstKind.LocalVariableDeclaration then
				for _, id in ipairs(stat.ids) do
					declCount = declCount + 1
					if declCount > MAX_SAFE_LOCALS then
						local key = tostring(stat.scope) .. ":" .. tostring(id)
						local name = stat.scope:getVariableName(id) or tostring(id)
						spilledKeys[key] = { name = name, scope = stat.scope, id = id }
					end
				end
			elseif stat.kind == AstKind.LocalFunctionDeclaration then
				declCount = declCount + 1
				if declCount > MAX_SAFE_LOCALS then
					local key = tostring(stat.scope) .. ":" .. tostring(stat.id)
					local name = stat.scope:getVariableName(stat.id) or tostring(stat.id)
					spilledKeys[key] = { name = name, scope = stat.scope, id = stat.id }
				end
			end
		end

		if declCount > MAX_SAFE_LOCALS then
			local spillId = scope:addVariable("__z_spill")
			local newStatements = {}
			local spillCreated = false

			for _, stat in ipairs(block.statements) do
				if not spillCreated then
					table.insert(newStatements, Ast.LocalVariableDeclaration(scope, { spillId }, { Ast.TableConstructorExpression({}) }))
					spillCreated = true
				end

				if stat.kind == AstKind.LocalVariableDeclaration then
					local unspilledIds, unspilledExprs, spilledAssigns = {}, {}, {}
					for i, id in ipairs(stat.ids) do
						local key = tostring(stat.scope) .. ":" .. tostring(id)
						local expr = stat.expressions and stat.expressions[i]
						if spilledKeys[key] then
							local lhs = Ast.AssignmentIndexing(Ast.VariableExpression(scope, spillId), Ast.StringExpression(spilledKeys[key].name))
							table.insert(spilledAssigns, { lhs = lhs, rhs = expr or Ast.NilExpression() })
						else
							table.insert(unspilledIds, id)
							if expr then table.insert(unspilledExprs, expr) end
						end
					end
					if #unspilledIds > 0 then
						table.insert(newStatements, Ast.LocalVariableDeclaration(stat.scope, unspilledIds, unspilledExprs))
					end
					for _, sa in ipairs(spilledAssigns) do
						table.insert(newStatements, Ast.AssignmentStatement({ sa.lhs }, { sa.rhs }))
					end
				elseif stat.kind == AstKind.LocalFunctionDeclaration then
					local key = tostring(stat.scope) .. ":" .. tostring(stat.id)
					if spilledKeys[key] then
						local lhs = Ast.AssignmentIndexing(Ast.VariableExpression(scope, spillId), Ast.StringExpression(spilledKeys[key].name))
						local fnLit = Ast.FunctionLiteralExpression(stat.args, stat.body)
						table.insert(newStatements, Ast.AssignmentStatement({ lhs }, { fnLit }))
					else
						table.insert(newStatements, stat)
					end
				else
					table.insert(newStatements, stat)
				end
			end
			block.statements = newStatements

			visitast(ast, function(node)
				if node.kind == AstKind.VariableExpression then
					local key = tostring(node.scope) .. ":" .. tostring(node.id)
					if spilledKeys[key] then
						node.kind = AstKind.IndexExpression
						node.base = Ast.VariableExpression(scope, spillId)
						node.index = Ast.StringExpression(spilledKeys[key].name)
					end
				elseif node.kind == AstKind.AssignmentVariable then
					local key = tostring(node.scope) .. ":" .. tostring(node.id)
					if spilledKeys[key] then
						node.kind = AstKind.AssignmentIndexing
						node.base = Ast.VariableExpression(scope, spillId)
						node.index = Ast.StringExpression(spilledKeys[key].name)
					end
				end
			end)
		end
	end

	spillScopeExcessLocals(ast.body)
	visitast(ast, function(node)
		if node.kind == AstKind.FunctionLiteralExpression or node.kind == AstKind.LocalFunctionDeclaration or node.kind == AstKind.FunctionDeclaration then
			if node.body then spillScopeExcessLocals(node.body) end
		end
	end)

	local owners, captured = {}, {}
	local function bindingKey(scope, id) return tostring(scope) .. ":" .. tostring(id) end
	visitast(ast, function(node, data)
		local ids = node.kind == AstKind.LocalVariableDeclaration and node.ids
			or node.kind == AstKind.ForInStatement and node.ids
			or (node.kind == AstKind.ForStatement or node.kind == AstKind.LocalFunctionDeclaration) and {node.id}
		for _, id in ipairs(ids or {}) do owners[bindingKey(node.scope, id)] = data.functionData.node end
	end)
	visitast(ast, function(node, data)
		if node.kind == AstKind.VariableExpression or node.kind == AstKind.AssignmentVariable then
			local key = bindingKey(node.scope, node.id)
			if owners[key] and owners[key] ~= data.functionData.node then captured[key] = true end
		end
	end)
	self.capturedBindings = captured
	self.executionRepresentation = "REGIONS"
	local keyMaterial = self.profile.keyMaterial or KeySchedule.generateKeyMaterial(self.profile.seed or 1337)
	self.profile.keyMaterial = keyMaterial
	self.profile.baseSalt = keyMaterial.baseSalt
	if not self.profile.vNames then
		local RandomDomains = require("zerolua.random_domains")
		local vmRng = RandomDomains.get("VM")
		local function randName(len)
			-- Delegates to the shared registry backed allocator so that the
			-- reported VM names can never be shadowed by another generated
			-- identifier of the same build.
			return self:randName(len or 6)
		end
		self.profile.vNames = {
			secretAuth = randName(6),
			verifyAuth = randName(6),
			verifyTicket = randName(6),
			activeFrameTicket = randName(6),
			activeFrameExpectedRegion = randName(6),
			b85Decode = randName(6),
			consumeSynthGrant = randName(6),
		}
	end

	self:compileBlock(ast.body)
	self:emit("RETURN", 0, -1, 0)
	local encodedRegions = self:buildRegions(keyMaterial)

	local topProtoSalt = self.profile.protoSalt or 1337
	local topKeyMode = self.profile.keyMode or 1
	local rawLen = #self.code * 2
	local topKey = KeySchedule.deriveProtoKey(keyMaterial, topProtoSalt, rawLen, topKeyMode)

	local baseSalt = (keyMaterial and keyMaterial.baseSalt) or 1337
	self.profile.bcLayout = self.profile.bcLayout or ((baseSalt % 3) + 1)
	local bcLayout = self.profile.bcLayout
	local permutedAlphabet = (keyMaterial and keyMaterial.alphabet) or StreamEncoder.getPermutedAlphabet(baseSalt)
	local topEncBytes = (self.executionRepresentation == "REGIONS") and {} or StreamEncoder.getEncryptedStreamBytes(self.code, topKey, topProtoSalt)
	local codeStr = (self.executionRepresentation == "REGIONS") and "" or StreamEncoder.encodeBase85(topEncBytes, permutedAlphabet)
	local vNames = self.profile and self.profile.vNames
	local v_auth = (vNames and vNames.secretAuth) or "_secretAuth"
	local topSerializedRegions = self:serializeRegions(self.encodedRegions, self.regions, topEncBytes, permutedAlphabet, baseSalt, vNames, topProtoSalt)

	local function modInverse256(a)
		for x = 1, 255 do
			if (a * x) % 256 == 1 then
				return x
			end
		end
		return 1
	end

	local function getMetaSlots(salt)
		local s = salt % 24
		local perms = {
			{1,2,3,4,5}, {1,3,2,5,4}, {2,1,4,3,5}, {2,3,1,5,4},
			{3,1,2,4,5}, {3,2,1,5,4}, {4,1,2,3,5}, {4,2,3,1,5},
			{5,1,2,3,4}, {5,2,1,4,3}, {1,4,2,3,5}, {2,4,1,3,5},
			{3,4,1,2,5}, {4,3,1,2,5}, {1,5,2,3,4}, {2,5,1,3,4},
			{3,5,1,2,4}, {4,5,1,2,3}, {5,4,1,2,3}, {1,2,4,3,5},
			{2,1,5,3,4}, {3,1,5,2,4}, {4,1,5,2,3}, {5,1,4,2,3}
		}
		return perms[(s % #perms) + 1]
	end
	local metaSlots = getMetaSlots(baseSalt)

	-- 1. Emit Constant Pool with Stream-Encapsulated Polymorphic String Descriptors
	local kBlobBytes = {}
	-- Serialize child relations from compiler objects, rather than inferring
	-- authority from a pool supplied by a runtime caller.
	local function serializeChildIndices(kTable)
		if self.profile and (self.profile.formatVersion == "vNext" or self.profile.instructionFormat == "vNext") then
			return "{}"
		end
		local indices = {}
		for i, value in ipairs(kTable or {}) do
			if type(value) == "table" and value.code then indices[#indices + 1] = tostring(i) end
		end
		return "{" .. table.concat(indices, ",") .. "}"
	end

	local function serializeSitePolicies(sitePolicies)
		if not sitePolicies or next(sitePolicies) == nil then
			return "{}"
		end

		local bytes = {}
		local function w16(v)
			v = v or 0
			bytes[#bytes + 1] = math.floor(v / 256) % 256
			bytes[#bytes + 1] = v % 256
		end
		local function w8(v)
			bytes[#bytes + 1] = (v or 0) % 256
		end

		local regList = {}
		for rId, policy in pairs(sitePolicies) do
			if policy and next(policy) ~= nil then
				regList[#regList + 1] = rId
			end
		end
		table.sort(regList)

		w16(#regList)
		for _, rId in ipairs(regList) do
			local policy = sitePolicies[rId]
			local siteList = {}
			for sOff in pairs(policy) do
				siteList[#siteList + 1] = sOff
			end
			table.sort(siteList)

			w16(rId)
			w16(#siteList)
			for _, sOff in ipairs(siteList) do
				local rule = policy[sOff]
				local ruleKind = rule.accessKind or rule[1]
				local kNum = 1
				if ruleKind == "CONST_READ" or ruleKind == 1 then kNum = 1
				elseif ruleKind == "ENV_READ_NAME" or ruleKind == 2 then kNum = 2
				elseif ruleKind == "ENV_WRITE_NAME" or ruleKind == 3 then kNum = 3
				elseif ruleKind == "CHILD_CREATE" or ruleKind == 4 then kNum = 4
				end
				local poolIdx = rule.allowedPoolIndex1 or rule[2] or 0
				local desc = rule.childDescriptorId or rule[4] or 0
				w16(sOff)
				w8(kNum)
				w16(poolIdx)
				w16(desc)
				-- P4: which body of the pool entry this site may open. Kept here (consumer side)
				-- instead of in the entry, so the entry alone does not reveal the mapping.
				w16(rule._openBodySlot or 0)
			end
		end

		local b85Str = StreamEncoder.encodeBase85(bytes, permutedAlphabet)
		local v_b85 = (vNames and vNames.b85Decode) or "_b85Decode"
		local p_a = self:randName(4)
		local p_b = self:randName(4)
		local p_c = self:randName(4)
		local p_raw = self:randName(4)
		local p_pol = self:randName(4)
		local p_p = self:randName(3)
		local p_nr = self:randName(3)
		local p_r = self:randName(3)
		local p_rid = self:randName(3)
		local p_ns = self:randName(3)
		local p_s = self:randName(3)
		local p_rm = self:randName(3)
		local p_off = self:randName(3)
		local p_k = self:randName(3)
		local p_idx = self:randName(3)
		local p_d = self:randName(3)
		local p_slot = self:randName(4)

		local _parts = {}
		local auxTokVal = ((baseSalt or 0) * 41 + 107) % 65536
		_parts[#_parts + 1] = "(function() "
		_parts[#_parts + 1] = "local " .. p_b .. " = \"" .. b85Str .. "\"; "
		_parts[#_parts + 1] = "local " .. p_c .. " = nil; "
		_parts[#_parts + 1] = "return function(" .. p_a .. ") "
		_parts[#_parts + 1] = "if (" .. p_a .. " ~= " .. v_auth .. ") or ((((" .. p_a .. "[3] or 0) - " .. tostring(auxTokVal) .. ")) ~= 0) then return {} end; "
		_parts[#_parts + 1] = "if " .. p_c .. " then return " .. p_c .. " end; "
		_parts[#_parts + 1] = "local " .. p_raw .. " = " .. v_b85 .. "(" .. p_b .. "); "
		_parts[#_parts + 1] = "local " .. p_pol .. " = {}; local " .. p_p .. " = 1; "
		_parts[#_parts + 1] = "local " .. p_nr .. " = " .. p_raw .. "[" .. p_p .. "] * 256 + " .. p_raw .. "[" .. p_p .. " + 1]; " .. p_p .. " = " .. p_p .. " + 2; "
		_parts[#_parts + 1] = "for " .. p_r .. " = 1, " .. p_nr .. " do "
		_parts[#_parts + 1] = "local " .. p_rid .. " = " .. p_raw .. "[" .. p_p .. "] * 256 + " .. p_raw .. "[" .. p_p .. " + 1]; "
		_parts[#_parts + 1] = "local " .. p_ns .. " = " .. p_raw .. "[" .. p_p .. " + 2] * 256 + " .. p_raw .. "[" .. p_p .. " + 3]; " .. p_p .. " = " .. p_p .. " + 4; "
		_parts[#_parts + 1] = "local " .. p_rm .. " = {}; "
		_parts[#_parts + 1] = "for " .. p_s .. " = 1, " .. p_ns .. " do "
		_parts[#_parts + 1] = "local " .. p_off .. " = " .. p_raw .. "[" .. p_p .. "] * 256 + " .. p_raw .. "[" .. p_p .. " + 1]; "
		_parts[#_parts + 1] = "local " .. p_k .. " = " .. p_raw .. "[" .. p_p .. " + 2]; "
		_parts[#_parts + 1] = "local " .. p_idx .. " = " .. p_raw .. "[" .. p_p .. " + 3] * 256 + " .. p_raw .. "[" .. p_p .. " + 4]; "
		_parts[#_parts + 1] = "local " .. p_d .. " = " .. p_raw .. "[" .. p_p .. " + 5] * 256 + " .. p_raw .. "[" .. p_p .. " + 6]; "
		_parts[#_parts + 1] = "local " .. p_slot .. " = " .. p_raw .. "[" .. p_p .. " + 7] * 256 + " .. p_raw .. "[" .. p_p .. " + 8]; " .. p_p .. " = " .. p_p .. " + 9; "
		_parts[#_parts + 1] = "if " .. p_d .. " > 0 then "
		_parts[#_parts + 1] = p_rm .. "[" .. p_off .. "] = { " .. p_k .. ", " .. p_idx .. ", 1, " .. p_d .. " } "
		_parts[#_parts + 1] = "else "
		_parts[#_parts + 1] = p_rm .. "[" .. p_off .. "] = { " .. p_k .. ", " .. p_idx .. ", 1 } "
		_parts[#_parts + 1] = "end; "
		_parts[#_parts + 1] = "if " .. p_slot .. " > 0 then " .. p_rm .. "[" .. p_off .. "][5] = " .. p_slot .. " end "
		_parts[#_parts + 1] = "end; "
		_parts[#_parts + 1] = p_pol .. "[" .. p_rid .. "] = " .. p_rm .. " "
		_parts[#_parts + 1] = "end; "
		_parts[#_parts + 1] = p_c .. " = " .. p_pol .. "; "
		_parts[#_parts + 1] = "return ((" .. p_a .. "[3] or 0) == " .. tostring(auxTokVal) .. " and " .. p_a .. " == " .. v_auth .. ") and " .. p_pol .. " or {} "
		_parts[#_parts + 1] = "end "
		_parts[#_parts + 1] = "end)()"
		return table.concat(_parts)
	end

	local function serializeKTable(kTable, topProtoSalt, sitePolicies, ownerRegions, ownerEncodedRegions)
		if #kTable == 0 then return "nil", "nil" end
		-- P7: execution-bound opening material, mirrored per OWNER prototype. The runtime reads the
		-- consuming region's record (wire commitment at slot 6, load-bearing guard word at slot 28);
		-- the compiler must therefore use the commitment and guard word of the prototype that owns
		-- those regions (`ownerRegions`/`ownerEncodedRegions` are that prototype's own arrays), not
		-- the root's -- a closure's regions carry different values.
		-- The guard word is published by the getter built in `serializeRegions`, which always folds in
		-- THIS compiler's profile proto salt (the sub-prototype path reuses the root compiler for the
		-- region serialization), not the owner pool's salt -- mirror that exactly.
		-- P11: same owner-salt contract as the region publisher (one derivation, two consumers).
		local p7GuardWord = (((((baseSalt or 0) + #(ownerRegions or {}) * 7919 + (salt or topProtoSalt or 0)) % 1048576) % 149796) * 7) + 3
		local function p7ExecBind(regionId)
			local pos = regionId
			for i, r in ipairs(ownerRegions or {}) do
				if (r.id or i) == regionId then
					pos = i
					break
				end
			end
			local rp = ownerEncodedRegions and ownerEncodedRegions[pos]
			local comm = math.floor((rp and rp.commitment) or 0)
			return (comm * 31 + p7GuardWord * 17 + ((regionId or 0) * 7919)) % 4294967296
		end
		-- P4 Â§5.3#1: map every pool index to the consumer sites that reference it, so the
		-- opening material of a recipe can be bound to the exact consumer tuple
		-- (region id, site offset, access kind) instead of living inside the entry.
		-- Constants nobody consumes must not carry an opening envelope either.
		local sitesByPoolIdx = {}
		for rId, policy in pairs(sitePolicies or {}) do
			for sOff, rule in pairs(policy or {}) do
				local pidx = rule.allowedPoolIndex1 or rule[2]
				local kind = rule.accessKind or rule[1]
				local kNum = nil
				if kind == "CONST_READ" or kind == 1 then kNum = 1
				elseif kind == "ENV_READ_NAME" or kind == 2 then kNum = 2
				elseif kind == "ENV_WRITE_NAME" or kind == 3 then kNum = 3
				end
				if pidx and kNum then
					local list = sitesByPoolIdx[pidx]
					if not list then list = {} sitesByPoolIdx[pidx] = list end
					-- keep the rule itself: the body slot for this site is annotated onto it and
					-- serialized with the site policy, never with the pool entry.
					list[#list + 1] = { rId = rId, sOff = sOff, kind = kNum, rule = rule }
				end
			end
		end
		local function sitesForPoolIndex(poolIndex)
			local list = sitesByPoolIdx[poolIndex]
			if not list or #list == 0 then return nil end
			table.sort(list, function(a, b)
				if a.rId ~= b.rId then return a.rId < b.rId end
				if a.sOff ~= b.sOff then return a.sOff < b.sOff end
				return a.kind < b.kind
			end)
			return list
		end
		local kEntries = {}
		for i, val in ipairs(kTable) do
			if type(val) == "string" or (type(val) == "table" and (val._arith or val._str) and not val._isRecipe) then
				local rawStr = (type(val) == "string" and val) or (type(val) == "table" and val._str)
				local packed = (rawStr and self:encodePolymorphicString(rawStr, i, baseSalt, topProtoSalt)) or (type(val) == "table" and val._arith)
				local pLen = (packed and #packed) or 0
				if pLen > 0 then
					local b85 = StreamEncoder.encodeBase85(packed, permutedAlphabet)
					table.insert(kEntries, '"' .. b85 .. '"')
				else
					table.insert(kEntries, '""')
				end
			elseif type(val) == "table" and val._isRecipe then
				local function escapeStr(s)
					local res = ""
					for j = 1, #s do
						res = res .. string.format("\\%03d", string.byte(s, j))
					end
					return res
				end
				local r = val.recipe
				-- P4: recipe v3 carries ciphertext + fragment lengths only. The opening
				-- seed is emitted into the consumer site policy instead of the pool entry,
				-- and the serializer refuses to emit an entry that still carries it.
				assert(r.version == 3, "recipe fragmentation must be v3 (the v4 pool entry is built at serialization)")
				assert(r.pool == nil and r.seed == nil, "recipe must not carry a pool or a serialized seed")
				assert(type(r.plain) == "string" and #r.plain > 0, "recipe requires the plaintext body at serialization time")
				assert(type(r.lengths) == "table" and #r.lengths > 0, "recipe requires a fragment layout")
				local bodyLen = 0
				local lens = {}
				for _, l in ipairs(r.lengths) do
					assert(type(l) == "number" and l % 1 == 0 and l >= 1, "recipe fragment length invalid")
					bodyLen = bodyLen + l
					lens[#lens + 1] = tostring(l)
				end
				assert(bodyLen == #r.plain, "recipe fragment layout does not match the body length")
				local lensPart = "{" .. table.concat(lens, ",") .. "}"
				-- Pool index of this entry in the serialized table: the runtime uses the same
				-- index and it is not recoverable from the entry itself.
				local poolIndex = #kEntries + 1
				local sites = sitesForPoolIndex(poolIndex)
				if not sites then
					-- No consumer site references this constant: emit a layout-only stub so the
					-- artifact carries no opening envelope for a constant nobody can consume.
					consumerlessRecipes = (consumerlessRecipes or 0) + 1
					-- Layout-only stub: no consumer site in this prototype references the constant, so no
					-- opening envelope is emitted at all (empty body list, entry tag 4).
					local stubStr = "{ true, " .. tostring(r.useSiteToken) .. ", " .. tostring(r.byteLength)
						.. ", {}, " .. lensPart .. ", " .. tostring(topProtoSalt) .. ", 4 }"
					table.insert(kEntries, stubStr)
				else
					local recipeRootKey = keyMaterial and keyMaterial.rootKey
					if type(recipeRootKey) ~= "string" or #recipeRootKey < 32 then
						error("[ZeroLua:P08] recipe v4 requires keyMaterial.rootKey", 2)
					end

					local bodies = {}
					for slot, site in ipairs(sites) do
						local ct = ConstantRuntime.encryptRecipeV3(r.plain, poolIndex, site.rId, site.sOff, site.kind, topProtoSalt, recipeRootKey, RuntimeFingerprint.roleMap(keyMaterial), p7ExecBind(site.rId))
						bodies[#bodies + 1] = '"' .. escapeStr(ct) .. '"'
						-- The site learns WHICH body to use from its own policy record, so the
						-- entry does not publish the site<->body mapping.
						if site.rule then site.rule._openBodySlot = slot end
					end
					local tStr = "{ true, " .. tostring(r.useSiteToken) .. ", " .. tostring(r.byteLength)
						.. ", {" .. table.concat(bodies, ",") .. "}, " .. lensPart .. ", "
						.. tostring(topProtoSalt) .. ", 4 }"
					table.insert(kEntries, tStr)
				end
			elseif type(val) == "number" or type(val) == "boolean" then
				if type(val) == "number" and math.floor(val) == val and val >= -9007199254740992 and val <= 9007199254740992 then
					table.insert(kEntries, string.format("%.0f", val))
				else
					table.insert(kEntries, tostring(val))
				end
			elseif type(val) == "table" and val.code then
				local subProfile = val.profile or self.profile
				local salt = subProfile.protoSalt or i
				local subLen = #val.code * 2
				local subKeyMode = subProfile.keyMode or 1
				local subKey = KeySchedule.deriveProtoKey(keyMaterial, salt, subLen, subKeyMode)
				subProfile.protoKey = subKey
				local subEncBytes = (self.executionRepresentation == "REGIONS") and {} or StreamEncoder.getEncryptedStreamBytes(val.code, subKey, salt)
				local subCodeStr = (self.executionRepresentation == "REGIONS") and "" or StreamEncoder.encodeBase85(subEncBytes, permutedAlphabet)
				local subRegions = val.regions or { { id = 1, startDip = 1, endDip = subLen + 1, nextId = 0, microNodes = {} } }
				local subSerializedRegions = val.serializedRegions or self:serializeRegions(val.encodedRegions, subRegions, subEncBytes, permutedAlphabet, baseSalt, vNames, salt)
				local uvEntries = {}
				for _, uv in ipairs(val.upvalues or {}) do
					local isUv = uv[1] or uv.isUpval or 0
					local uIdx = uv[2] or uv.index or 0
					table.insert(uvEntries, "{" .. tostring(isUv) .. "," .. tostring(uIdx) .. "}")
				end
				local packMode = (subProfile.dispatchMode or 1) * 32 + (subProfile.operandLayout or 0) * 4 + subKeyMode
				local regPack = (subProfile.regMul or 23) * 256 + (subProfile.regOffset or 0)
				local encSalt = (salt + baseSalt * 17) % 65536
				local encPackMode = (packMode + baseSalt * 19) % 65536
				local encRegPack = (regPack + baseSalt * 23) % 65536
				local encByteLen = (subLen + baseSalt * 29) % 65536
				local metaArr = {}
				metaArr[metaSlots[1]] = tostring(encSalt)
				metaArr[metaSlots[2]] = tostring(val.numParams or val.numFixedParams or 0)
				metaArr[metaSlots[3]] = tostring(encPackMode)
				metaArr[metaSlots[4]] = tostring(encRegPack)
				metaArr[metaSlots[5]] = tostring(encByteLen)
				local metaPart = "{" .. table.concat(metaArr, ",") .. "}"
				local uvPart = "{" .. table.concat(uvEntries, ",") .. "}"
				local codePart = (self.executionRepresentation == "REGIONS") and '""' or ('"' .. subCodeStr .. '"')
				local lazyRegionsPart = subSerializedRegions
				local subKStr = serializeKTable(val.K or {}, salt, val.sitePolicies, subRegions, val.encodedRegions)
				local childIndices = serializeChildIndices(val.K)
				local sitePolPart = serializeSitePolicies(val.sitePolicies)
				local protoTuple
				if bcLayout == 1 then
					protoTuple = "{ [1] = " .. metaPart .. ", [2] = " .. uvPart .. ", [3] = " .. codePart .. ", [4] = " .. lazyRegionsPart .. ", [5] = " .. subKStr .. ", [6] = " .. childIndices .. ", [26] = " .. sitePolPart .. " }"
				elseif bcLayout == 2 then
					protoTuple = "{ [1] = " .. uvPart .. ", [2] = " .. codePart .. ", [3] = " .. metaPart .. ", [4] = " .. lazyRegionsPart .. ", [5] = " .. subKStr .. ", [6] = " .. childIndices .. ", [26] = " .. sitePolPart .. " }"
				else
					protoTuple = "{ [1] = " .. metaPart .. ", [2] = " .. codePart .. ", [3] = " .. uvPart .. ", [4] = " .. lazyRegionsPart .. ", [5] = " .. subKStr .. ", [6] = " .. childIndices .. ", [26] = " .. sitePolPart .. " }"
				end
				if self.profile and (self.profile.formatVersion == "vNext" or self.profile.instructionFormat == "vNext") then
					local p_a = self:randName(4)
					local p_g = { self:randName(4), self:randName(4), self:randName(4), self:randName(4), self:randName(4) }
					local v_grant = (vNames and vNames.consumeSynthGrant) or nil
					local grantPart = (v_grant ~= nil and self.profile.instructionLeaseBinding == true) and ('if not ' .. v_grant .. '(' .. table.concat(p_g, ", ") .. ') then error("[ZeroLua:P06]", 0); return {} end; ') or ""
					local childToken = ((baseSalt * 53 + salt * 97 + 389) % 65536)
					local p_fnD = self:randName(4)
					protoTuple = "function(" .. p_a .. ", " .. table.concat(p_g, ", ") .. ") if " .. p_a .. " ~= " .. v_auth .. " then return {} end; " .. grantPart
						.. "local " .. p_fnD .. " = function(d) if d ~= 0 then error(\"[ZeroLua:P06]\", 0); return {} end; local _t = " .. protoTuple .. "; if d ~= 0 then return {} end; return { [1 + d] = _t[1], [2 + d] = _t[2], [3 + d] = _t[3], [4 + d] = _t[4], [5 + d] = _t[5], [6 + d] = _t[6], [26 + d] = _t[26] } end; "
						.. "return " .. p_fnD .. "(((type(" .. p_a .. "[2]) == 'function' and " .. p_a .. "[2](" .. tostring(salt) .. ") or 0) - " .. tostring(childToken) .. ")) end"
				end
				table.insert(kEntries, protoTuple)
			else
				table.insert(kEntries, "nil")
			end
		end
		local rawTableStr
		if #kEntries <= 30 then
			rawTableStr = "{" .. table.concat(kEntries, ",") .. "}"
		else
			local chunks = {}
			for i = 1, #kEntries do
				chunks[#chunks + 1] = "_k[" .. i .. "]=" .. kEntries[i]
			end
			rawTableStr = "(function() local _k={}; " .. table.concat(chunks, ";\n") .. "; return _k end)()"
		end
		return rawTableStr
	end

	local kStr = serializeKTable(self.K, topProtoSalt, self.sitePolicies, self.regions, self.encodedRegions)

	local function buildProceduralBlob(bytes, bSalt)
		local STATE_PRIMES = { 16777213, 16777199, 16777141, 16777093, 16777087, 16777067, 16777039, 16776989 }
		local prime = STATE_PRIMES[((bSalt % #STATE_PRIMES)) + 1]
		local seed = ((bSalt * 1337 + 101) % 65536) + 17
		local mul = ((bSalt * 31 + 17) % 256) * 2 + 1
		local add = (bSalt * 43 + 71) % 65536
		local coeff = ((bSalt * 19 + 23) % 128) * 2 + 1
		local mode = (bSalt % 4) + 1
		local MOD24 = 16777216
		local words = {}
		local s = seed
		for i = 1, #bytes, 3 do
			local b1 = bytes[i] or 0
			local b2 = bytes[i + 1] or 0
			local b3 = bytes[i + 2] or 0
			local u = b1 + b2 * 256 + b3 * 65536
			local wordIdx = math.floor((i - 1) / 3)
			local k = 0
			if mode == 1 then
				s = (s * mul + add) % prime
				k = (s * coeff) % MOD24
			elseif mode == 2 then
				s = (s * 37 + wordIdx * 19 + add) % prime
				k = ((((wordIdx * mul + add) * wordIdx + s) * coeff)) % MOD24
			elseif mode == 3 then
				s = (s * mul + 31) % 4096
				local h2 = ((s * coeff + add) % 4096) * 4096
				k = (s + h2 + (bSalt % 256)) % MOD24
			else
				s = (s * 7 + wordIdx * 13 + add) % prime
				k = (s * mul + wordIdx * coeff) % MOD24
			end
			local encW = (u + k) % MOD24
			table.insert(words, tostring(encW))
		end
		return {
			mode = mode,
			words = words,
			seed = seed,
			prime = prime,
			mul = mul,
			add = add,
			coeff = coeff,
			totalBytes = #bytes,
		}
	end

	local kBlobSpec = buildProceduralBlob({}, baseSalt)

	local opWidthsById = {}
	for name, id in pairs(self.opcodes) do
		local w = (self.opcodeWidths and self.opcodeWidths[name]) or 4
		opWidthsById[id] = w
	end

	if self.profile and self.pipeline and self.pipeline.apiHashCoeffs then
		self.profile.apiHashCoeffs = self.pipeline.apiHashCoeffs
	end

	local usedMicroTokens = {}
	local function collectMicroTokens(regions)
		for _, region in ipairs(regions or {}) do
			for _, node in ipairs(region.microNodes or {}) do
				if type(node) == "table" and type(node[1]) == "number" then usedMicroTokens[node[1]] = true end
			end
		end
	end
	local seenPrototypes = {}
	local function collectPrototypeTokens(proto)
		if seenPrototypes[proto] then return end
		seenPrototypes[proto] = true
		collectMicroTokens(proto.regions)
		for _, value in ipairs(proto.K or {}) do
			if type(value) == "table" and value.code then collectPrototypeTokens(value) end
		end
	end
	collectPrototypeTokens(self)
	local runtimeCode = VMRuntime.generateRuntimeCode(self.profile, opWidthsById, codeStr, kStr, keyMaterial, nil, rawLen, permutedAlphabet, kBlobSpec, topSerializedRegions, self.pipeline and self.pipeline.guardAttestation, usedMicroTokens, serializeChildIndices(self.K), self.sitePolicies)
	local parser = Parser:new({ LuaVersion = Enums.LuaVersion.Lua51 })
	local ok, ast = pcall(function() return parser:parse(runtimeCode) end)
	if not ok then
		if _G.DUMP_CODE then _G.DUMP_CODE(runtimeCode) end
		error(tostring(ast), 0)
	end
	return ast
end

return BytecodeCompiler

