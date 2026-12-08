-- This Script is Part of the Zero Impact Obfuscator
--
-- AntiOfflineSimulation.lua
--
-- Environment Fingerprinting, Roblox Host Verification, & Execution Timing Analysis.

local Step = require("zerolua.step")
local Parser = require("zerolua.parser")
local Enums = require("zerolua.enums")
local RandomStrings = require("zerolua.randomStrings")
local Ast = require("zerolua.ast")
local AstKind = Ast.AstKind
local visitast = require("zerolua.visitast")

local AntiOfflineSimulation = Step:extend()
AntiOfflineSimulation.Description = "Environment fingerprinting, Roblox host verification, and delayed attestation synchronization."
AntiOfflineSimulation.Name = "Anti Offline Simulation"

AntiOfflineSimulation.SettingsDescriptor = {
	Target = {
		name = "Target Host",
		description = "Required host capabilities (Auto = compatible, Roblox = strict reflection check).",
		type = "enum",
		values = {
			"Auto",
			"Roblox",
		},
		default = "Auto",
	},
}

function AntiOfflineSimulation:init(settings)
	self.settings = settings or {}
end

function AntiOfflineSimulation:apply(ast, pipeline)
	if pipeline and pipeline.PrettyPrint then
		return ast
	end

	local targetMode = (self.settings and self.settings.Target)
		or (pipeline and (pipeline.Target or (pipeline.Preset == "Roblox" and "Roblox")))
		or "Auto"
	local orig = pipeline and (pipeline.originalCode or pipeline.source)
	local isRobloxScript = false
	if orig then
		if orig:find("game", 1, true) or orig:find("workspace", 1, true) or orig:find("script", 1, true) or orig:find("GetService", 1, true) then
			isRobloxScript = true
		end
	end
	local isRobloxRequired = (targetMode == "Roblox") or (targetMode == "Auto" and isRobloxScript)
	local seed = (pipeline and pipeline.Seed) or 1337

	if pipeline and pipeline.registerGuardAttestation then
		local expected = (seed * 29 + 179) % 2147483647
		pipeline:registerGuardAttestation("AntiOfflineSimulation", function(bs, sMod)
			local tok = (bs * 29 + 179) % sMod
			local checkCode = [[
			local _tok = ]] .. tostring(tok) .. [[
			local _requiresRoblox = ]] .. tostring(isRobloxRequired) .. [[
			local function _checkEnv()
				-- 1. Check Roblox unique typeof
				if _requiresRoblox then
					if not typeof or string.byte(typeof(123), 1) ~= 110 then return false end
					local _g = game or (_G and _G.game) or (getgenv and getgenv().game)
					if _g == nil then return false end
					local _okG, _tG = pcall(function() return typeof(_g) end)
					if not _okG or (_tG ~= "Instance" and _tG ~= "userdata") then return false end
				elseif typeof ~= nil then
					if string.byte(typeof(123), 1) ~= 110 then return false end
				end
				
				-- 2. Check Global Tables (from LightWyn's Reference)
				if not math or not math.floor or not math.huge then return false end
				if _requiresRoblox then
					if not debug or (not debug.info and not debug.getinfo) or not debug.traceback then return false end
					if not task or not task.spawn or not task.defer then return false end
				else
					if not debug or not debug.traceback then return false end
					if task ~= nil and (not task.spawn or not task.defer) then return false end
				end
				
				return true
			end
			
			local _isEnvValid = false
			local _cOk, _cRes = pcall(_checkEnv)
			if _cOk and _cRes == true then
				_isEnvValid = true
			end
			
			if _isEnvValid then
				return _tok
			else
				return 0
			end
			]]
			return checkCode, tok
		end, expected)
	end

	local function randId()
		return RandomStrings.randomString(math.random(8, 12))
	end

	local v_sc = randId()
	local function toCharExpr(s)
		local parts = {}
		for i = 1, #s do
			local b = string.byte(s, i)
			local off = ((seed * (i * 7 + 3) + i * 13) % 256)
			local masked = (b + off) % 256
			table.insert(parts, string.format("((%d - %d + 256) %% 256)", masked, off))
		end
		return v_sc .. "(" .. table.concat(parts, ",") .. ")"
	end

	local v_attestName = RandomStrings.randomString(8)
	local v_pcall = randId()
	local v_type = randId()
	local v_game = randId()
	local v_clock = randId()
	local v_checkLuau = randId()
	local v_checkRoblox = randId()
	local v_checkClock = randId()
	local v_t0 = randId()
	local v_t1 = randId()
	local v_acc = randId()
	local v_wFn = randId()

	local offset1 = (seed * 11) % 65521
	local offset2 = (seed * 17) % 65521
	local offset3 = (seed * 23) % 65521

	-- =========================================================================
	-- CHECKPOINT 1: Luau Extensions & Base Reflection Attestation
	-- =========================================================================
	local cp1Code = [[
do
	local ]] .. v_sc .. [[ = (string and string.char) or string.char;
	local ]] .. v_type .. [[ = type or (_G and _G.type) or (getgenv and getgenv().type);
	local ]] .. v_pcall .. [[ = pcall or (_G and _G.pcall) or (getgenv and getgenv().pcall);

	local function ]] .. v_checkLuau .. [[()
		-- Luau typeof capability check
		local _reqRoblox = ]] .. tostring(isRobloxRequired) .. [[;
		if _reqRoblox then
			if not typeof or ]] .. v_type .. [[(typeof) ~= ]] .. toCharExpr("function") .. [[ then return false end
		end
		if typeof ~= nil then
			local _ok, _tStr = ]] .. v_pcall .. [[(function() return typeof(123) end);
			if not _ok or _tStr ~= ]] .. toCharExpr("number") .. [[ then return false end
		end
		return true;
	end

	local _ok, _valid = false, false;
	if ]] .. v_pcall .. [[ then
		_ok, _valid = ]] .. v_pcall .. [[(]] .. v_checkLuau .. [[);
	end
	if not _ok or not _valid then
		local _msg = "[ZeroLua Guard Failed] AntiOfflineSimulation: Host environment invariant check failed (CP1)"
		error(_msg, 0);
	end
end
]]

	-- =========================================================================
	-- CHECKPOINT 2: Roblox DataModel Surface Attestation
	-- =========================================================================
	local robloxCheckBody
	if isRobloxRequired then
		robloxCheckBody = [[
		-- Roblox target: game DataModel is a REQUIRED execution invariant
		if ]] .. v_game .. [[ == nil then return false end
		local _okType, _tVal = ]] .. v_pcall .. [[(function() return (typeof and typeof(]] .. v_game .. [[)) end);
		if not _okType or (_tVal ~= ]] .. toCharExpr("Instance") .. [[ and _tVal ~= ]] .. toCharExpr("userdata") .. [[ and _tVal ~= ]] .. toCharExpr("table") .. [[) then return false end
		if ]] .. v_game .. [[.GetService ~= nil then
			local _okS = ]] .. v_pcall .. [[(function() return ]] .. v_game .. [[:GetService(]] .. toCharExpr("Workspace") .. [[) end);
			if not _okS then return false end
			local _okRS, _rs = ]] .. v_pcall .. [[(function() return ]] .. v_game .. [[:GetService(]] .. toCharExpr("RunService") .. [[) end);
			if _okRS and _rs and _rs.IsClient and ]] .. v_type .. [[(_rs.IsClient) == ]] .. toCharExpr("function") .. [[ then
				local _okCl = ]] .. v_pcall .. [[(function() return _rs:IsClient() end);
				if not _okCl then return false end
			end
		end
		return true;
		]]
	else
		robloxCheckBody = [[
		-- Optional host capability: if game exists, verify reflection consistency
		if ]] .. v_game .. [[ ~= nil then
			local _okClass, _cVal = ]] .. v_pcall .. [[(function() return ]] .. v_game .. [[.ClassName end);
			if _okClass and _cVal and _cVal ~= ]] .. toCharExpr("DataModel") .. [[ then return false end
			if ]] .. v_game .. [[.GetService ~= nil then
				local _okRS, _rs = ]] .. v_pcall .. [[(function() return ]] .. v_game .. [[:GetService(]] .. toCharExpr("RunService") .. [[) end);
				if _okRS and _rs and _rs.IsClient and ]] .. v_type .. [[(_rs.IsClient) == ]] .. toCharExpr("function") .. [[ then
					local _okCl = ]] .. v_pcall .. [[(function() return _rs:IsClient() end);
					if not _okCl then return false end
				end
			end
		end
		return true;
		]]
	end

	local cp2Code = [[
do
	local ]] .. v_sc .. [[ = (string and string.char) or string.char;
	local ]] .. v_pcall .. [[ = pcall or (_G and _G.pcall) or (getgenv and getgenv().pcall);
	local ]] .. v_type .. [[ = type or (_G and _G.type) or (getgenv and getgenv().type);
	local ]] .. v_game .. [[ = game or (_G and _G.game) or (getgenv and getgenv().game);

	local function ]] .. v_checkRoblox .. [[()
		if not ]] .. v_pcall .. [[ then return false end
]] .. robloxCheckBody .. [[
	end

	local _ok, _valid = ]] .. v_pcall .. [[(]] .. v_checkRoblox .. [[);
	if not _ok or not _valid then
		local _msg = "[ZeroLua Guard Failed] AntiOfflineSimulation: Roblox DataModel reflection check failed (CP2)"
		error(_msg, 0);
	end
end
]]

	-- =========================================================================
	-- CHECKPOINT 3: Clock Monotonicity & Execution Timing Attestation
	-- =========================================================================
	local cp3Code = [[
do
	local ]] .. v_sc .. [[ = (string and string.char) or string.char;
	local ]] .. v_type .. [[ = type or (_G and _G.type) or (getgenv and getgenv().type);
	local ]] .. v_pcall .. [[ = pcall or (_G and _G.pcall) or (getgenv and getgenv().pcall);
	local ]] .. v_clock .. [[ = (os and os.clock) or (tick and tick);

	local function ]] .. v_checkClock .. [[()
		-- Clock capability check: must exist and monotonically advance
		if not ]] .. v_clock .. [[ or ]] .. v_type .. [[(]] .. v_clock .. [[) ~= ]] .. toCharExpr("function") .. [[ then
			return false;
		end
		local ]] .. v_t0 .. [[ = ]] .. v_clock .. [[();
		local ]] .. v_acc .. [[ = 0;
		local function ]] .. v_wFn .. [[(n) return (n * 5 + 13) % 251 end
		for i = 1, 30 do
			]] .. v_acc .. [[ = ]] .. v_wFn .. [[(]] .. v_acc .. [[ + i);
		end
		local ]] .. v_t1 .. [[ = ]] .. v_clock .. [[();
		if ]] .. v_t1 .. [[ < ]] .. v_t0 .. [[ or (]] .. v_t1 .. [[ - ]] .. v_t0 .. [[) > 5.0 then
			return false;
		end
		return ]] .. v_acc .. [[ >= 0;
	end

	local _ok, _valid = false, false;
	if ]] .. v_pcall .. [[ and ]] .. v_clock .. [[ then
		_ok, _valid = ]] .. v_pcall .. [[(]] .. v_checkClock .. [[);
	end
	if not _ok or not _valid then
		local _msg = "[ZeroLua Guard Failed] AntiOfflineSimulation: Timing check failed (CP3)"
		error(_msg, 0);
	end
end
]]

	-- =========================================================================
	-- DELAYED SYNCHRONIZATION BARRIER: Manifests Desynchronization at Completion
	-- =========================================================================
	local syncCode = [[
do
	if ]] .. v_attestName .. [[ ~= 0 then
		-- Bounded deterministic delayed failure:
		-- Intermediate payload computations have executed, but at this finalization
		-- boundary, the poisoned attestation state triggers safe termination.
		return;
	end
end
]]

	local p = Parser:new({ LuaVersion = Enums.LuaVersion.Lua51 })

	-- 1. Insert Attestation State Accumulator at Statement 1 in the root AST scope
	local varId = ast.body.scope:addVariable(v_attestName)
	local localDecl = Ast.LocalVariableDeclaration(ast.body.scope, { varId }, { Ast.NumberExpression(0) })
	localDecl.__ignoreProxifyLocals = true
	localDecl.__do_not_touch = true
	table.insert(ast.body.statements, 1, localDecl)

	local function linkAttestVar(parsedBlock, doStat)
		doStat.body.scope:setParent(ast.body.scope)
		visitast(parsedBlock, nil, function(node, data)
			node.__ignoreProxifyLocals = true
			if node.kind == AstKind.AssignmentVariable or node.kind == AstKind.VariableExpression then
				if node.scope and node.scope:getVariableName(node.id) == v_attestName then
					if data and data.scope then
						data.scope:removeReferenceToHigherScope(node.scope, node.id)
						data.scope:addReferenceToHigherScope(ast.body.scope, varId)
					end
					node.scope = ast.body.scope
					node.id = varId
				end
			end
		end)
	end

	-- 2. Insert Checkpoint 1 (Luau type invariants)
	local parsed1 = p:parse(cp1Code)
	local doStat1 = parsed1.body.statements[1]
	linkAttestVar(parsed1, doStat1)
	table.insert(ast.body.statements, 3, doStat1)

	-- 3. Insert Checkpoint 2 (Roblox DataModel reflection) in the middle
	local numStats = #ast.body.statements
	local lastStat = ast.body.statements[numStats]
	local hasTrailingReturn = (lastStat and lastStat.kind == "ReturnStatement")

	local parsed2 = p:parse(cp2Code)
	local doStat2 = parsed2.body.statements[1]
	linkAttestVar(parsed2, doStat2)
	local maxSafeMid = hasTrailingReturn and math.max(3, numStats - 1) or numStats
	local midIdx = math.min(maxSafeMid, math.max(4, math.floor(numStats / 2)))
	table.insert(ast.body.statements, midIdx, doStat2)

	-- 4. Insert Checkpoint 3 (Clock monotonicity) before final return
	local parsed3 = p:parse(cp3Code)
	local doStat3 = parsed3.body.statements[1]
	linkAttestVar(parsed3, doStat3)
	numStats = #ast.body.statements
	lastStat = ast.body.statements[numStats]
	if lastStat and lastStat.kind == "ReturnStatement" then
		table.insert(ast.body.statements, numStats, doStat3)
	else
		table.insert(ast.body.statements, doStat3)
	end

	-- 5. Insert Delayed Synchronization Boundary right before trailing return
	local parsedSync = p:parse(syncCode)
	local doStatSync = parsedSync.body.statements[1]
	linkAttestVar(parsedSync, doStatSync)
	numStats = #ast.body.statements
	lastStat = ast.body.statements[numStats]
	if lastStat and lastStat.kind == "ReturnStatement" then
		table.insert(ast.body.statements, numStats, doStatSync)
	else
		table.insert(ast.body.statements, doStatSync)
	end

	return ast
end

return AntiOfflineSimulation


