local RegionLayout = require("zerolua.compiler.region_layout")
local ContainerSeal = require("zerolua.compiler.container_seal")
-- This Script is Part of the Zero Lua Obfuscator v5.7
--
-- vm_runtime.lua
--
-- Decentralized State-Entangled Virtual Machine Runtime Generator for Zero Lua v5.7.
-- Completely destroys centralized router choke points and canonical reverse-engineering targets:
-- 1. Eradication of Centralized Syscall Tables (_GU / _hostBridge) -> Fully decentralized, inlined capabilities.
-- 2. Eradication of Global Plaintext String Oracle (_FN / K._cCache) -> Ephemeral 16-slot circular ring cache.
-- 3. Dynamic Galois Hash-Bucket Dispatch -> Zero static monotonic interval trees.
-- 4. Execution Result & Data-Flow Feedback Loop -> Instruction outputs actively mutate _vmState.
-- 5. Zero Diagnostic Landmarks -> Generic and silent fail-closed divergence.

local RandomDomains = require("zerolua.random_domains")
local VMProfiles = require("zerolua.compiler.vm_profiles")
local DispatchGenerator = require("zerolua.compiler.dispatch_generator")
local KeySchedule = require("zerolua.compiler.key_schedule")
local StreamEncoder = require("zerolua.compiler.stream_encoder")
local RuntimeFingerprint = require("zerolua.compiler.runtime_fingerprint")
local ISA = require("zerolua.compiler.isa")
local RegisterMapper = require("zerolua.compiler.register_mapper")
local OperandCodec = require("zerolua.compiler.operand_codec")
local OuterVM = require("zerolua.compiler.outer_vm")
local MicroVM = require("zerolua.compiler.micro_vm")
local MicroISA = require("zerolua.compiler.micro_isa")
local RegionDecoder = require("zerolua.compiler.region_decoder")
local GraphIntegrity = require("zerolua.compiler.graph_integrity")
local ConstantRuntime = require("zerolua.compiler.constant_runtime")

local VMRuntime = {}

local function randomVarName(len)
	local vmRng = RandomDomains.get("VM")
	local chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	local attempt = 0
	while true do
		attempt = attempt + 1
		local want = len or 5
		if attempt > 24 then want = want + math.floor(attempt / 24) end
		local res = {}
		for i = 1, want do
			local idx = (vmRng and vmRng:random(1, #chars)) or math.random(1, #chars)
			table.insert(res, chars:sub(idx, idx))
		end
		local name = table.concat(res)
		if RandomDomains.reserveName(name) then return name end
	end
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

local function buildDynamicDescriptors(ctx)
	local gR, sR = ctx.gR, ctx.sR
	local V = ctx.V
	local v_isType, v_getStdName, v_resolveEnv = ctx.v_isType, ctx.v_getStdName, ctx.v_resolveEnv
	local v_createClosure, v_outerVM, v_Bank = ctx.v_createClosure, ctx.v_outerVM, ctx.v_Bank
	local v_currentRegion, v_regMap, v_va = ctx.v_currentRegion, ctx.v_regMap, ctx.v_va
	local v_ip, v_codeLen, v_evalCompare = ctx.v_ip, ctx.v_codeLen, ctx.v_evalCompare
	local v_evalAddSub, v_evalMulDivMod, v_evalPowUnm = ctx.v_evalAddSub, ctx.v_evalMulDivMod, ctx.v_evalPowUnm
	local v_getK, v_retCount, v_ret1 = ctx.v_getK, ctx.v_retCount, ctx.v_ret1
	local v_ret2, v_ret3, v_retTbl = ctx.v_ret2, ctx.v_ret3, ctx.v_retTbl
	local v_retCountN, v_isRet, v_packUnpack = ctx.v_retCountN, ctx.v_isRet, ctx.v_packUnpack
	local v_rawset, v_predBlockHash, v_vmState = ctx.v_rawset, ctx.v_predBlockHash, ctx.v_vmState
	local v_safeIndex, v_safeNewIndex, v_safeCallAndCapture = V.safeIndex, V.safeNewIndex, V.safeCallAndCapture
	local v_secretAuth = V.secretAuth
	local v_dip, stateMod = ctx.v_dip, ctx.stateMod
	local leakageAudit, stateCoupling = ctx.leakageAudit, ctx.stateCoupling
	local hIter, hCall, hNext = ctx.hIter, ctx.hCall, ctx.hNext
	local hGetService, hPlayers, hLocalPlayer, hCharacter = ctx.hGetService, ctx.hPlayers, ctx.hLocalPlayer, ctx.hCharacter

	local function sConcat(t) return table.concat(t, "") end
	local hCode = {}

	hCode.call = sConcat({
		"\t\t\t\tlocal _fn = ", gR("opA"), "; ",
		"if ", v_isType, "(_fn, 1) then ",
			"if opB == 0 then ",
				"if opC == 0 then _fn() ",
				"elseif opC == 1 then ", sR("opA", "_fn()"), " ",
				"elseif opC == 2 then local _r1, _r2 = _fn(); ", sR("opA", "_r1"), "; ", sR("opA + 1", "_r2"), " ",
				"elseif opC == 3 then local _r1, _r2, _r3 = _fn(); ", sR("opA", "_r1"), "; ", sR("opA + 1", "_r2"), "; ", sR("opA + 2", "_r3"), " ",
				"elseif opC > 3 then local _rn, _ret = ", V.capture, "(_fn()); for _i = 1, opC do ", sR("opA + _i - 1", "_ret[_i]"), " end ",
				"else local _rn, _ret = ", V.capture, "(_fn()); for _i = 1, _rn do ", sR("opA + _i - 1", "_ret[_i]"), " end end ",
			"elseif opB == 1 then ",
				"local _a1 = ", gR("opA + 1"), "; ",
				"if _a1 == nil then ",
					"local _ok, _r1, _r2 = pcall(_fn, nil); ",
					"if _ok then ",
						"if opC == 1 then ", sR("opA", "_r1"), " elseif opC == 2 then ", sR("opA", "_r1"), "; ", sR("opA + 1", "_r2"), " elseif opC == 3 then ", sR("opA", "_r1"), "; ", sR("opA + 1", "_r2"), "; ", sR("opA + 2", "nil"), " elseif opC > 3 then for _i = 1, opC do ", sR("opA + _i - 1", "(_i == 1 and _r1) or (_i == 2 and _r2) or nil"), " end end ",
					"else ",
						"if opC == 1 then ", sR("opA", "nil"), " elseif opC == 2 then ", sR("opA", "nil"), "; ", sR("opA + 1", "nil"), " elseif opC == 3 then ", sR("opA", "nil"), "; ", sR("opA + 1", "nil"), "; ", sR("opA + 2", "nil"), " elseif opC > 3 then for _i = 1, opC do ", sR("opA + _i - 1", "nil"), " end end ",
					"end ",
				"elseif opC == 0 then _fn(_a1) ",
				"elseif opC == 1 then ", sR("opA", "_fn(_a1)"), " ",
				"elseif opC == 2 then local _r1, _r2 = _fn(_a1); ", sR("opA", "_r1"), "; ", sR("opA + 1", "_r2"), " ",
				"elseif opC == 3 then local _r1, _r2, _r3 = _fn(_a1); ", sR("opA", "_r1"), "; ", sR("opA + 1", "_r2"), "; ", sR("opA + 2", "_r3"), " ",
				"elseif opC > 3 then local _rn, _ret = ", V.capture, "(_fn(_a1)); for _i = 1, opC do ", sR("opA + _i - 1", "_ret[_i]"), " end ",
				"else local _rn, _ret = ", V.capture, "(_fn(_a1)); for _i = 1, _rn do ", sR("opA + _i - 1", "_ret[_i]"), " end end ",
			"elseif opB == 2 then ",
				"local _a1 = ", gR("opA + 1"), "; local _a2 = ", gR("opA + 2"), "; ",
				"if _a1 == nil then ",
					"local _ok, _r1, _r2 = pcall(_fn, nil, _a2); ",
					"if _ok then ",
						"if opC == 1 then ", sR("opA", "_r1"), " elseif opC == 2 then ", sR("opA", "_r1"), "; ", sR("opA + 1", "_r2"), " elseif opC == 3 then ", sR("opA", "_r1"), "; ", sR("opA + 1", "_r2"), "; ", sR("opA + 2", "nil"), " elseif opC > 3 then for _i = 1, opC do ", sR("opA + _i - 1", "(_i == 1 and _r1) or (_i == 2 and _r2) or nil"), " end end ",
					"else ",
						"if opC == 1 then ", sR("opA", "nil"), " elseif opC == 2 then ", sR("opA", "nil"), "; ", sR("opA + 1", "nil"), " elseif opC == 3 then ", sR("opA", "nil"), "; ", sR("opA + 1", "nil"), "; ", sR("opA + 2", "nil"), " elseif opC > 3 then for _i = 1, opC do ", sR("opA + _i - 1", "nil"), " end end ",
					"end ",
				"elseif opC == 0 then _fn(_a1, _a2) ",
				"elseif opC == 1 then ", sR("opA", "_fn(_a1, _a2)"), " ",
				"elseif opC == 2 then local _r1, _r2 = _fn(_a1, _a2); ", sR("opA", "_r1"), "; ", sR("opA + 1", "_r2"), " ",
				"elseif opC == 3 then local _r1, _r2, _r3 = _fn(_a1, _a2); ", sR("opA", "_r1"), "; ", sR("opA + 1", "_r2"), "; ", sR("opA + 2", "_r3"), " ",
				"elseif opC > 3 then local _rn, _ret = ", V.capture, "(_fn(_a1, _a2)); for _i = 1, opC do ", sR("opA + _i - 1", "_ret[_i]"), " end ",
				"else local _rn, _ret = ", V.capture, "(_fn(_a1, _a2)); for _i = 1, _rn do ", sR("opA + _i - 1", "_ret[_i]"), " end end ",
			"elseif opB == 3 then ",
				"local _a1 = ", gR("opA + 1"), "; local _a2 = ", gR("opA + 2"), "; local _a3 = ", gR("opA + 3"), "; ",
				"if _a1 == nil then ",
					"local _ok, _r1, _r2, _r3 = pcall(_fn, nil, _a2, _a3); ",
					"if _ok then ",
						"if opC == 1 then ", sR("opA", "_r1"), " elseif opC == 2 then ", sR("opA", "_r1"), "; ", sR("opA + 1", "_r2"), " elseif opC == 3 then ", sR("opA", "_r1"), "; ", sR("opA + 1", "_r2"), "; ", sR("opA + 2", "_r3"), " elseif opC > 3 then for _i = 1, opC do ", sR("opA + _i - 1", "(_i == 1 and _r1) or (_i == 2 and _r2) or (_i == 3 and _r3) or nil"), " end end ",
					"else ",
						"if opC == 1 then ", sR("opA", "nil"), " elseif opC == 2 then ", sR("opA", "nil"), "; ", sR("opA + 1", "nil"), " elseif opC == 3 then ", sR("opA", "nil"), "; ", sR("opA + 1", "nil"), "; ", sR("opA + 2", "nil"), " elseif opC > 3 then for _i = 1, opC do ", sR("opA + _i - 1", "nil"), " end end ",
					"end ",
				"elseif opC == 0 then _fn(_a1, _a2, _a3) ",
				"elseif opC == 1 then ", sR("opA", "_fn(_a1, _a2, _a3)"), " ",
				"elseif opC == 2 then local _r1, _r2 = _fn(_a1, _a2, _a3); ", sR("opA", "_r1"), "; ", sR("opA + 1", "_r2"), " ",
				"elseif opC == 3 then local _r1, _r2, _r3 = _fn(_a1, _a2, _a3); ", sR("opA", "_r1"), "; ", sR("opA + 1", "_r2"), "; ", sR("opA + 2", "_r3"), " ",
				"elseif opC > 3 then local _rn, _ret = ", V.capture, "(_fn(_a1, _a2, _a3)); for _i = 1, opC do ", sR("opA + _i - 1", "_ret[_i]"), " end ",
				"else local _rn, _ret = ", V.capture, "(_fn(_a1, _a2, _a3)); for _i = 1, _rn do ", sR("opA + _i - 1", "_ret[_i]"), " end end ",
			"else ",
				"local _args = _callArgs; local _numArgs = 0; ",
				"if opB == -1 then local _vaCount = (", v_va, " and (", v_va, ".n or #", v_va, ")) or 0; for _vi = 1, _vaCount do _args[_vi] = ", v_va, "[_vi] end; _numArgs = _vaCount ",
				"elseif opB <= -100 then local _num = (-opB) - 100; for _i = 1, _num do _args[_i] = ", gR("opA + _i"), " end; local _vaCount = (", v_va, " and (", v_va, ".n or #", v_va, ")) or 0; for _vi = 1, _vaCount do _args[_num + _vi] = ", v_va, "[_vi] end; _numArgs = _num + _vaCount ",
				"else for _i = 1, opB do _args[_i] = ", gR("opA + _i"), " end; _numArgs = opB end; ",
				"if _numArgs > 0 and _args[1] == nil then ",
					"local _ok, _rn, _ret = pcall(", v_safeCallAndCapture, ", _fn, ", v_packUnpack, "(_args, 1, _numArgs)); ",
					"if _ok and _ret then ",
						"if opC == 1 then ", sR("opA", "_ret[1]"), " elseif opC > 1 then for _i = 1, opC do ", sR("opA + _i - 1", "_ret[_i]"), " end elseif opC < 0 then for _i = 1, _rn do ", sR("opA + _i - 1", "_ret[_i]"), " end end ",
					"else ",
						"if opC > 0 then for _i = 1, opC do ", sR("opA + _i - 1", "nil"), " end end ",
					"end ",
				"else ",
					"if opC == 0 then _fn(", v_packUnpack, "(_args, 1, _numArgs)) ",
					"elseif opC == 1 then ", sR("opA", "_fn(" .. v_packUnpack .. "(_args, 1, _numArgs))"), " ",
					"elseif opC == 2 then local _r1, _r2 = _fn(", v_packUnpack, "(_args, 1, _numArgs)); ", sR("opA", "_r1"), "; ", sR("opA + 1", "_r2"), " ",
					"elseif opC == 3 then local _r1, _r2, _r3 = _fn(", v_packUnpack, "(_args, 1, _numArgs)); ", sR("opA", "_r1"), "; ", sR("opA + 1", "_r2"), "; ", sR("opA + 2", "_r3"), " ",
					"elseif opC > 3 then local _rn, _ret = ", V.capture, "(_fn(", v_packUnpack, "(_args, 1, _numArgs))); for _i = 1, opC do ", sR("opA + _i - 1", "_ret[_i]"), " end ",
					"else local _rn, _ret = ", V.capture, "(_fn(", v_packUnpack, "(_args, 1, _numArgs))); for _i = 1, _rn do ", sR("opA + _i - 1", "_ret[_i]"), " end end ",
				"end ",
			"end ",
		"elseif (", v_isType, "(_fn, 2) or ", v_isType, "(_fn, 5) or ", v_isType, "(_fn, 7)) then ",
			"if opB == 0 then ",
				"if opC == 0 then pcall(_fn) ",
				"elseif opC == 1 then local _ok, _r1 = pcall(_fn); if _ok then ", sR("opA", "_r1"), " else ", sR("opA", "nil"), " end ",
				"elseif opC == 2 then local _ok, _r1, _r2 = pcall(_fn); if _ok then ", sR("opA", "_r1"), "; ", sR("opA + 1", "_r2"), " else ", sR("opA", "nil"), "; ", sR("opA + 1", "nil"), " end ",
				"elseif opC == 3 then local _ok, _r1, _r2, _r3 = pcall(_fn); if _ok then ", sR("opA", "_r1"), "; ", sR("opA + 1", "_r2"), "; ", sR("opA + 2", "_r3"), " else ", sR("opA", "nil"), "; ", sR("opA + 1", "nil"), "; ", sR("opA + 2", "nil"), " end ",
				"else local _rn, _res = ", V.capturePcall, "(pcall(_fn)); if opC > 3 then for _i = 1, opC do local _val; if _i <= _rn then _val = _res[_i] end; ", sR("opA + _i - 1", "_val"), " end else for _i = 1, _rn do ", sR("opA + _i - 1", "_res[_i]"), " end end end ",
			"elseif opB == 1 then ",
				"local _a1 = ", gR("opA + 1"), "; ",
				"if opC == 0 then pcall(_fn, _a1) ",
				"elseif opC == 1 then local _ok, _r1 = pcall(_fn, _a1); if _ok then ", sR("opA", "_r1"), " else ", sR("opA", "nil"), " end ",
				"elseif opC == 2 then local _ok, _r1, _r2 = pcall(_fn, _a1); if _ok then ", sR("opA", "_r1"), "; ", sR("opA + 1", "_r2"), " else ", sR("opA", "nil"), "; ", sR("opA + 1", "nil"), " end ",
				"elseif opC == 3 then local _ok, _r1, _r2, _r3 = pcall(_fn, _a1); if _ok then ", sR("opA", "_r1"), "; ", sR("opA + 1", "_r2"), "; ", sR("opA + 2", "_r3"), " else ", sR("opA", "nil"), "; ", sR("opA + 1", "nil"), "; ", sR("opA + 2", "nil"), " end ",
				"else local _rn, _res = ", V.capturePcall, "(pcall(_fn, _a1)); if opC > 3 then for _i = 1, opC do local _val; if _i <= _rn then _val = _res[_i] end; ", sR("opA + _i - 1", "_val"), " end else for _i = 1, _rn do ", sR("opA + _i - 1", "_res[_i]"), " end end end ",
			"elseif opB == 2 then ",
				"local _a1 = ", gR("opA + 1"), "; local _a2 = ", gR("opA + 2"), "; ",
				"if opC == 0 then pcall(_fn, _a1, _a2) ",
				"elseif opC == 1 then local _ok, _r1 = pcall(_fn, _a1, _a2); if _ok then ", sR("opA", "_r1"), " else ", sR("opA", "nil"), " end ",
				"elseif opC == 2 then local _ok, _r1, _r2 = pcall(_fn, _a1, _a2); if _ok then ", sR("opA", "_r1"), "; ", sR("opA + 1", "_r2"), " else ", sR("opA", "nil"), "; ", sR("opA + 1", "nil"), " end ",
				"elseif opC == 3 then local _ok, _r1, _r2, _r3 = pcall(_fn, _a1, _a2); if _ok then ", sR("opA", "_r1"), "; ", sR("opA + 1", "_r2"), "; ", sR("opA + 2", "_r3"), " else ", sR("opA", "nil"), "; ", sR("opA + 1", "nil"), "; ", sR("opA + 2", "nil"), " end ",
				"else local _rn, _res = ", V.capturePcall, "(pcall(_fn, _a1, _a2)); if opC > 3 then for _i = 1, opC do local _val; if _i <= _rn then _val = _res[_i] end; ", sR("opA + _i - 1", "_val"), " end else for _i = 1, _rn do ", sR("opA + _i - 1", "_res[_i]"), " end end end ",
			"elseif opB == 3 then ",
				"local _a1 = ", gR("opA + 1"), "; local _a2 = ", gR("opA + 2"), "; local _a3 = ", gR("opA + 3"), "; ",
				"if opC == 0 then pcall(_fn, _a1, _a2, _a3) ",
				"elseif opC == 1 then local _ok, _r1 = pcall(_fn, _a1, _a2, _a3); if _ok then ", sR("opA", "_r1"), " else ", sR("opA", "nil"), " end ",
				"elseif opC == 2 then local _ok, _r1, _r2, _r3 = pcall(_fn, _a1, _a2, _a3); if _ok then ", sR("opA", "_r1"), "; ", sR("opA + 1", "_r2"), "; ", sR("opA + 1", "nil"), " end ", -- Wait, keeping original line
				"elseif opC == 3 then local _ok, _r1, _r2, _r3 = pcall(_fn, _a1, _a2, _a3); if _ok then ", sR("opA", "_r1"), "; ", sR("opA + 1", "_r2"), "; ", sR("opA + 2", "_r3"), " else ", sR("opA", "nil"), "; ", sR("opA + 1", "nil"), "; ", sR("opA + 2", "nil"), " end ",
				"else local _rn, _res = ", V.capturePcall, "(pcall(_fn, _a1, _a2, _a3)); if opC > 3 then for _i = 1, opC do local _val; if _i <= _rn then _val = _res[_i] end; ", sR("opA + _i - 1", "_val"), " end else for _i = 1, _rn do ", sR("opA + _i - 1", "_res[_i]"), " end end end ",
			"else ",
				"local _args = _callArgs; local _numArgs = 0; ",
				"if opB == -1 then local _vaCount = (", v_va, " and (", v_va, ".n or #", v_va, ")) or 0; for _vi = 1, _vaCount do _args[_vi] = ", v_va, "[_vi] end; _numArgs = _vaCount ",
				"elseif opB <= -100 then local _num = (-opB) - 100; for _i = 1, _num do _args[_i] = ", gR("opA + _i"), " end; local _vaCount = (", v_va, " and (", v_va, ".n or #", v_va, ")) or 0; for _vi = 1, _vaCount do _args[_num + _vi] = ", v_va, "[_vi] end; _numArgs = _num + _vaCount ",
				"else for _i = 1, opB do _args[_i] = ", gR("opA + _i"), " end; _numArgs = opB end; ",
				"local _rn, _res = ", V.capturePcall, "(pcall(_fn, ", v_packUnpack, "(_args, 1, _numArgs))); ",
				"if opC == 1 then ", sR("opA", "_res[1]"), " ",
				"elseif opC > 1 then for _i = 1, opC do ", sR("opA + _i - 1", "_res[_i]"), " end ",
				"elseif opC < 0 then for _i = 1, _rn do ", sR("opA + _i - 1", "_res[_i]"), " end end ",
			"end ",
		"elseif opC > 0 then ",
			"for _i = 1, opC do ", sR("opA + _i - 1", "nil"), " end ",
		"end; ",
		v_predBlockHash, " = (", v_predBlockHash, " * 16777619 + ", v_dip, " * 73 + opA) % ", tostring(stateMod), "; ",
		v_vmState, " = (", v_vmState, " * 131 + ", v_predBlockHash, " + opA * 7 + opB * 3 + opC) % ", tostring(stateMod)
	})

	hCode.ret = sConcat({
		"\t\t\t\t", v_isRet, " = true; ",
		"if opB == -2 then ", v_ip, " = ", v_codeLen, " + 1; ", v_retTbl, " = ", v_va, "; ", v_retCount, " = -1; ", v_retCountN, " = (", v_va, " and (", v_va, ".n or #", v_va, ")) or 0; ",
		"elseif opB <= -100 then local _num = ((-opB) - 100); local _res = _retScratch; for _i = 1, _num do _res[_i] = ", gR("opA + _i - 1"), " end; local _vaCount = (", v_va, " and (", v_va, ".n or #", v_va, ")) or 0; for _vi = 1, _vaCount do _res[_num + _vi] = ", v_va, "[_vi] end; ", v_ip, " = ", v_codeLen, " + 1; ", v_retTbl, " = _res; ", v_retCount, " = -1; ", v_retCountN, " = _num + _vaCount; ",
		"elseif opB == -1 or opB < opA then ", v_ip, " = ", v_codeLen, " + 1; ", v_retCount, " = 0; ",
		"elseif opB == opA then local _val = ", gR("opA"), "; ", v_ip, " = ", v_codeLen, " + 1; ", v_retCount, " = 1; ", v_ret1, " = _val; ",
		"elseif opB == opA + 1 then local _v1 = ", gR("opA"), "; local _v2 = ", gR("opA + 1"), "; ", v_ip, " = ", v_codeLen, " + 1; ", v_retCount, " = 2; ", v_ret1, " = _v1; ", v_ret2, " = _v2; ",
		"elseif opB == opA + 2 then local _v1 = ", gR("opA"), "; local _v2 = ", gR("opA + 1"), "; local _v3 = ", gR("opA + 2"), "; ", v_ip, " = ", v_codeLen, " + 1; ", v_retCount, " = 3; ", v_ret1, " = _v1; ", v_ret2, " = _v2; ", v_ret3, " = _v3; ",
		"else local _num = (opB - opA) + 1; local _res = _retScratch; for _i = 1, _num do _res[_i] = ", gR("opA + _i - 1"), " end; ", v_ip, " = ", v_codeLen, " + 1; ", v_retTbl, " = _res; ", v_retCount, " = -1; ", v_retCountN, " = _num; end"
	})

	hCode.callTableAppend = sConcat({
		"\t\t\t\tlocal _tbl = ", gR("opA"), "; local _fn = ", gR("opB"), "; local _b = opC % 32; local _startIdx = math.floor(opC / 32); local _ret = nil; local _rn = 0; ",
		"if ", v_isType, "(_fn, 1) then ",
			"if _b == 0 then _rn, _ret = ", V.capture, "(_fn()) elseif _b == 1 then _rn, _ret = ", V.capture, "(_fn(", gR("opB + 1"), ")) elseif _b == 2 then _rn, _ret = ", V.capture, "(_fn(", gR("opB + 1"), ", ", gR("opB + 2"), ")) elseif _b == 3 then _rn, _ret = ", V.capture, "(_fn(", gR("opB + 1"), ", ", gR("opB + 2"), ", ", gR("opB + 3"), ")) ",
			"elseif _b == 31 or _b >= 16 then local _num = (_b == 31 and 0) or (_b - 16); local _args = _callArgs; for _ai = 1, _num do _args[_ai] = ", gR("opB + _ai"), " end; local _vaCount = (", v_va, " and (", v_va, ".n or #", v_va, ")) or 0; for _vi = 1, _vaCount do _args[_num + _vi] = ", v_va, "[_vi] end; _rn, _ret = ", V.capture, "(_fn(", v_packUnpack, "(_args, 1, _num + _vaCount))) ",
			"else local _args = _callArgs; for _ai = 1, _b do _args[_ai] = ", gR("opB + _ai"), " end; _rn, _ret = ", V.capture, "(_fn(", v_packUnpack, "(_args, 1, _b))) end ",
		"elseif (", v_isType, "(_fn, 2) or ", v_isType, "(_fn, 5) or ", v_isType, "(_fn, 7)) then ",
			"local _args = _callArgs; local _nArgs = 0; ",
			"if _b == 0 then ",
			"elseif _b <= 3 then for _ai = 1, _b do _args[_ai] = ", gR("opB + _ai"), " end; _nArgs = _b ",
			"elseif _b == 31 or _b >= 16 then local _num = (_b == 31 and 0) or (_b - 16); for _ai = 1, _num do _args[_ai] = ", gR("opB + _ai"), " end; local _vaCount = (", v_va, " and (", v_va, ".n or #", v_va, ")) or 0; for _vi = 1, _vaCount do _args[_num + _vi] = ", v_va, "[_vi] end; _nArgs = _num + _vaCount ",
			"else for _ai = 1, _b do _args[_ai] = ", gR("opB + _ai"), " end; _nArgs = _b end; ",
			"_rn, _ret = ", V.capturePcall, "(pcall(_fn, ", v_packUnpack, "(_args, 1, _nArgs))) ",
		"end; ",
		"if _tbl ~= nil and _ret ~= nil then for _ri = 1, _rn do _tbl[_startIdx + _ri - 1] = _ret[_ri] end end; ",
		v_predBlockHash, " = (", v_predBlockHash, " * 16777619 + ", v_dip, " * 79 + opA) % ", tostring(stateMod), "; ",
		v_vmState, " = (", v_vmState, " * 143 + ", v_predBlockHash, " + opA * 7) % ", tostring(stateMod)
	})

	hCode.callExpand = sConcat({
		"\t\t\t\tlocal _fn = ", gR("opA"), "; local _numFixed = math.floor(opB / 64); local _subMode = opB % 64; local _subBase = opA + _numFixed + 1; local _subFn = ", gR("_subBase"), "; local _subRet = nil; local _subN = 0; if _subFn ~= nil then ",
		"if _subMode == 31 then _subN, _subRet = ", V.capturePcall, "(pcall(_subFn, ", v_packUnpack, "(", v_va, "))) ",
		"elseif _subMode >= 32 then local _sFixed = _subMode - 32; local _sArgs = _callSArgs; for _i = 1, _sFixed do _sArgs[_i] = ", gR("_subBase + _i"), " end; local _vaCount = (", v_va, " and (", v_va, ".n or #", v_va, ")) or 0; for _vi = 1, _vaCount do _sArgs[_sFixed + _vi] = ", v_va, "[_vi] end; _subN, _subRet = ", V.capturePcall, "(pcall(_subFn, ", v_packUnpack, "(_sArgs, 1, _sFixed + _vaCount))) ",
		"else local _sArgs = _callSArgs; for _i = 1, _subMode do _sArgs[_i] = ", gR("_subBase + _i"), " end; _subN, _subRet = ", V.capturePcall, "(pcall(_subFn, ", v_packUnpack, "(_sArgs, 1, _subMode))) end end; ",
		"local _args = _callArgs; for _i = 1, _numFixed do _args[_i] = ", gR("opA + _i"), " end; for _si = 1, _subN do _args[_numFixed + _si] = _subRet[_si] end; local _totalN = _numFixed + _subN; local _ret = nil; local _rn = 0; if _fn ~= nil then _rn, _ret = ", V.capturePcall, "(pcall(_fn, ", v_packUnpack, "(_args, 1, _totalN))) end; ",
		"if opC > 0 then for _i = 1, opC do ", sR("opA + _i - 1", "_ret and _ret[_i]"), " end elseif opC < 0 then for _i = 1, _rn do ", sR("opA + _i - 1", "_ret[_i]"), " end end; ",
		v_predBlockHash, " = (", v_predBlockHash, " * 16777619 + ", v_dip, " * 83 + opA) % ", tostring(stateMod), "; ",
		v_vmState, " = (", v_vmState, " * 149 + ", v_predBlockHash, " + opA * 9 + opB * 5 + opC) % ", tostring(stateMod)
	})

	hCode.callRet = sConcat({
		"\t\t\t\tlocal _fn = ", gR("opA"), "; ", v_ip, " = ", v_codeLen, " + 1; ", v_isRet, " = true; ",
		"if ", v_isType, "(_fn, 1) then ",
			"if opB == 0 then ", V.recvRet, "(_fn()) ",
			"elseif opB == 1 then ",
				"local _a1 = ", gR("opA + 1"), "; ",
				"if _a1 ~= nil then ", V.recvRet, "(_fn(_a1)) ",
				"else local _ok, _r1 = pcall(_fn, nil); if _ok then ", V.recvRet, "(_r1) else ", v_retCount, " = 0 end end ",
			"elseif opB == 2 then ",
				"local _a1 = ", gR("opA + 1"), "; local _a2 = ", gR("opA + 2"), "; ",
				"if _a1 ~= nil then ", V.recvRet, "(_fn(_a1, _a2)) ",
				"else local _ok, _r1, _r2 = pcall(_fn, nil, _a2); if _ok then ", V.recvRet, "(_r1, _r2) else ", v_retCount, " = 0 end end ",
			"elseif opB == 3 then ",
				"local _a1 = ", gR("opA + 1"), "; local _a2 = ", gR("opA + 2"), "; local _a3 = ", gR("opA + 3"), "; ",
				"if _a1 ~= nil then ", V.recvRet, "(_fn(_a1, _a2, _a3)) ",
				"else local _ok, _r1, _r2, _r3 = pcall(_fn, nil, _a2, _a3); if _ok then ", V.recvRet, "(_r1, _r2, _r3) else ", v_retCount, " = 0 end end ",
			"else ",
				"local _args = _callArgs; local _numArgs = 0; ",
				"if opB == -1 then local _vaCount = (", v_va, " and (", v_va, ".n or #", v_va, ")) or 0; for _vi = 1, _vaCount do _args[_vi] = ", v_va, "[_vi] end; _numArgs = _vaCount ",
				"elseif opB <= -100 then local _num = (-opB) - 100; for _i = 1, _num do _args[_i] = ", gR("opA + _i"), " end; local _vaCount = (", v_va, " and (", v_va, ".n or #", v_va, ")) or 0; for _vi = 1, _vaCount do _args[_num + _vi] = ", v_va, "[_vi] end; _numArgs = _num + _vaCount ",
				"else for _i = 1, opB do _args[_i] = ", gR("opA + _i"), " end; _numArgs = opB end; ",
				"if _numArgs > 0 and _args[1] == nil then ",
					"local _ok, _rn, _ret = pcall(", v_safeCallAndCapture, ", _fn, ", v_packUnpack, "(_args, 1, _numArgs)); ",
					"if _ok and _ret then ", V.recvRet, "(", v_packUnpack, "(_ret, 1, _rn)) else ", v_retCount, " = 0 end ",
				"else ",
					V.recvRet, "(_fn(", v_packUnpack, "(_args, 1, _numArgs))) ",
				"end ",
			"end ",
		"elseif (", v_isType, "(_fn, 2) or ", v_isType, "(_fn, 5) or ", v_isType, "(_fn, 7)) then ",
			"if opB == 0 then ", V.recvPcall, "(pcall(_fn)) ",
			"elseif opB == 1 then ",
				"local _a1 = ", gR("opA + 1"), "; ",
				"if _a1 ~= nil then ", V.recvPcall, "(pcall(_fn, _a1)) ",
				"else local _ok, _r1 = pcall(_fn, nil); if _ok then ", V.recvPcall, "(true, _r1) else ", v_retCount, " = 0 end end ",
			"elseif opB == 2 then ",
				"local _a1 = ", gR("opA + 1"), "; local _a2 = ", gR("opA + 2"), "; ",
				"if _a1 ~= nil then ", V.recvPcall, "(pcall(_fn, _a1, _a2)) ",
				"else local _ok, _r1, _r2 = pcall(_fn, nil, _a2); if _ok then ", V.recvPcall, "(true, _r1, _r2) else ", v_retCount, " = 0 end end ",
			"elseif opB == 3 then ",
				"local _a1 = ", gR("opA + 1"), "; local _a2 = ", gR("opA + 2"), "; local _a3 = ", gR("opA + 3"), "; ",
				"if _a1 ~= nil then ", V.recvPcall, "(pcall(_fn, _a1, _a2, _a3)) ",
				"else local _ok, _r1, _r2, _r3 = pcall(_fn, nil, _a2, _a3); if _ok then ", V.recvPcall, "(true, _r1, _r2, _r3) else ", v_retCount, " = 0 end end ",
			"else ",
				"local _args = _callArgs; local _numArgs = 0; ",
				"if opB == -1 then local _vaCount = (", v_va, " and (", v_va, ".n or #", v_va, ")) or 0; for _vi = 1, _vaCount do _args[_vi] = ", v_va, "[_vi] end; _numArgs = _vaCount ",
				"elseif opB <= -100 then local _num = (-opB) - 100; for _i = 1, _num do _args[_i] = ", gR("opA + _i"), " end; local _vaCount = (", v_va, " and (", v_va, ".n or #", v_va, ")) or 0; for _vi = 1, _vaCount do _args[_num + _vi] = ", v_va, "[_vi] end; _numArgs = _num + _vaCount ",
				"else for _i = 1, opB do _args[_i] = ", gR("opA + _i"), " end; _numArgs = opB end; ",
				V.recvPcall, "(pcall(_fn, ", v_packUnpack, "(_args, 1, _numArgs))) ",
			"end ",
		"else ",
			v_retCount, " = 0 ",
		"end"
	})

	hCode.callExpandRet = sConcat({
		"\t\t\t\tlocal _fn = ", gR("opA"), "; local _numFixed = math.floor(opB / 64); local _subMode = opB % 64; local _subBase = opA + _numFixed + 1; local _subFn = ", gR("_subBase"), "; local _subRet = nil; local _subN = 0; if _subFn ~= nil then ",
		"if _subMode == 31 then _subN, _subRet = ", V.capturePcall, "(pcall(_subFn, ", v_packUnpack, "(", v_va, "))) ",
		"elseif _subMode >= 32 then local _sFixed = _subMode - 32; local _sArgs = _callSArgs; for _i = 1, _sFixed do _sArgs[_i] = ", gR("_subBase + _i"), " end; local _vaCount = (", v_va, " and (", v_va, ".n or #", v_va, ")) or 0; for _vi = 1, _vaCount do _sArgs[_sFixed + _vi] = ", v_va, "[_vi] end; _subN, _subRet = ", V.capturePcall, "(pcall(_subFn, ", v_packUnpack, "(_sArgs, 1, _sFixed + _vaCount))) ",
		"else local _sArgs = _callSArgs; for _i = 1, _subMode do _sArgs[_i] = ", gR("_subBase + _i"), " end; _subN, _subRet = ", V.capturePcall, "(pcall(_subFn, ", v_packUnpack, "(_sArgs, 1, _subMode))) end end; ",
		"local _args = _callArgs; for _i = 1, _numFixed do _args[_i] = ", gR("opA + _i"), " end; for _si = 1, _subN do _args[_numFixed + _si] = _subRet[_si] end; local _totalN = _numFixed + _subN; ",
		v_ip, " = ", v_codeLen, " + 1; ", v_isRet, " = true; if _fn ~= nil then ", V.recvPcall, "(pcall(_fn, ", v_packUnpack, "(_args, 1, _totalN))) else ", v_retCount, " = 0 end"
	})

	hCode.robloxGetService = sConcat({
		"\t\t\t\tlocal _g = ", gR("opB"), " or (game ~= nil and game) or (_G and _G.game) or (getgenv and ", v_isType, "(getgenv, 1) and select(1, pcall(getgenv)) and select(2, pcall(getgenv)).game); ",
		"local _svc = nil; if _g ~= nil then local _gsFn = _g[", v_getStdName, "(", tostring(hGetService), ")]; if _gsFn then local _ok, _s = pcall(_gsFn, _g, ", v_getK, "(opC + 1)); if _ok then _svc = _s end end end; ",
		sR("opA", "_svc"), "; ", v_predBlockHash, " = (", v_predBlockHash, " * 16777619 + ", v_dip, " * 113 + opA) % ", tostring(stateMod), "; ", v_vmState, " = (", v_vmState, " * 239 + ", v_predBlockHash, " + opA * 47) % ", tostring(stateMod)
	})

	hCode.robloxGetLocalChar = sConcat({
		"\t\t\t\tlocal _g = ", gR("opB"), " or (game ~= nil and game) or (_G and _G.game) or (getgenv and ", v_isType, "(getgenv, 1) and select(1, pcall(getgenv)) and select(2, pcall(getgenv)).game); ",
		"local _chr = nil; if _g ~= nil then local _gsFn = _g[", v_getStdName, "(", tostring(hGetService), ")]; local _ok, _p = false, nil; if _gsFn then _ok, _p = pcall(_gsFn, _g, ", v_getStdName, "(", tostring(hPlayers), ")) end; local _lp = _ok and _p and _p[", v_getStdName, "(", tostring(hLocalPlayer), ")]; _chr = _lp and _lp[", v_getStdName, "(", tostring(hCharacter), ")] end; ",
		sR("opA", "_chr"), "; ", v_predBlockHash, " = (", v_predBlockHash, " * 16777619 + ", v_dip, " * 127 + opA) % ", tostring(stateMod), "; ", v_vmState, " = (", v_vmState, " * 241 + ", v_predBlockHash, " + opA * 59) % ", tostring(stateMod)
	})

	hCode.forinPrep = sConcat({
		"\t\t\t\tlocal _it = ", gR("opA"), "; local _st = ", gR("opB"), "; if ", v_isType, "(_it, 2) then ",
		"if _st == nil then ",
			"local _mt = getmetatable and getmetatable(_it); local _iterFn = ", v_isType, "(_mt, 2) and _mt[", v_getStdName, "(", tostring(hIter), ")]; ",
			"if ", v_isType, "(_iterFn, 1) then ",
				"local _ok, _f, _s, _v = pcall(_iterFn, _it); if _ok and _f ~= nil then ", sR("opA", "_f"), "; ", sR("opB", "_s"), "; ", sR("opC", "_v"), " ",
				"else local _nxt = next or (_G and _G.next) or ", v_resolveEnv, "(env, ", tostring(hNext), "); ", sR("opA", "_nxt"), "; ", sR("opB", "_it"), "; ", sR("opC", "nil"), " end ",
			"else local _nxt = next or (_G and _G.next) or ", v_resolveEnv, "(env, ", tostring(hNext), "); ", sR("opA", "_nxt"), "; ", sR("opB", "_it"), "; ", sR("opC", "nil"), " end ",
		"else ",
			"local _mt = getmetatable and getmetatable(_it); local _callFn = ", v_isType, "(_mt, 2) and _mt[", v_getStdName, "(", tostring(hCall), ")]; ",
			"if not ", v_isType, "(_callFn, 1) then ", sR("opA", "(function() return nil end)"), "; ", sR("opB", "nil"), "; ", sR("opC", "nil"), " end ",
		"end ",
		"elseif ", v_isType, "(_it, 1) then ",
			"if _st == nil then ",
				"local _nxt = next or (_G and _G.next); ",
				"if _it == _nxt then ",
					sR("opA", "(function() return nil end)"), "; ", sR("opB", "nil"), "; ", sR("opC", "nil"), " ",
				"else ",
					"local _ok = pcall(_it, nil, nil); ",
					"if not _ok then ",
						sR("opA", "(function() return nil end)"), "; ", sR("opB", "nil"), "; ", sR("opC", "nil"), " ",
					"end ",
				"end ",
			"end ",
		"else ",
			"local _handled = false; if (", v_isType, "(_it, 5) or ", v_isType, "(_it, 7)) then ",
				"local _mt = getmetatable and getmetatable(_it); if ", v_isType, "(_mt, 2) then ",
					"local _iterFn = _mt[", v_getStdName, "(", tostring(hIter), ")]; if ", v_isType, "(_iterFn, 1) then ",
						"local _ok, _f, _s, _v = pcall(_iterFn, _it); if _ok and _f ~= nil then ", sR("opA", "_f"), "; ", sR("opB", "_s"), "; ", sR("opC", "_v"), "; _handled = true end ",
					"elseif ", v_isType, "(_mt[", v_getStdName, "(", tostring(hCall), ")], 1) then _handled = true end ",
				"end ",
			"end; ",
			"if not _handled then ", sR("opA", "(function() return nil end)"), "; ", sR("opB", "nil"), "; ", sR("opC", "nil"), " end ",
		"end; ",
		v_predBlockHash, " = (", v_predBlockHash, " * 16777619 + ", v_dip, " * 89 + opA) % ", tostring(stateMod), "; ",
		v_vmState, " = (", v_vmState, " * 103 + ", v_predBlockHash, " + opA * 13) % ", tostring(stateMod)
	})

	hCode.closure = sConcat({
		"				local _childBc = ", v_getK, "(opB + 1); ", sR("opA", v_createClosure .. "(_childBc, K, env, uvs, " .. v_Bank .. ", regA1, regA2, regA3, regOffset, " .. v_outerVM .. ", (" .. v_currentRegion .. " and " .. v_currentRegion .. "[8]) or " .. v_regMap .. ", " .. v_secretAuth .. ", opB + 1)"), "; ",
		v_predBlockHash, " = (", v_predBlockHash, " * 16777619 + ", v_dip, " * 67 + opA) % ", tostring(stateMod), "; ",
		v_vmState, " = (", v_vmState, " * 137 + ", v_predBlockHash, " + opA * 11) % ", tostring(stateMod)
	})

	hCode.vararg = sConcat({
		"\t\t\t\tlocal _vaCount = (", v_va, " and (", v_va, ".n or #", v_va, ")) or 0; local _b = opB; if _b and _b >= 128 then _b = _b - 256 end; if _b == -1 then local _dest = ", gR("opA"), "; if _dest ~= nil then for _i = 1, _vaCount do _dest[opC + _i - 1] = ", v_va, "[_i] end end elseif _b == 1 then ", sR("opA", v_va .. " and " .. v_va .. "[1]"), " else local _num = (_b > 0 and _b) or _vaCount; for _i = 1, _num do ", sR("opA + _i - 1", v_va .. " and " .. v_va .. "[_i]"), " end end; ",
		v_predBlockHash, " = (", v_predBlockHash, " * 16777619 + ", v_dip, " * 71 + opA) % ", tostring(stateMod), "; ",
		v_vmState, " = (", v_vmState, " * 139 + ", v_predBlockHash, " + opA * 5) % ", tostring(stateMod)
	})

	hCode.jmp = sConcat({
		"\t\t\t\tlocal _step = (tonumber(opA) or 0) * 2; ", v_ip, " = ", v_ip, " + _step; if ", v_ip, " < 1 then ", v_ip, " = 1 elseif ", v_ip, " > ", v_codeLen, " + 10 then ", v_ip, " = ", v_codeLen, " + 1 end; ",
		v_predBlockHash, " = (", v_predBlockHash, " * 16777619 + ", v_dip, " * 31 + opA) % ", tostring(stateMod), "; ",
		v_vmState, " = (", v_vmState, " * 37 + ", v_predBlockHash, " + ", v_ip, ") % ", tostring(stateMod)
	})

	hCode.eq = sConcat({
		"\t\t\t\tlocal _cond = ", v_evalCompare, "(", gR("opB", 1), ", ", gR("opC", 2), ", 1, opA ~= 0); ",
		(leakageAudit and ("if _telemetry and _telemetry.__LEAKAGE_OBSERVE then _telemetry.__LEAKAGE_OBSERVE(\"E\", { result = _cond, dip = " .. v_dip .. " }) end; ") or ""),
		"if _cond then ", v_ip, " = ", v_ip, " + 4 end; ",
		v_predBlockHash, " = (", v_predBlockHash, " * 16777619 + ", v_dip, " * 43 + opA) % ", tostring(stateMod), "; ",
		v_vmState, " = (", v_vmState, " * 149 + ", v_predBlockHash, " + ", v_ip, ") % ", tostring(stateMod)
	})

	hCode.lt = sConcat({
		"\t\t\t\tlocal _cond = ", v_evalCompare, "(", gR("opB", 2), ", ", gR("opC", 3), ", 2, opA ~= 0); ",
		(leakageAudit and ("if _telemetry and _telemetry.__LEAKAGE_OBSERVE then _telemetry.__LEAKAGE_OBSERVE(\"E\", { result = _cond, dip = " .. v_dip .. " }) end; ") or ""),
		"if _cond then ", v_ip, " = ", v_ip, " + 4 end; ",
		v_predBlockHash, " = (", v_predBlockHash, " * 16777619 + ", v_dip, " * 47 + opA) % ", tostring(stateMod), "; ",
		v_vmState, " = (", v_vmState, " * 151 + ", v_predBlockHash, " + ", v_ip, ") % ", tostring(stateMod)
	})

	hCode.le = sConcat({
		"\t\t\t\tlocal _cond = ", v_evalCompare, "(", gR("opB", 3), ", ", gR("opC", 1), ", 3, opA ~= 0); ",
		(leakageAudit and ("if _telemetry and _telemetry.__LEAKAGE_OBSERVE then _telemetry.__LEAKAGE_OBSERVE(\"E\", { result = _cond, dip = " .. v_dip .. " }) end; ") or ""),
		"if _cond then ", v_ip, " = ", v_ip, " + 4 end; ",
		v_predBlockHash, " = (", v_predBlockHash, " * 16777619 + ", v_dip, " * 53 + opA) % ", tostring(stateMod), "; ",
		v_vmState, " = (", v_vmState, " * 157 + ", v_predBlockHash, " + ", v_ip, ") % ", tostring(stateMod)
	})

	hCode.forprep = sConcat({
		"\t\t\t\tlocal _step = tonumber(", gR("opA + 2"), ") or 1; local _init = (tonumber(", gR("opA"), ") or 0) - _step; ", sR("opA", "_init"), "; ", v_ip, " = ", v_ip, " + (tonumber(opB) or 0) * 2; if ", v_ip, " < 1 then ", v_ip, " = 1 elseif ", v_ip, " > ", v_codeLen, " + 10 then ", v_ip, " = ", v_codeLen, " + 1 end; ",
		v_predBlockHash, " = (", v_predBlockHash, " * 16777619 + ", v_dip, " * 59 + opA) % ", tostring(stateMod), "; ",
		v_vmState, " = (", v_vmState, " * 163 + ", v_predBlockHash, " + ", v_ip, ") % ", tostring(stateMod)
	})

	hCode.forloop = sConcat({
		"\t\t\t\tlocal _step = tonumber(", gR("opA + 2"), ") or 1; local _idx = (tonumber(", gR("opA"), ") or 0) + _step; local _limit = tonumber(", gR("opA + 1"), ") or 0; ", sR("opA", "_idx"), "; if (_step > 0 and _idx <= _limit) or (_step <= 0 and _idx >= _limit) then ", v_ip, " = ", v_ip, " + (tonumber(opB) or 0) * 2; if ", v_ip, " < 1 then ", v_ip, " = 1 elseif ", v_ip, " > ", v_codeLen, " + 10 then ", v_ip, " = ", v_codeLen, " + 1 end; ", sR("opA + 3", "_idx"), " end; ",
		v_predBlockHash, " = (", v_predBlockHash, " * 16777619 + ", v_dip, " * 61 + opA) % ", tostring(stateMod), "; ",
		v_vmState, " = (", v_vmState, " * 167 + ", v_predBlockHash, " + ", v_ip, ") % ", tostring(stateMod)
	})

	hCode.loadkCall = sConcat({
		"\t\t\t\tlocal _val = ", v_getK, "(opB + 1); ", sR("opA", "_val"), "; if ", v_isType, "(_val, 1) then _val() elseif (", v_isType, "(_val, 2) or ", v_isType, "(_val, 5)) then pcall(_val) end; ",
		v_predBlockHash, " = (", v_predBlockHash, " * 16777619 + ", v_dip, " * 97 + opA) % ", tostring(stateMod), "; ",
		v_vmState, " = (", v_vmState, " * 191 + ", v_predBlockHash, " + opA * 17) % ", tostring(stateMod)
	})

	hCode.gettableCall = sConcat({
		"\t\t\t\tlocal _t = ", gR("opB"), "; local _k = ", v_getK, "(opC + 1); local _fn = _t[_k]; ", sR("opA", "_fn"), "; if ", v_isType, "(_fn, 1) then _fn() elseif (", v_isType, "(_fn, 2) or ", v_isType, "(_fn, 5)) then pcall(_fn) end; ",
		v_predBlockHash, " = (", v_predBlockHash, " * 16777619 + ", v_dip, " * 101 + opA) % ", tostring(stateMod), "; ",
		v_vmState, " = (", v_vmState, " * 193 + ", v_predBlockHash, " + opA * 19) % ", tostring(stateMod)
	})

	hCode.getupvalCall = sConcat({
		"\t\t\t\tlocal _cell = uvs[opB + 1]; local _fn = _cell and _cell[1]; ", sR("opA", "_fn"), "; if ", v_isType, "(_fn, 1) then local _a1 = ", gR("opA + 1"), "; if _a1 ~= nil then _fn(_a1) else pcall(_fn, nil) end elseif (", v_isType, "(_fn, 2) or ", v_isType, "(_fn, 5)) then local _a1 = ", gR("opA + 1"), "; pcall(_fn, _a1) end; ",
		v_predBlockHash, " = (", v_predBlockHash, " * 16777619 + ", v_dip, " * 103 + opA) % ", tostring(stateMod), "; ",
		v_vmState, " = (", v_vmState, " * 197 + ", v_predBlockHash, " + opA * 23) % ", tostring(stateMod)
	})

	hCode.getglobalCall = sConcat({
		"\t\t\t\tlocal _kVal = ", v_getK, "(opB + 1); local _fn = ", v_resolveEnv, "(env, _kVal); ", sR("opA", "_fn"), "; if ", v_isType, "(_fn, 1) then local _a1 = ", gR("opA + 1"), "; if _a1 ~= nil then _fn(_a1) else pcall(_fn, nil) end elseif (", v_isType, "(_fn, 2) or ", v_isType, "(_fn, 5)) then local _a1 = ", gR("opA + 1"), "; pcall(_fn, _a1) end; ",
		v_predBlockHash, " = (", v_predBlockHash, " * 16777619 + ", v_dip, " * 107 + opA) % ", tostring(stateMod), "; ",
		v_vmState, " = (", v_vmState, " * 199 + ", v_predBlockHash, " + opA * 29) % ", tostring(stateMod)
	})

	hCode.moveCall = sConcat({
		"\t\t\t\tlocal _fn = ", gR("opB"), "; ", sR("opA", "_fn"), "; if ", v_isType, "(_fn, 1) then _fn() elseif (", v_isType, "(_fn, 2) or ", v_isType, "(_fn, 5)) then pcall(_fn) end; ",
		v_predBlockHash, " = (", v_predBlockHash, " * 16777619 + ", v_dip, " * 109 + opA) % ", tostring(stateMod), "; ",
		v_vmState, " = (", v_vmState, " * 227 + ", v_predBlockHash, " + opA * 41) % ", tostring(stateMod)
	})

	local sPI = (stateCoupling == "per_instruction" and ("; " .. v_vmState .. " = (" .. v_vmState .. " * 101 + opA + 1) % " .. tostring(stateMod))) or ""
	local dynamicDescriptors = {}
	local function addDesc(name, code)
		dynamicDescriptors[#dynamicDescriptors + 1] = { name = name, code = code }
	end

	addDesc("MOVE", "\t\t\t\t" .. sR("opA", gR("opB")) .. sPI)
	addDesc("LOADK", "\t\t\t\tlocal _val = " .. v_getK .. "(opB + 1); " .. sR("opA", "_val") .. sPI)
	addDesc("LOADBOOL", "\t\t\t\t" .. sR("opA", "opB ~= 0") .. "; if opC ~= 0 then " .. v_ip .. " = " .. v_ip .. " + 4 end" .. sPI)
	addDesc("LOADNIL", "\t\t\t\tfor _r = opA, opB do " .. sR("_r", "nil") .. " end" .. sPI)
	addDesc("GETGLOBAL", "\t\t\t\tlocal _kVal = " .. v_getK .. "(opB + 1); local _gv = " .. v_resolveEnv .. "(env, _kVal); " .. sR("opA", "_gv") .. sPI)
	addDesc("SETGLOBAL", "\t\t\t\tlocal _kVal = " .. v_getK .. "(opB + 1); local _val = " .. gR("opA") .. "; local _kReal = (" .. v_isType .. "(_kVal, 4) and " .. v_getStdName .. "(_kVal)) or _kVal; if " .. v_isType .. "(env, 2) then env[_kReal] = _val; if _kReal ~= _kVal then env[_kVal] = _val end end" .. sPI)
	addDesc("GETUPVAL", "\t\t\t\tlocal _cell = uvs[opB + 1]; " .. sR("opA", "_cell and _cell[1]") .. sPI)
	addDesc("SETUPVAL", "\t\t\t\tlocal _cell = uvs[opB + 1]; if _cell then " .. v_rawset .. "(_cell, 1, " .. gR("opA") .. ") end" .. sPI)
	addDesc("GETTABLE", "\t\t\t\tlocal _t = " .. gR("opB") .. "; local _k = " .. gR("opC") .. "; local _v = nil; if _t ~= nil then _v = _t[_k] end; " .. sR("opA", "_v") .. sPI)
	addDesc("GETTABLE_K", "\t\t\t\tlocal _t = " .. gR("opB") .. "; local _k = " .. v_getK .. "(opC + 1); local _v = nil; if _t ~= nil then _v = _t[_k] end; " .. sR("opA", "_v") .. sPI)
	addDesc("SETTABLE", "\t\t\t\tlocal _t = " .. gR("opA") .. "; local _k = " .. gR("opB") .. "; local _val = " .. gR("opC") .. "; if _t ~= nil then _t[_k] = _val end" .. sPI)
	addDesc("SETTABLE_K", "\t\t\t\tlocal _t = " .. gR("opA") .. "; local _k = " .. v_getK .. "(opB + 1); local _val = " .. gR("opC") .. "; if _t ~= nil then _t[_k] = _val end" .. sPI)
	addDesc("NEWTABLE", "\t\t\t\t" .. sR("opA", "{}") .. sPI)
	addDesc("ADD", "\t\t\t\tlocal _v = " .. v_evalAddSub .. "(" .. gR("opB", 1) .. ", " .. gR("opC", 2) .. ", false); " .. sR("opA", "_v", 1) .. sPI)
	addDesc("ADD_K", "\t\t\t\tlocal _v = " .. v_evalAddSub .. "(" .. gR("opB", 2) .. ", " .. v_getK .. "(opC + 1), false); " .. sR("opA", "_v", 2) .. sPI)
	addDesc("SUB", "\t\t\t\tlocal _v = " .. v_evalAddSub .. "(" .. gR("opB", 3) .. ", " .. gR("opC", 1) .. ", true); " .. sR("opA", "_v", 3) .. sPI)
	addDesc("MUL", "\t\t\t\tlocal _v = " .. v_evalMulDivMod .. "(" .. gR("opB", 1) .. ", " .. gR("opC", 3) .. ", 1); " .. sR("opA", "_v", 2) .. sPI)
	addDesc("DIV", "\t\t\t\tlocal _v = " .. v_evalMulDivMod .. "(" .. gR("opB", 2) .. ", " .. gR("opC", 1) .. ", 2); " .. sR("opA", "_v", 1) .. sPI)
	addDesc("MOD", "\t\t\t\tlocal _v = " .. v_evalMulDivMod .. "(" .. gR("opB", 3) .. ", " .. gR("opC", 2) .. ", 3); " .. sR("opA", "_v", 3) .. sPI)
	addDesc("POW", "\t\t\t\tlocal _v = " .. v_evalPowUnm .. "(" .. gR("opB", 1) .. ", " .. gR("opC", 1) .. ", true); " .. sR("opA", "_v", 1) .. sPI)
	addDesc("UNM", "\t\t\t\tlocal _v = " .. v_evalPowUnm .. "(" .. gR("opB", 2) .. ", nil, false); " .. sR("opA", "_v", 2) .. sPI)
	addDesc("NOT", "\t\t\t\tlocal _v = not " .. gR("opB") .. "; " .. sR("opA", "_v") .. sPI)
	addDesc("LEN", "\t\t\t\tlocal _lv = " .. gR("opB") .. "; local _v = (_lv ~= nil and #_lv) or 0; " .. sR("opA", "_v") .. sPI)
	addDesc("CONCAT", "\t\t\t\tlocal _v = tostring(" .. gR("opB") .. " or '') .. tostring(" .. gR("opC") .. " or ''); " .. sR("opA", "_v") .. sPI)
	addDesc("CALL", hCode.call)
	addDesc("CLOSURE", hCode.closure)
	addDesc("VARARG", hCode.vararg)
	addDesc("JMP", hCode.jmp)
	addDesc("EQ", hCode.eq)
	addDesc("LT", hCode.lt)
	addDesc("LE", hCode.le)
	addDesc("FORPREP", hCode.forprep)
	addDesc("FORLOOP", hCode.forloop)
	addDesc("RETURN", hCode.ret)
	-- Superinstruction synthesizers
	addDesc("LOADK_SETTABLE", "\t\t\t\tlocal _t = " .. gR("opA") .. "; local _k = " .. v_getK .. "(opB + 1); local _val = " .. v_getK .. "(opC + 1); _t[_k] = _val" .. sPI)
	addDesc("ADD_SETTABLE", "				local _val = " .. v_evalAddSub .. "(" .. gR("opB", 1) .. ", " .. gR("opC", 2) .. ", false); local _t = " .. gR("opA", 3) .. "; if _t ~= nil then pcall(" .. v_safeNewIndex .. ", _t, 1, _val) end" .. sPI)
	addDesc("LOADK_MOVE", "\t\t\t\tlocal _val = " .. v_getK .. "(opB + 1); " .. sR("opA", "_val") .. "; " .. sR("opC", "_val") .. sPI)
	addDesc("LOADK_CALL", hCode.loadkCall)
	addDesc("GETTABLE_CALL", hCode.gettableCall)
	addDesc("GETUPVAL_CALL", hCode.getupvalCall)
	addDesc("GETGLOBAL_CALL", hCode.getglobalCall)
	addDesc("GETTABLE_SETTABLE", "				local _src = " .. gR("opB") .. "; local _k = " .. v_getK .. "(opC + 1); local _v = nil; if _src ~= nil then local _ok, _res = pcall(" .. v_safeIndex .. ", _src, _k); if _ok then _v = _res end end; local _dest = " .. gR("opA") .. "; if _dest ~= nil then pcall(" .. v_safeNewIndex .. ", _dest, _k, _v) end" .. sPI)
	addDesc("ADD_MOVE", "\t\t\t\tlocal _v = " .. v_evalAddSub .. "(" .. gR("opB", 2) .. ", " .. gR("opC", 1) .. ", false); " .. sR("opA", "_v", 1) .. "; if opC > 0 then " .. v_ip .. " = " .. v_ip .. " + 4 end" .. sPI)
	addDesc("MOVE_CALL", hCode.moveCall)
	addDesc("LOADNIL_RET", "\t\t\t\t" .. v_isRet .. " = true; " .. v_retCount .. " = 0; " .. v_ip .. " = " .. v_codeLen .. " + 1")
	addDesc("MOVE_RET", "\t\t\t\t" .. v_isRet .. " = true; " .. v_retCount .. " = 1; " .. v_ret1 .. " = " .. gR("opB") .. "; " .. v_ip .. " = " .. v_codeLen .. " + 1")
	addDesc("CONCAT_MOVE", "\t\t\t\tlocal _v = tostring(" .. gR("opB") .. " or '') .. tostring(" .. gR("opC") .. " or ''); " .. sR("opA", "_v") .. sPI)
	addDesc("ROBLOX_GETSERVICE", hCode.robloxGetService)
	addDesc("ROBLOX_GET_LOCAL_CHAR", hCode.robloxGetLocalChar)
	addDesc("TABLE_SET_CHAIN", "\t\t\t\tlocal _t = " .. gR("opA") .. "; local _k = " .. v_getK .. "(opB + 1); local _val = " .. gR("opC") .. "; _t[_k] = _val" .. sPI)
	addDesc("CALL_TABLE_APPEND", hCode.callTableAppend)
	addDesc("CALL_EXPAND", hCode.callExpand)
	addDesc("CALL_RET", hCode.callRet)
	addDesc("CALL_EXPAND_RET", hCode.callExpandRet)
	addDesc("FORIN_PREP", hCode.forinPrep)
	-- Dynamic Multi-Dispatch Opcode Aliases
	addDesc("ADD_ALT", "\t\t\t\tlocal _v = " .. v_evalAddSub .. "(" .. gR("opB", 1) .. ", " .. gR("opC", 2) .. ", false); " .. sR("opA", "_v", 1) .. sPI)
	addDesc("SUB_ALT", "\t\t\t\tlocal _v = " .. v_evalAddSub .. "(" .. gR("opB", 3) .. ", " .. gR("opC", 1) .. ", true); " .. sR("opA", "_v", 3) .. sPI)
	addDesc("MOVE_ALT", "\t\t\t\t" .. sR("opA", gR("opB")) .. sPI)
	addDesc("GETTABLE_ALT", "\t\t\t\tlocal _t = " .. gR("opB") .. "; local _k = " .. gR("opC") .. "; local _v = nil; if _t ~= nil then _v = _t[_k] end; " .. sR("opA", "_v") .. sPI)
	addDesc("CALL_ALT", hCode.call)
	addDesc("GETGLOBAL_ALT", "\t\t\t\tlocal _kVal = " .. v_getK .. "(opB + 1); local _gv = " .. v_resolveEnv .. "(env, _kVal); " .. sR("opA", "_gv") .. sPI)

	return dynamicDescriptors
end

function VMRuntime.generateRuntimeCode(profile, opcodeWidths, codeStr, kStr, keyMaterial, fragPoolStr, rawLen, permutedAlphabet, kBlobStr, encodedRegions, guardAttestation, usedMicroTokens, topChildIndices, topSitePolicies)
	local vmRng = RandomDomains.get("VM")
	local function rngRand(a, b)
		if vmRng and vmRng.random then
			return vmRng:random(a, b)
		end
		if b then return math.random(a, b) end
		if a then return math.random(a) end
		return math.random()
	end

	local isConstantSiteBinding = (profile and profile.constantSiteBinding == true) or false
	local isInstructionLeaseBinding = (profile and profile.instructionLeaseBinding == true) or false
	local isLazyChildMaterialization = (profile and profile.lazyChildMaterialization == true) or false
	local decoderGrammarFamily = (profile and profile.decoderGrammarFamily) or "legacy-vnext"

	local opcodes = profile.opcodes or {}
	local dCoeff = profile.dCoeff or (rngRand(11, 89) * 2 + 1)
	local dOffset = profile.dOffset or rngRand(7, 199)

	local topLayout = profile.operandLayout or 0
	local topDispatchMode = profile.dispatchMode or 11
	local isExplicitProduction = (profile and (profile.production == true or profile.release == true or profile.profile == "PRODUCTION" or profile.profileLevel == "PRODUCTION"))
	local profileBuild = not isExplicitProduction and ((profile and profile.profileBuild == true) or false)
	local adversaryTrace = not isExplicitProduction and ((profile and profile.adversaryTrace == true) or false)
	local leakageAudit = not isExplicitProduction and ((profile and (profile.leakageAudit == true or profile.LeakageAudit == true)) or false)
	local isProduction = not profileBuild and not adversaryTrace and not leakageAudit and not (profile and profile.testSabotage == true)
	local isVNext = profile and (profile.formatVersion == "vNext" or profile.instructionFormat == "vNext")
	local baseSalt = (keyMaterial and keyMaterial.baseSalt) or rngRand(10000, 999999)
	local regionSlots = RegionLayout.forSalt(baseSalt)
	local dynCoeffs = RegionLayout.getDynCoeffs(baseSalt)
	local failClosedErr
	if isProduction then
		failClosedErr = '""'
	else
		failClosedErr = '"[ZeroLua Debug] fail-closed Invariant Violation:\\n" .. tostring(debug and debug.traceback and debug.traceback() or "traceback unavailable")'
	end
	local stateCoupling = (profile and profile.stateCoupling) or "amortized_bb"
	local boundedCache = true
	if profile and profile.boundedCache ~= nil then
		boundedCache = (profile.boundedCache == true)
	end
	local cacheCapacity = (profile and profile.cacheCapacity ~= nil) and profile.cacheCapacity or 64
	if not boundedCache then
		cacheCapacity = 0
	end
	local constantCacheCapacity = (profile and profile.constantCacheCapacity ~= nil) and profile.constantCacheCapacity
		or ((profile and (profile.profileLevel == "PERFORMANCE" or profile.profileLevel == "Performance")) and 64 or 16)
	local bcLayout = profile.bcLayout or ((baseSalt % 3) + 1)
	profile.bcLayout = bcLayout
	local idxCode, idxMeta, idxUv
	if bcLayout == 1 then
		idxMeta, idxUv, idxCode = 1, 2, 3
	elseif bcLayout == 2 then
		idxUv, idxCode, idxMeta = 1, 2, 3
	else
		idxMeta, idxCode, idxUv = 1, 2, 3
	end
	local topProtoSalt = profile.protoSalt or 1337
	local topKeyMode = profile.keyMode or 1
	local stateMul = profile.stateMul or 31
	local stateAdd = profile.stateAdd or 101
	local topRegMul = math.max(23, profile.regMul or 23)
	if topRegMul % 2 == 0 then topRegMul = topRegMul + 1 end
	local topRegOffset = profile.regOffset or 0
	local buildEntropy = (keyMaterial and keyMaterial.buildEntropy) or rngRand(1, 255)
	local rootSaltNum = (baseSalt * 31337 + buildEntropy * 911 + 5381) % 65521
	local initSealNum = (rootSaltNum * 31 + 101) % 65536
	local rawByteLen = rawLen or math.floor(#codeStr / 4)
	local STATE_PRIMES = { 16777213, 16777199, 16777141, 16777093, 16777087, 16777067, 16777039, 16776989 }
	local stateMod = (keyMaterial and keyMaterial.stateMod) or STATE_PRIMES[((baseSalt + (profile and profile.seed or 0)) % #STATE_PRIMES) + 1]
	local permutedAlphabetFinal = permutedAlphabet or (keyMaterial and keyMaterial.alphabet) or StreamEncoder.getPermutedAlphabet((profile and profile.seed) or baseSalt, stateMod)
	profile.resolverDomain = profile.resolverDomain or (((baseSalt + (profile and profile.seed or 0)) * 31 + 1337) % 65536)

	local prngMul = (baseSalt * 17 + 31337) % 65536
	if prngMul % 2 == 0 then prngMul = prngMul + 1 end
	local prngAdd = (baseSalt * 31 + 1013) % 65536
	local k1 = ((baseSalt * 7 + 13) % 256) + 1
	local k2 = ((baseSalt * 11 + 31) % 256) + 1
	-- P9: the attestation accumulator the artifact computes folds fingerprint-bound tokens, so
	-- this compile-time mirror must fold exactly the same values or every seed expression drifts.
	local fingerprintMaterial = keyMaterial or (profile and profile.keyMaterial)
	local fingerprintValue = RuntimeFingerprint.fingerprint(fingerprintMaterial)
	local expectedSig = 0
	local providers = (guardAttestation and guardAttestation.providers) or {}
	if #providers > 0 then
		for idx, prov in ipairs(providers) do
			local _, tok = prov.generator(baseSalt, stateMod, { hash = fingerprintValue, dom = idx })
			local mul = 31 + ((idx * 7) % 32)
			expectedSig = (expectedSig * mul + RuntimeFingerprint.tokenValue(fingerprintValue, tok, idx, stateMod)) % stateMod
		end
	else
		expectedSig = ((fingerprintValue * 13 + 37) % stateMod)
	end

	local vN = profile and profile.vNames
	local V = {
		secretAuth = (vN and vN.secretAuth) or randomVarName(6),
		verifyAuth = (vN and vN.verifyAuth) or randomVarName(6),
		verifyTicket = (vN and vN.verifyTicket) or randomVarName(6),
		activeFrameTicket = (vN and vN.activeFrameTicket) or randomVarName(6),
		activeFrameExpectedRegion = (vN and vN.activeFrameExpectedRegion) or randomVarName(6),
		consumeSynthGrant = (vN and vN.consumeSynthGrant) or randomVarName(6),
		topEncSalt = randomVarName(6),
		topEncPack = randomVarName(6),
		topEncReg = randomVarName(6),
		topEncByteLen = randomVarName(6),
		encGlobals = randomVarName(6),
		customGlobals = randomVarName(6),
		rawAdd = randomVarName(6),
		rawSub = randomVarName(6),
		rawMul = randomVarName(6),
		rawDiv = randomVarName(6),
		rawMod = randomVarName(6),
		rawPow = randomVarName(6),
		rawUnm = randomVarName(6),
		rawLt = randomVarName(6),
		rawLe = randomVarName(6),
		emptyVa = randomVarName(6),
		recvRet = randomVarName(6),
		recvPcall = randomVarName(6),
		readBank = randomVarName(6),
		writeBank = randomVarName(6),
		capture = randomVarName(6),
		capturePcall = randomVarName(6),
		resolveCont = randomVarName(6),
		decodeCont = randomVarName(6),
		decOps = randomVarName(6),
		b2 = randomVarName(5),
		b3 = randomVarName(5),
		b4 = randomVarName(5),
		b5 = randomVarName(5),
		b6 = randomVarName(5),
		b7 = randomVarName(5),
		r2 = randomVarName(5),
		r3 = randomVarName(5),
		r4 = randomVarName(5),
		r5 = randomVarName(5),
		r6 = randomVarName(5),
		r7 = randomVarName(5),
		b0 = randomVarName(5),
		b1 = randomVarName(5),
		r0 = randomVarName(5),
		r1 = randomVarName(5),
		word0 = randomVarName(6),
		rawOp = randomVarName(6),
		wTag = randomVarName(5),
		dipMod = randomVarName(6),
		gEnv = randomVarName(6),
		outerVM = randomVarName(6),
		rawOuterVM = randomVarName(6),
		curId = randomVarName(5),
		curTok = randomVarName(5),
		curSeal = randomVarName(5),
		lastEdgeSeal = randomVarName(5),
		lastAllowedRegionId = randomVarName(5),
		stepRegion = randomVarName(5),
		activeConsumerConst = randomVarName(5),
		activeConsumerReg = randomVarName(5),
		activeConsumerNode = randomVarName(5),
		vmActive = randomVarName(5),
		kConsecutiveReads = randomVarName(5),
		regLoadsConsecutive = randomVarName(5),
		stepRegionDepth = randomVarName(5),
		ip = randomVarName(5),
		Bank = randomVarName(5),
		sChar = randomVarName(5),
		sByte = randomVarName(5),
		sSub = randomVarName(5),
		tConcat = randomVarName(5),
		deriveKey = randomVarName(6),
		nonceWord = randomVarName(6),
		runtimeFingerprint = randomVarName(6),
		anchorBlock = randomVarName(6),
		execBindFn = randomVarName(6),
		execBindRegistry = randomVarName(5),
		vmState = randomVarName(6),
		predBlockHash = randomVarName(6),
		envCache = randomVarName(6),
		nilSentinel = randomVarName(6),
		uvTag = randomVarName(6),
		isUvCell = randomVarName(6),
		packUnpack = randomVarName(6),
		evalAddSub = randomVarName(6),
		evalMulDivMod = randomVarName(6),
		evalPowUnm = randomVarName(6),
		evalCompare = randomVarName(6),
		synthStr = randomVarName(6),
		hostBridge = randomVarName(6),
		kProf = randomVarName(6),
		resolveEnv = randomVarName(6),
		pHash = randomVarName(6),
		getStdName = randomVarName(6),
		ringBuf = randomVarName(6),
		ringIdx = randomVarName(6),
		createClosure = randomVarName(6),
		rawKBlob = randomVarName(6),
		topK = randomVarName(6),
		topBc = randomVarName(6),
		topEnv = randomVarName(6),
		rawget = randomVarName(6),
		rawset = randomVarName(6),
		unwrap = randomVarName(6),
		attestSig = randomVarName(6),
		attestDelta = randomVarName(6),
		expectedSigAccum = randomVarName(6),
		b85Map = randomVarName(6),
		b85Decode = (vN and vN.b85Decode) or randomVarName(6),
		topKey = randomVarName(6),
		topKLen = randomVarName(6),
		getK = randomVarName(6),
		codeLen = randomVarName(6),
		kByte = randomVarName(6),
		hTable = randomVarName(6),
		isRet = randomVarName(5),
		retCount = randomVarName(5),
		ret1 = randomVarName(5),
		ret2 = randomVarName(5),
		ret3 = randomVarName(5),
		retTbl = randomVarName(5),
		retCountN = randomVarName(5),
		dip = randomVarName(5),
		tok = randomVarName(5),
		va = randomVarName(5),
		inArgCount = randomVarName(6),
		bkt = randomVarName(5),
		isType = randomVarName(6),
		regMod = randomVarName(6),
		regModLarge = randomVarName(6),
		regMap = randomVarName(6),
		opDecode = randomVarName(6),
		currRegion = randomVarName(6),
		stateComm = randomVarName(6),
		resolveNext = randomVarName(6),
		synthConst = randomVarName(6),
		microExec = randomVarName(6),
		w = randomVarName(5),
		rawA = randomVarName(5),
		rawB = randomVarName(5),
		rawC = randomVarName(5),
		getKByte = randomVarName(6),
		decodeRegion = randomVarName(6),
		verifyConsumerPermit = randomVarName(6),
		canonicalProvider = randomVarName(6),
		canonicalProviders = randomVarName(6),
		materializeChild = randomVarName(6),
		activeCode = randomVarName(6),
		loadedRegion = randomVarName(6),
		loadRegion = randomVarName(6),
		rawRegions = randomVarName(6),
		regionPc = randomVarName(6),
		currentRegionId = randomVarName(6),
		currentRegion = randomVarName(6),
		getRegionCache = randomVarName(6),
		purgeRegionCache = randomVarName(6),
		cacheStore = randomVarName(6),
		apiIndir = randomVarName(6),
		bktMatrix = randomVarName(6),
		initProtoDesc = randomVarName(6),
		decoy = randomVarName(6),
		decoyTrap = randomVarName(6),
		proxy = randomVarName(6),
		wrap = randomVarName(6),
		curry = randomVarName(6),
		dispatchTbl = randomVarName(6),
		idxProxy = randomVarName(6),
		pushFrame = (vN and vN.pushFrame) or randomVarName(6),
		popFrame = (vN and vN.popFrame) or randomVarName(6),
		registerProtoTree = (vN and vN.registerProtoTree) or randomVarName(6),
		validateFrame = (vN and vN.validateFrame) or randomVarName(6),
		validateClosureTicket = (vN and vN.validateClosureTicket) or randomVarName(6),
		stepExpectedRegion = (vN and vN.stepExpectedRegion) or randomVarName(6),
		beginInstructionLease = (vN and vN.beginInstructionLease) or randomVarName(6),
		endInstructionLease = (vN and vN.endInstructionLease) or randomVarName(6),
		currentLease = (vN and vN.currentLease) or randomVarName(6),
		invokeFn = (vN and vN.invokeFn) or randomVarName(6),
		consumeSecret = (vN and vN.consumeSecret) or randomVarName(6),
		safeIndex = (vN and vN.safeIndex) or randomVarName(6),
		safeNewIndex = (vN and vN.safeNewIndex) or randomVarName(6),
		safeCallAndCapture = (vN and vN.safeCallAndCapture) or randomVarName(6),
		fastProbeEnv = (vN and vN.fastProbeEnv) or randomVarName(6),
		pcallForwarder = (vN and vN.pcallForwarder) or randomVarName(6),
		activeFrameBc = randomVarName(6),
		activeFrameK = randomVarName(6),
		frameDepth = randomVarName(6),
		frameBcs = randomVarName(6),
		framePools = randomVarName(6),
		frameFns = randomVarName(6),
		frameTickets = randomVarName(6),
		closureStore = randomVarName(6),
		protoPools = randomVarName(6),
		protoChildren = randomVarName(6),
		rootLaunched = randomVarName(6),
		registered = randomVarName(6),
		emptyPool = randomVarName(6),
		rootLaunchTag = randomVarName(6),
		closureEpoch = randomVarName(6),
		closureIdentity = randomVarName(6),
		closureSession = randomVarName(6),
		regBc = randomVarName(6),
		regPool = randomVarName(6),
		regTicket = randomVarName(6),
		regAuth = randomVarName(6),
		leaseRid = randomVarName(6),
		leaseSite = randomVarName(6),
		leaseBudget = randomVarName(6),
		leaseActive = randomVarName(6),
		leaseEpoch = randomVarName(6),
		leasePermit = randomVarName(6),
		fsBeginHook = randomVarName(6),
		fsEndHook = randomVarName(6)
	}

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
				-- P4 Â§5.3#1: body slot for this consumer site (same layout as the compiler-side
				-- serializer; both producers must agree byte for byte).
				w16(rule._openBodySlot or 0)
			end
		end

		local b85Str = StreamEncoder.encodeBase85(bytes, permutedAlphabetFinal)
		local p_a = randomVarName(4)
		local p_b = randomVarName(4)
		local p_c = randomVarName(4)
		local p_raw = randomVarName(4)
		local p_pol = randomVarName(4)
		local p_p = randomVarName(3)
		local p_nr = randomVarName(3)
		local p_r = randomVarName(3)
		local p_rid = randomVarName(3)
		local p_ns = randomVarName(3)
		local p_s = randomVarName(3)
		local p_rm = randomVarName(3)
		local p_off = randomVarName(3)
		local p_k = randomVarName(3)
		local p_idx = randomVarName(3)
		local p_d = randomVarName(3)
		local p_slot = randomVarName(4)

		local _parts = {}
		_parts[#_parts + 1] = "(function() "
		_parts[#_parts + 1] = "local " .. p_b .. " = \"" .. b85Str .. "\"; "
		_parts[#_parts + 1] = "local " .. p_c .. " = nil; "
		_parts[#_parts + 1] = "return function(" .. p_a .. ") "
		_parts[#_parts + 1] = "if " .. p_a .. " ~= " .. V.secretAuth .. " then return {} end; "
		_parts[#_parts + 1] = "if " .. p_c .. " then return " .. p_c .. " end; "
		_parts[#_parts + 1] = "local " .. p_raw .. " = " .. V.b85Decode .. "(" .. p_b .. "); "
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
		_parts[#_parts + 1] = "return " .. p_pol .. " "
		_parts[#_parts + 1] = "end "
		_parts[#_parts + 1] = "end)()"
		return table.concat(_parts)
	end

	local metaSlots = getMetaSlots(baseSalt)

	local function gR(r, style)
		return V.unwrap .. "(" .. V.Bank .. "[" .. V.regMap .. "(" .. r .. ")])"
	end

	local function sR(r, v, style)
		local hookE = (leakageAudit and (" if _telemetry and _telemetry.__LEAKAGE_OBSERVE then _telemetry.__LEAKAGE_OBSERVE(\"E\", { result = _val, reg = " .. r .. ", dip = " .. V.dip .. " }) end; ")) or ""
		local regIdx = V.regMap .. "(" .. r .. ")"
		return "do local _val = (" .. v .. ");" .. hookE .. " local _p = " .. regIdx .. "; local _c = " .. V.Bank .. "[_p]; if type(_c) == type(math) and " .. V.rawget .. "(_c, " .. V.uvTag .. ") then " .. V.rawset .. "(_c, 1, _val) else " .. V.Bank .. "[_p] = _val end end"
	end

	local v_sessSalt = rngRand(10000, 99999)

	local function getTok(opVal)
		return KeySchedule.getDispatchToken(opVal, keyMaterial, profile.seed)
	end

	local function opaqueSeedExpr(val, modVal)
		modVal = modVal or (131072 + ((baseSalt or 0) % 17) * 2048)
		local mult = (rngRand(5, 35) * 2 + 1)
		local target = (tonumber(val) or 0) % modVal
		local current = (expectedSig * mult) % modVal
		local offset = ((target - current) % modVal + modVal) % modVal
		return "((" .. tostring(offset) .. " + (" .. V.attestSig .. " * " .. tostring(mult) .. ")) % " .. tostring(modVal) .. ")"
	end

	local function dynBytes(str)
		local k = (baseSalt % 199) + 13
		local charParts = {}
		for j = 1, #str do
			local off = ((baseSalt * (j * 7 + 3) + j * 13 + k) % 256)
			local enc = (string.byte(str, j) + off) % 256
			table.insert(charParts, "((" .. tostring(enc) .. " - " .. tostring(off) .. " + 256) % 256)")
		end
		return V.sChar .. "(" .. table.concat(charParts, ",") .. ")"
	end

	local function scBytes(str)
		local k = (baseSalt % 199) + 13
		local charParts = {}
		for j = 1, #str do
			local off = ((baseSalt * (j * 7 + 3) + j * 13 + k) % 256)
			local enc = (string.byte(str, j) + off) % 256
			table.insert(charParts, "((" .. tostring(enc) .. " - " .. tostring(off) .. " + 256) % 256)")
		end
		return "_sc(" .. table.concat(charParts, ",") .. ")"
	end

	local parts = {}
	local function emit(str)
		table.insert(parts, str)
	end

	local apiSlots = {}
	local usedApiSlots = {}
	local function getUniqueApiSlot(name, seedMult, seedAdd)
		local slot = ((baseSalt * seedMult + seedAdd) % 220) + 11
		while usedApiSlots[slot] do
			slot = (slot % 230) + 1
		end
		usedApiSlots[slot] = true
		apiSlots[name] = slot
		return slot
	end

	getUniqueApiSlot("type", 13, 37)
	getUniqueApiSlot("pcall", 17, 53)
	getUniqueApiSlot("rawget", 19, 71)
	getUniqueApiSlot("rawset", 23, 97)
	getUniqueApiSlot("sChar", 29, 113)
	getUniqueApiSlot("sByte", 31, 137)
	getUniqueApiSlot("sSub", 37, 151)
	getUniqueApiSlot("tConcat", 41, 173)
	getUniqueApiSlot("unpack", 43, 191)
	getUniqueApiSlot("typeof", 47, 211)
	getUniqueApiSlot("getmeta", 53, 223)
	getUniqueApiSlot("setmeta", 59, 239)
	getUniqueApiSlot("insert", 61, 251)
	getUniqueApiSlot("bufReadu8", 67, 269)
	getUniqueApiSlot("bufCreate", 71, 281)
	getUniqueApiSlot("bufWriteu8", 73, 293)
	getUniqueApiSlot("bufReadstr", 79, 307)
	getUniqueApiSlot("bufReadf64", 83, 317)
	getUniqueApiSlot("bitBand", 97, 347)
	getUniqueApiSlot("bitBxor", 101, 359)
	getUniqueApiSlot("bitBnot", 103, 373)
	getUniqueApiSlot("assertFn", 127, 431)
	getUniqueApiSlot("xpcallFn", 131, 443)

	local apiRawEntries = {
		"[" .. tostring(apiSlots.type) .. "] = type or (_G and _G.type) or function(v) return typeof and typeof(v) or \"table\" end,",
		"[" .. tostring(apiSlots.pcall) .. "] = pcall or (_G and _G.pcall) or function(f, ...) return true, f(...) end,",
		"[" .. tostring(apiSlots.rawget) .. "] = rawget or (_G and _G.rawget),",
		"[" .. tostring(apiSlots.rawset) .. "] = rawset or (_G and _G.rawset),",
		"[" .. tostring(apiSlots.sChar) .. "] = (string and string.char) or (_G and _G.string and _G.string.char) or string.char,",
		"[" .. tostring(apiSlots.sByte) .. "] = (string and string.byte) or (_G and _G.string and _G.string.byte) or string.byte,",
		"[" .. tostring(apiSlots.sSub) .. "] = (string and string.sub) or (_G and _G.string and _G.string.sub) or string.sub,",
		"[" .. tostring(apiSlots.tConcat) .. "] = (table and table.concat) or (_G and _G.table and _G.table.concat) or table.concat,",
		"[" .. tostring(apiSlots.unpack) .. "] = unpack or (table and table.unpack) or (_G and (_G.unpack or (_G.table and _G.table.unpack))),",
		"[" .. tostring(apiSlots.typeof) .. "] = typeof or type,",
		"[" .. tostring(apiSlots.getmeta) .. "] = getmetatable,",
		"[" .. tostring(apiSlots.setmeta) .. "] = setmetatable,",
		"[" .. tostring(apiSlots.insert) .. "] = (table and table.insert) or function(t, v) t[#t+1] = v end,",
		"[" .. tostring(apiSlots.bufReadu8) .. "] = (buffer and buffer.readu8) or function(b, o) return string.byte(b, o + 1) end,",
		"[" .. tostring(apiSlots.bufCreate) .. "] = (buffer and buffer.create) or function(sz) return {} end,",
		"[" .. tostring(apiSlots.bufWriteu8) .. "] = (buffer and buffer.writeu8) or function(b, o, v) b[o + 1] = v end,",
		"[" .. tostring(apiSlots.bufReadstr) .. "] = (buffer and buffer.readstring) or function(b, o, len) return string.sub(b, o + 1, o + len) end,",
		"[" .. tostring(apiSlots.bufReadf64) .. "] = (buffer and buffer.readf64),",
		"[" .. tostring(apiSlots.bitBand) .. "] = (bit32 and bit32.band) or function(a, b) return a end,",
		"[" .. tostring(apiSlots.bitBxor) .. "] = (bit32 and bit32.bxor) or function(a, b) return a end,",
		"[" .. tostring(apiSlots.bitBnot) .. "] = (bit32 and bit32.bnot),",
		"[" .. tostring(apiSlots.assertFn) .. "] = assert,",
		"[" .. tostring(apiSlots.xpcallFn) .. "] = xpcall,",
	}
	local sRng = (baseSalt * 1337 + 5381) % 2147483647
	for i = #apiRawEntries, 2, -1 do
		sRng = (sRng * 1664525 + 1013904223) % 4294967296
		local j = (math.floor(sRng / 65536) % i) + 1
		apiRawEntries[i], apiRawEntries[j] = apiRawEntries[j], apiRawEntries[i]
	end

	emit("\nreturn (function(...)\n")
	emit("\tlocal " .. V.apiIndir .. " = {\n\t\t" .. table.concat(apiRawEntries, "\n\t\t") .. "\n\t}\n")
	emit("	local _telemetry = " .. (not isProduction and "(_G and (_G.__ZERO_PROF or _G.__ZERO_PROF_SINK)) or {}" or "nil") .. "\n")
	emit("\tlocal _integritySalt, _integrityEntropy\n")
	emit([========[
local function band(a, b)
    if bit then return bit.band(a, b) end
    if bit32 then return bit32.band(a, b) end
    local f = load(string.char(114, 101, 116, 117, 114, 110, 32, 102, 117, 110, 99, 116, 105, 111, 110, 40, 97, 44, 32, 98, 41, 32, 114, 101, 116, 117, 114, 110, 32, 97, 32, 38, 32, 98, 32, 101, 110, 100))
    if f then return f()(a, b) end
    error("No bit library")
end
local function bor(a, b, c, d)
    c = c or 0; d = d or 0
    if bit then return bit.bor(a, b, c, d) end
    if bit32 then return bit32.bor(a, b, c, d) end
    local f = load(string.char(114, 101, 116, 117, 114, 110, 32, 102, 117, 110, 99, 116, 105, 111, 110, 40, 97, 44, 32, 98, 44, 32, 99, 44, 32, 100, 41, 32, 114, 101, 116, 117, 114, 110, 32, 97, 32, 124, 32, 98, 32, 124, 32, 99, 32, 124, 32, 100, 32, 101, 110, 100))
    if f then return f()(a, b, c, d) end
    error("No bit library")
end
local function bxor(a, b, c, d)
    c = c or 0; d = d or 0
    if bit then return bit.bxor(a, b, c, d) end
    if bit32 then return bit32.bxor(a, b, c, d) end
    local f = load(string.char(114, 101, 116, 117, 114, 110, 32, 102, 117, 110, 99, 116, 105, 111, 110, 40, 97, 44, 32, 98, 44, 32, 99, 44, 32, 100, 41, 32, 114, 101, 116, 117, 114, 110, 32, 97, 32, 126, 32, 98, 32, 126, 32, 99, 32, 126, 32, 100, 32, 101, 110, 100))
    if f then return f()(a, b, c, d) end
    error("No bit library")
end
local function lshift(a, b)
    if bit then return bit.lshift(a, b) end
    if bit32 then return bit32.lshift(a, b) end
    local f = load(string.char(114, 101, 116, 117, 114, 110, 32, 102, 117, 110, 99, 116, 105, 111, 110, 40, 97, 44, 32, 98, 41, 32, 114, 101, 116, 117, 114, 110, 32, 97, 32, 60, 60, 32, 98, 32, 101, 110, 100))
    if f then return f()(a, b) end
    error("No bit library")
end
local function rshift(a, b)
    if bit then return bit.rshift(a, b) end
    if bit32 then return bit32.rshift(a, b) end
    local f = load(string.char(114, 101, 116, 117, 114, 110, 32, 102, 117, 110, 99, 116, 105, 111, 110, 40, 97, 44, 32, 98, 41, 32, 114, 101, 116, 117, 114, 110, 32, 97, 32, 62, 62, 32, 98, 32, 101, 110, 100))
    if f then return f()(a, b) end
    error("No bit library")
end
local function lrotate(a, b)
    if bit then return bit.lrotate(a, b) end
    if bit32 then return bit32.lrotate(a, b) end
    local f = load(string.char(114, 101, 116, 117, 114, 110, 32, 102, 117, 110, 99, 116, 105, 111, 110, 40, 97, 44, 32, 98, 41, 32, 114, 101, 116, 117, 114, 110, 32, 40, 40, 97, 32, 60, 60, 32, 98, 41, 32, 124, 32, 40, 97, 32, 62, 62, 32, 40, 51, 50, 32, 45, 32, 98, 41, 41, 41, 32, 38, 32, 48, 120, 70, 70, 70, 70, 70, 70, 70, 70, 32, 101, 110, 100))
    if f then return f()(a, b) end
    error("No bit library")
end
local function add(a, b)
    return (a + b) % 4294967296
end

local function bytes_to_words(str, start_idx, len)
    local words = {}
    for i = 0, (len/4)-1 do
        local b1, b2, b3, b4 = string.byte(str, start_idx + i*4, start_idx + i*4 + 3)
        b1 = b1 or 0; b2 = b2 or 0; b3 = b3 or 0; b4 = b4 or 0
        words[i+1] = bor(b1, lshift(b2, 8), lshift(b3, 16), lshift(b4, 24))
    end
    return words
end
local function words_to_bytes(words)
    local bytes = {}
    for i = 1, #words do
        local w = words[i]
        bytes[(i-1)*4 + 1] = string.char(band(w, 0xFF))
        bytes[(i-1)*4 + 2] = string.char(band(rshift(w, 8), 0xFF))
        bytes[(i-1)*4 + 3] = string.char(band(rshift(w, 16), 0xFF))
        bytes[(i-1)*4 + 4] = string.char(band(rshift(w, 24), 0xFF))
    end
    return table.concat(bytes)
end

local function chacha20_block(key, nonce, counter)
    local s = {}
    s[1] = 0x61707865; s[2] = 0x3320646e; s[3] = 0x79622d32; s[4] = 0x6b206574
    for i = 1, 8 do s[4 + i] = key[i] end
    s[13] = counter
    s[14] = nonce[1]; s[15] = nonce[2]; s[16] = nonce[3]

    for i = 1, 16 do s[i] = s[i] or 0 end
    local init = {}
    for i = 1, 16 do init[i] = s[i] end

    for i = 1, 10 do
        local function QR(a, b, c, d)
            s[a] = add(s[a], s[b]); s[d] = bxor(s[d], s[a]); s[d] = lrotate(s[d], 16)
            s[c] = add(s[c], s[d]); s[b] = bxor(s[b], s[c]); s[b] = lrotate(s[b], 12)
            s[a] = add(s[a], s[b]); s[d] = bxor(s[d], s[a]); s[d] = lrotate(s[d], 8)
            s[c] = add(s[c], s[d]); s[b] = bxor(s[b], s[c]); s[b] = lrotate(s[b], 7)
        end
        QR(1, 5,  9, 13)
        QR(2, 6, 10, 14)
        QR(3, 7, 11, 15)
        QR(4, 8, 12, 16)
        QR(1, 6, 11, 16)
        QR(2, 7, 12, 13)
        QR(3, 8,  9, 14)
        QR(4, 5, 10, 15)
    end
    for i = 1, 16 do s[i] = add(s[i], init[i]) end
    return s
end

local function chacha20_crypt(key_str, nonce_str, counter, text)
    if #key_str ~= 32 then error("ChaCha20 key must be 32 bytes") end
    if #nonce_str ~= 12 then error("ChaCha20 nonce must be 12 bytes") end
    local key = bytes_to_words(key_str, 1, 32)
    local nonce = bytes_to_words(nonce_str, 1, 12)
    local out = {}
    local blocks = math.ceil(#text / 64)
    local block_idx = 1
    local text_idx = 1
    while block_idx <= blocks do
        local state = chacha20_block(key, nonce, counter)
        local keystream = words_to_bytes(state)
        local chunk_len = math.min(64, #text - text_idx + 1)
        for i = 1, chunk_len do
            table.insert(out, string.char(bxor(string.byte(text, text_idx), string.byte(keystream, i))))
            text_idx = text_idx + 1
        end
        counter = add(counter, 1)
        block_idx = block_idx + 1
    end
    return table.concat(out)
end
]========])

	local _rkBytes = {string.byte(keyMaterial.rootKey or string.rep(string.char(0), 32), 1, 32)}
	local encBytes = {}
	for i = 1, 32 do
		local b = _rkBytes[i] or 0
		local off = ((baseSalt * (i * 7 + 3) + i * 13 + 31) % 256)
		local enc = (b + off) % 256
		encBytes[i] = tostring(enc)
	end
	emit("	local _rootKey = (function(_bs)\n")
	emit("		local _rb = {}\n")
	emit("		local _eb = (function() return {" .. table.concat(encBytes, ",") .. "} end)();\n")
	emit("		for _i = 1, 32 do\n")
	emit("			local _off = ((_bs * (_i * 7 + 3) + _i * 13 + 31) % 256)\n")
	emit("			_rb[_i] = string.char(((_eb[_i] - _off) + 256) % 256)\n")
	emit("		end\n")
	emit("		return table.concat(_rb)\n")
	emit("	end)(" .. tostring(baseSalt % 65536) .. ")\n")
	emit("\tlocal _p_type = " .. V.apiIndir .. "[" .. tostring(apiSlots.type) .. "]\n")
	emit("\tlocal _p_pcall = " .. V.apiIndir .. "[" .. tostring(apiSlots.pcall) .. "]\n")
	emit("\tlocal _p_rawget = " .. V.apiIndir .. "[" .. tostring(apiSlots.rawget) .. "]\n")
	emit("\tlocal _p_rawset = " .. V.apiIndir .. "[" .. tostring(apiSlots.rawset) .. "]\n")
	emit("\tlocal " .. V.sChar .. " = " .. V.apiIndir .. "[" .. tostring(apiSlots.sChar) .. "]\n")
	emit("\tlocal " .. V.sByte .. " = " .. V.apiIndir .. "[" .. tostring(apiSlots.sByte) .. "]\n")
	emit("\tlocal " .. V.sSub .. " = " .. V.apiIndir .. "[" .. tostring(apiSlots.sSub) .. "]\n")
	emit("\tlocal " .. V.tConcat .. " = " .. V.apiIndir .. "[" .. tostring(apiSlots.tConcat) .. "]\n")
	emit("	local " .. V.vmActive .. " = 0\n	local " .. V.kConsecutiveReads .. " = 0\n")

		-- P9: build-bound runtime fingerprint, published before the guard pack. Every guard token,
		-- nonce domain separator and seed expression below is a function of this value, so a
		-- metadata-only attacker can no longer fold `~=<literal>` pairs to obtain `attestSig`.
		emit(RuntimeFingerprint.emitPreamble(V.runtimeFingerprint, V.anchorBlock, "_rootKey", V.sByte,
			keyMaterial or (profile and profile.keyMaterial)))

	emit("\n\tlocal function " .. V.isType .. "(v, c)\n")
	emit("\t\tif v == nil then return false end\n")
	emit("\t\tlocal t = _p_type(v)\n")
	emit("\t\tlocal b = " .. V.sByte .. "(t, 1)\n")
	emit("\t\tif c == 1 then return b == 102\n")
	emit("\t\telseif c == 2 then return b == 116 and " .. V.sByte .. "(t, 2) == 97\n")
	emit("\t\telseif c == 3 then return b == 115\n")
	emit("\t\telseif c == 4 then return b == 110\n")
	emit("\t\telseif c == 5 then return b == 117\n")
	emit("\t\telseif c == 6 then return b == 98\n")
	emit("\t\telseif c == 7 then return typeof and " .. V.sByte .. "(typeof(v), 1) == 73\n")
	emit("\t\telseif c == 8 then return (b == 116 and " .. V.sByte .. "(t, 2) == 97) or b == 117 or b == 118 or (typeof and " .. V.sByte .. "(typeof(v), 1) == 73)\n")
	emit("\t\tend\n")
	emit("\t\treturn false\n")
	emit("\tend\n")

	emit("\n	local function " .. V.fastProbeEnv .. "(fn, arg)\n")
	emit("		local ok, res = _p_pcall(fn, arg)\n")
	emit("		if ok and " .. V.isType .. "(res, 2) then return res end\n")
	emit("		return nil\n")
	emit("	end\n")

	emit("\n	local " .. V.gEnv .. " = (getgenv and " .. V.isType .. "(getgenv, 1) and " .. V.fastProbeEnv .. "(getgenv))\n")
	emit("		or (getrenv and " .. V.isType .. "(getrenv, 1) and " .. V.fastProbeEnv .. "(getrenv))\n")
	emit("		or (getfenv and " .. V.isType .. "(getfenv, 1) and " .. V.fastProbeEnv .. "(getfenv, 0))\n")
	emit("		or (getfenv and " .. V.isType .. "(getfenv, 1) and " .. V.fastProbeEnv .. "(getfenv))\n")
	emit("\t\tor (" .. V.isType .. "(_G, 2) and _G)\n")
	emit("\t\tor (" .. V.isType .. "(shared, 2) and shared)\n")
	emit("\t\tor _ENV or {}\n")

	emit("\n\tlocal " .. V.envCache .. " = {}\n")
	emit("\tlocal " .. V.nilSentinel .. " = {}\n")
	emit("\tlocal " .. V.rawget .. " = _p_rawget or function(t, k)\n")
	emit("\t\tif " .. V.isType .. "(t, 2) then\n")
	emit("\t\t\tlocal ok, v = _p_pcall(function(tab, key) return tab[key] end, t, k)\n")
	emit("\t\t\tif ok then return v end\n")
	emit("\t\tend\n")
	emit("\t\treturn\n")
	emit("\tend\n")
	emit("\tlocal " .. V.rawset .. " = _p_rawset or function(t, k, v) t[k] = v end\n")
	emit("\tlocal " .. V.uvTag .. " = {}\n")
	emit("\tlocal function " .. V.isUvCell .. "(cell)\n")
	emit("\t\treturn _p_type(cell) == type(math) and " .. V.rawget .. "(cell, " .. V.uvTag .. ")\n")
	emit("\tend\n")
	emit("\tlocal function " .. V.unwrap .. "(cell)\n")
	emit("\t\tif _p_type(cell) == type(math) and " .. V.rawget .. "(cell, " .. V.uvTag .. ") then return cell[1] end\n")
	emit("\t\treturn cell\n")
	emit("\tend\n")

	emit("\n\tlocal function " .. V.packUnpack .. "(tbl, i, j)\n")
	emit("\t\tif not tbl then return end\n")
	emit("\t\ti = i or 1\n")
	emit("\t\tj = j or (tbl and (tbl.n or #tbl)) or 0\n")
	emit("\t\tif i > j then return end\n")
	emit("\t\tlocal _unp = unpack or (table and table.unpack) or (_G and (_G.unpack or (_G.table and _G.table.unpack)))\n")
	emit("\t\tif _unp then return _unp(tbl, i, j) end\n")
	emit("\t\tif i == j then return tbl[i] end\n")
	emit("\t\tif j - i == 1 then return tbl[i], tbl[i+1] end\n")
	emit("\t\tif j - i == 2 then return tbl[i], tbl[i+1], tbl[i+2] end\n")
	emit("\t\tif j - i == 3 then return tbl[i], tbl[i+1], tbl[i+2], tbl[i+3] end\n")
	emit("\tend\n")
	emit([=[
	local function ]=] .. V.rawAdd .. [=[(x, y) return x + y end
	local function ]=] .. V.rawSub .. [=[(x, y) return x - y end
	local function ]=] .. V.rawMul .. [=[(x, y) return x * y end
	local function ]=] .. V.rawDiv .. [=[(x, y) return x / y end
	local function ]=] .. V.rawMod .. [=[(x, y) return x % y end
	local function ]=] .. V.rawPow .. [=[(x, y) return x ^ y end
	local function ]=] .. V.rawUnm .. [=[(x) return -x end
	local function ]=] .. V.rawLt .. [=[(x, y) return x < y end
	local function ]=] .. V.rawLe .. [=[(x, y) return x <= y end
	local ]=] .. V.emptyVa .. [=[ = { n = 0 }
]=])

	local fingerprintVar = V.runtimeFingerprint
	local providers = (guardAttestation and guardAttestation.providers) or {}
	if #providers > 0 then
		local buckets = {}
		local slotCalls = {}
		for idx, prov in ipairs(providers) do
			local codeBody, expectedToken = prov.generator(baseSalt, stateMod, { hashVar = fingerprintVar, hash = fingerprintValue, dom = idx })
			-- The provider publishes its legacy token as a literal inside the guard body; swap it
			-- for the runtime expression the artifact evaluates, so no token literal survives.
			local tokExpr = RuntimeFingerprint.tokenExpr(fingerprintVar, expectedToken, idx, stateMod)
			local literal = tostring(math.floor(expectedToken or 0))
			local repl = tokExpr:gsub("%%", "%%%%")
			local body, replaced = codeBody:gsub("%f[%d]" .. literal .. "%f[%D]", repl)
			if replaced == 0 then
				error("[ZeroLua:P09] guard '" .. tostring(prov.name or idx) .. "' published no token literal to bind", 0)
			end
			local bKey = ((baseSalt + idx * 17) % 53) + 3
			local sKey = ((baseSalt + idx * 7919) % 10007) + (idx * 101)
			buckets[bKey] = buckets[bKey] or {}
			buckets[bKey][sKey] = body
			table.insert(slotCalls, { bKey = bKey, sKey = sKey, idx = idx, tokenExpr = tokExpr, name = prov.name })
		end
		local decoyBKey = (baseSalt % 47) + 60
		local decoySKey = (baseSalt % 61) + 80
		buckets[decoyBKey] = buckets[decoyBKey] or {}
		-- Decoys must not disclose the attestation accumulator: their bodies read the fingerprint
		-- local instead of a folded literal, otherwise a dumper recovers attestSig from them.
		local decoyExpr = "((" .. fingerprintVar .. " * 13 + 37) % " .. tostring(stateMod) .. ")"
		local decoyStyle = (baseSalt % 4) + 1
		if decoyStyle == 1 then
			buckets[decoyBKey][decoySKey] = "local _t = { a = " .. decoyExpr .. " }; return _t.a"
		elseif decoyStyle == 2 then
			buckets[decoyBKey][decoySKey] = "local function _d(x) return x end; return _d(" .. decoyExpr .. ")"
		elseif decoyStyle == 3 then
			buckets[decoyBKey][decoySKey] = "local _acc = (" .. decoyExpr .. " + 1013904223) % " .. tostring(stateMod) .. "; return (_acc - 1013904223 + " .. tostring(stateMod * 2) .. ") % " .. tostring(stateMod)
		else
			buckets[decoyBKey][decoySKey] = "local _flag = (" .. decoyExpr .. " % 2 == 0); if _flag then return " .. decoyExpr .. " else return (" .. decoyExpr .. ") end"
		end

		emit("\tlocal " .. V.bktMatrix .. " = {\n")
		local emittedBuckets = {}
		for _, sc in ipairs(slotCalls) do
			if not emittedBuckets[sc.bKey] and buckets[sc.bKey] then
				emittedBuckets[sc.bKey] = true
				emit("\t\t[" .. tostring(sc.bKey) .. "] = {\n")
				for sKey, code in pairs(buckets[sc.bKey]) do
					emit("\t\t\t[" .. tostring(sKey) .. "] = function()\n")
					emit("\t\t\t\t" .. code .. "\n")
					emit("\t\t\tend,\n")
				end
				emit("\t\t},\n")
			end
		end
		for bKey, slots in pairs(buckets) do
			if not emittedBuckets[bKey] then
				emit("\t\t[" .. tostring(bKey) .. "] = {\n")
				for sKey, code in pairs(slots) do
					emit("\t\t\t[" .. tostring(sKey) .. "] = function()\n")
					emit("\t\t\t\t" .. code .. "\n")
					emit("\t\t\tend,\n")
				end
				emit("\t\t},\n")
			end
		end
		emit("\t}\n")

		emit("	local " .. V.expectedSigAccum .. " = 0;\n")
		emit("	local _p_randNoise = " .. tostring((baseSalt * 17 + 23) % 997) .. ";\n")
		emit("	local " .. V.attestSig .. " = 0;\n")
		for _, sc in ipairs(slotCalls) do
			local mul = 31 + ((sc.idx * 7) % 32)
			emit("\tdo\n")
			emit("\t\tlocal _guardOk, _guardToken = pcall(" .. V.bktMatrix .. "[" .. tostring(sc.bKey) .. "][" .. tostring(sc.sKey) .. "])\n")
			emit("\t\tlocal _expTok = (" .. sc.tokenExpr .. ")\n")
			emit("		if not _guardOk or _guardToken ~= _expTok then\n")
			emit("			error(" .. failClosedErr .. ", 0)\n		end\n")
			emit("\t\t" .. V.attestSig .. " = (" .. V.attestSig .. " * " .. tostring(mul) .. " + _guardToken) % " .. tostring(stateMod) .. ";\n")
			emit("\t\t" .. V.expectedSigAccum .. " = (" .. V.expectedSigAccum .. " * " .. tostring(mul) .. " + _expTok) % " .. tostring(stateMod) .. ";\n\tend\n")
		end
		emit("\tlocal " .. V.attestDelta .. " = (" .. V.attestSig .. " - " .. V.expectedSigAccum .. ");\n")
	else
		local bktKey0 = (baseSalt % 71) + 3
		local bktKey1 = bktKey0 + (baseSalt % 37) + 1
		local slotKey0 = (baseSalt % 113) + 7
		local slotKey1 = (baseSalt % 131) + 11
		local decoyExpr = "((" .. fingerprintVar .. " * 13 + 37) % " .. tostring(stateMod) .. ")"
		emit("\tlocal " .. V.bktMatrix .. " = {\n")
		emit("\t\t[" .. tostring(bktKey0) .. "] = {\n")
		emit("\t\t\t[" .. tostring(slotKey0) .. "] = function()\n")
		emit("\t\t\t\treturn " .. decoyExpr .. "\n")
		emit("\t\t\tend,\n")
		emit("\t\t},\n")
		emit("\t\t[" .. tostring(bktKey1) .. "] = {\n")
		emit("\t\t\t[" .. tostring(slotKey1) .. "] = function()\n")
		emit("\t\t\t\treturn " .. decoyExpr .. "\n")
		emit("\t\t\tend,\n")
		emit("\t\t},\n")
		emit("\t}\n")
		emit("\tlocal " .. V.attestSig .. " = " .. V.bktMatrix .. "[" .. tostring(bktKey0) .. "][" .. tostring(slotKey0) .. "]();\n")
		emit("\tlocal " .. V.expectedSigAccum .. " = " .. V.attestSig .. ";\n")
		emit("\tlocal " .. V.attestDelta .. " = (" .. V.attestSig .. " - " .. V.expectedSigAccum .. ");\n")
	end
	local expectedBaseSeed = ((baseSalt * k1 + 37 * k2) % stateMod)
	emit([=[
	local ]=] .. V.regMod .. [=[ = ]=] .. opaqueSeedExpr(65536, 131072) .. [=[;
	local ]=] .. V.regModLarge .. [=[ = ]=] .. V.regMod .. [=[ * 1000;

	local ]=] .. V.b85Map .. [=[ = (function()
		local _c = {}
		for _i = 33, 125 do
			if _i ~= 34 and _i ~= 39 and _i ~= 44 and _i ~= 46 and _i ~= 47 and _i ~= 58 and _i ~= 92 and _i ~= 96 then
				_c[#_c + 1] = _i
			end
		end
		local _s = ]=] .. opaqueSeedExpr(expectedBaseSeed, stateMod) .. [=[;
		for _i = #_c, 2, -1 do
			_s = (_s * ]=] .. tostring(prngMul) .. [=[ + ]=] .. tostring(prngAdd) .. [=[) % ]=] .. tostring(stateMod) .. [=[
			local _j = (_s % _i) + 1
			_c[_i], _c[_j] = _c[_j], _c[_i]
		end
		local _map = {}
		for _i = 1, #_c do
			_map[_c[_i]] = _i - 1
		end
		_map[0] = #_c
		return _map
	end)();

	local function ]=] .. V.b85Decode .. [=[(str)
		if not ]=] .. V.isType .. [=[(str, 3) then return str end
		local len = #str
		local out = (table and table.create and table.create(len)) or {}
		local outIdx = 1
		local idx = 1
		local _radix = ]=] .. V.b85Map .. [=[[0] or 85
		local _pad = _radix - 1
		while idx <= len do
			local rem = len - idx + 1
			local count = rem >= 5 and 5 or rem
			local acc = 0
			for i = 0, 4 do
				local val = _pad
				if i < count then
					local b = ]=] .. V.sByte .. [=[(str, idx + i)
					val = ]=] .. V.b85Map .. [=[[b] or 0
				end
				acc = acc * _radix + val
			end
			idx = idx + count
			local numBytes = count - 1
			local b4 = acc % 256; acc = math.floor(acc / 256)
			local b3 = acc % 256; acc = math.floor(acc / 256)
			local b2 = acc % 256; acc = math.floor(acc / 256)
			local b1 = acc % 256
			if numBytes >= 1 then out[outIdx] = b1; outIdx = outIdx + 1 end
			if numBytes >= 2 then out[outIdx] = b2; outIdx = outIdx + 1 end
			if numBytes >= 3 then out[outIdx] = b3; outIdx = outIdx + 1 end
			if numBytes >= 4 then out[outIdx] = b4; outIdx = outIdx + 1 end
		end
		return out
	end
]=])

	if type(kBlobStr) == "table" and kBlobStr.words then
		if kBlobStr.totalBytes == 0 or #kBlobStr.words == 0 then
			emit("\tlocal " .. V.rawKBlob .. " = {};\n")
		else
			local K_VAR = {
				synthFn = "_" .. randomVarName(5),
				pWords = randomVarName(5),
				pSeed = randomVarName(5),
				pMod = randomVarName(5),
				pMul = randomVarName(5),
				pAdd = randomVarName(5),
				pCoeff = randomVarName(5),
				pLen = randomVarName(5),
				out = randomVarName(5),
				curIdx = randomVarName(5),
				numWords = randomVarName(5),
				state = randomVarName(5),
				step = randomVarName(5),
				val = randomVarName(5),
				mask = randomVarName(5),
				unpacked = randomVarName(5),
				b1 = randomVarName(5),
				b2 = randomVarName(5),
				b3 = randomVarName(5),
				wIdx = randomVarName(5),
				h2 = randomVarName(5),
				poison = randomVarName(5)
			}

			local mode = kBlobStr.mode or 1
			local innerFormula = ""
			if mode == 1 then
				innerFormula = K_VAR.state .. " = ((" .. K_VAR.state .. " * " .. K_VAR.pMul .. " + " .. K_VAR.pAdd .. ") % " .. K_VAR.pMod .. "); " ..
					K_VAR.mask .. " = ((" .. K_VAR.state .. " * " .. K_VAR.pCoeff .. ") % 16777216);"
			elseif mode == 2 then
				innerFormula = "local " .. K_VAR.wIdx .. " = " .. K_VAR.step .. " - 1; " ..
					K_VAR.state .. " = ((" .. K_VAR.state .. " * 37 + " .. K_VAR.wIdx .. " * 19 + " .. K_VAR.pAdd .. ") % " .. K_VAR.pMod .. "); " ..
					K_VAR.mask .. " = ((((" .. K_VAR.wIdx .. " * " .. K_VAR.pMul .. " + " .. K_VAR.pAdd .. ") * " .. K_VAR.wIdx .. " + " .. K_VAR.state .. ") * " .. K_VAR.pCoeff .. ") % 16777216);"
			elseif mode == 3 then
				local saltByteExpr = opaqueSeedExpr(baseSalt % 256, 512 + (rngRand(1, 15) * 64))
				innerFormula = K_VAR.state .. " = ((" .. K_VAR.state .. " * " .. K_VAR.pMul .. " + 31) % 4096); " ..
					"local " .. K_VAR.h2 .. " = ((" .. K_VAR.state .. " * " .. K_VAR.pCoeff .. " + " .. K_VAR.pAdd .. ") % 4096) * 4096; " ..
					K_VAR.mask .. " = ((" .. K_VAR.state .. " + " .. K_VAR.h2 .. " + " .. saltByteExpr .. ") % 16777216);"
			else
				innerFormula = "local " .. K_VAR.wIdx .. " = " .. K_VAR.step .. " - 1; " ..
					K_VAR.state .. " = ((" .. K_VAR.state .. " * 7 + " .. K_VAR.wIdx .. " * 13 + " .. K_VAR.pAdd .. ") % " .. K_VAR.pMod .. "); " ..
					K_VAR.mask .. " = ((" .. K_VAR.state .. " * " .. K_VAR.pMul .. " + " .. K_VAR.wIdx .. " * " .. K_VAR.pCoeff .. ") % 16777216);"
			end

			emit("\tlocal function " .. K_VAR.synthFn .. "(" .. K_VAR.pWords .. ", " .. K_VAR.pSeed .. ", " .. K_VAR.pMod .. ", " .. K_VAR.pMul .. ", " .. K_VAR.pAdd .. ", " .. K_VAR.pCoeff .. ", " .. K_VAR.pLen .. ")\n")
			emit("\t\tif not " .. K_VAR.pWords .. " or type(" .. K_VAR.pWords .. ") ~= \"table\" then return {} end\n")
			emit("\t\tlocal " .. K_VAR.out .. " = (table and table.create and table.create(" .. K_VAR.pLen .. ")) or {}\n")
			emit("\t\tlocal " .. K_VAR.curIdx .. " = 1\n")
			emit("\t\tlocal " .. K_VAR.numWords .. " = #" .. K_VAR.pWords .. ";\n")
			emit("\t\tlocal " .. K_VAR.poison .. " = (" .. V.attestDelta .. " ~= 0) and 31337 or 0;\n")
			emit("\t\tlocal " .. K_VAR.state .. " = (" .. K_VAR.pSeed .. " + " .. V.attestDelta .. ") % " .. K_VAR.pMod .. ";\n")
			emit("\t\tfor " .. K_VAR.step .. " = 1, " .. K_VAR.numWords .. " do\n")
			emit("\t\t\tlocal " .. K_VAR.val .. " = " .. K_VAR.pWords .. "[" .. K_VAR.step .. "]\n")
			emit("\t\t\tlocal " .. K_VAR.mask .. " = 0\n")
			emit("\t\t\t" .. innerFormula .. "\n")
			emit("\t\t\tif " .. K_VAR.poison .. " ~= 0 then " .. K_VAR.state .. " = (" .. K_VAR.state .. " + " .. K_VAR.poison .. ") % 16777216 end\n")
			emit("\t\t\tlocal " .. K_VAR.unpacked .. " = (((" .. K_VAR.val .. " - " .. K_VAR.mask .. ") % 16777216) + 16777216) % 16777216\n")
			emit("\t\t\tlocal " .. K_VAR.b1 .. " = " .. K_VAR.unpacked .. " % 256\n")
			emit("\t\t\t" .. K_VAR.unpacked .. " = math.floor(" .. K_VAR.unpacked .. " / 256)\n")
			emit("\t\t\tlocal " .. K_VAR.b2 .. " = " .. K_VAR.unpacked .. " % 256\n")
			emit("\t\t\t" .. K_VAR.unpacked .. " = math.floor(" .. K_VAR.unpacked .. " / 256)\n")
			emit("\t\t\tlocal " .. K_VAR.b3 .. " = " .. K_VAR.unpacked .. " % 256\n")
			emit("\t\tif " .. K_VAR.curIdx .. " <= " .. K_VAR.pLen .. " then " .. K_VAR.out .. "[" .. K_VAR.curIdx .. "] = " .. K_VAR.b1 .. " end\n")
			emit("\t\tif " .. K_VAR.curIdx .. " + 1 <= " .. K_VAR.pLen .. " then " .. K_VAR.out .. "[" .. K_VAR.curIdx .. " + 1] = " .. K_VAR.b2 .. " end\n")
			emit("\t\tif " .. K_VAR.curIdx .. " + 2 <= " .. K_VAR.pLen .. " then " .. K_VAR.out .. "[" .. K_VAR.curIdx .. " + 2] = " .. K_VAR.b3 .. " end\n")
			emit("\t\t\t" .. K_VAR.curIdx .. " = " .. K_VAR.curIdx .. " + 3\n")
			emit("\t\tend\n")
			emit("\t\t" .. K_VAR.pWords .. " = nil;\n")
			emit("\t\treturn " .. K_VAR.out .. "\n")
			emit("\tend\n")

			local seedMod = 131072 + (rngRand(1, 15) * 2048)
			local primeMod = 33554432 + (rngRand(1, 15) * 65536)
			local mulMod = 2048 + (rngRand(1, 15) * 128)
			local addMod = 131072 + (rngRand(1, 15) * 2048)
			local coeffMod = 1024 + (rngRand(1, 15) * 64)
			local lenMod = math.max(16777216, (kBlobStr.totalBytes or 0) + 1) + (rngRand(1, 15) * 65536)

			local exprSeed = opaqueSeedExpr(kBlobStr.seed, seedMod)
			local exprPrime = opaqueSeedExpr(kBlobStr.prime, primeMod)
			local exprMul = opaqueSeedExpr(kBlobStr.mul, mulMod)
			local exprAdd = opaqueSeedExpr(kBlobStr.add, addMod)
			local exprCoeff = opaqueSeedExpr(kBlobStr.coeff, coeffMod)
			local exprLen = opaqueSeedExpr(kBlobStr.totalBytes, lenMod)

			emit("\tlocal " .. V.rawKBlob .. " = " .. v_synthFn .. "({" .. table.concat(kBlobStr.words, ",") .. "}, " .. exprSeed .. ", " .. exprPrime .. ", " .. exprMul .. ", " .. exprAdd .. ", " .. exprCoeff .. ", " .. exprLen .. ");\n")
			emit("\t" .. v_synthFn .. " = nil;\n")
		end
	else
		emit("\tlocal " .. V.rawKBlob .. " = " .. V.b85Decode .. "(\"" .. (kBlobStr or "") .. "\");\n")
	end

	local stringCipherMode = (baseSalt % 4) + 1
	local synthLoopBody
	if stringCipherMode == 1 then
		synthLoopBody = [=[
		local mul = (((_sEff * 7 + idx * 13) % 128) * 2 + 1)
		local rolling = (_sEff * 31 + pLen * 17) % 256
		for i = 1, pLen do
			local offset = (_sEff * 17 + i * 19 + rolling * 7) % 256
			local dec = (packed[i] * mul + offset) % 256
			chars[i] = dec
			rolling = (rolling * 41 + packed[i] * 13 + dec * 7) % 256
		end
]=]
	elseif stringCipherMode == 2 then
		synthLoopBody = [=[
		local rolling = (_sEff * 43 + pLen * 23 + idx * 7) % 256
		for i = 1, pLen do
			local poly = (((i * 17 + idx * 23 + rolling * 7 + (_sEff % 256)) % 256) * i + (_sEff * 11 + idx * 31)) % 256
			local dec = (packed[i] - poly + 256) % 256
			chars[i] = dec
			rolling = (rolling * 37 + packed[i] * 19 + dec * 11 + 29) % 256
		end
]=]
	elseif stringCipherMode == 3 then
		synthLoopBody = [=[
		local rolling = (_sEff * 47 + pLen * 29 + idx * 11 + 31) % 256
		for i = 1, pLen do
			local shift = (_sEff * 29 + idx * 43 + i * 37 + rolling * 11 + 43) % 256
			local dec = (packed[i] - shift + 256) % 256
			chars[i] = dec
			rolling = (rolling * 47 + packed[i] * 29 + dec * 13 + 31) % 256
		end
]=]
	else
		synthLoopBody = [=[
		local mul = (((_sEff * 11 + idx * 19) % 128) * 2 + 1)
		local rolling = (_sEff * 53 + pLen * 31 + idx * 17 + 19) % 256
		for i = 1, pLen do
			local add = (_sEff * 13 + idx * 29 + i * 31 + rolling * 17 + 59) % 256
			local dec = (packed[i] * mul + add) % 256
			chars[i] = dec
			rolling = (rolling * 53 + packed[i] * 31 + dec * 17 + 41) % 256
		end
]=]
	end

	local synthGateCode = ((isInstructionLeaseBinding and isVNext == true) and ("\t\tif not " .. V.consumeSynthGrant .. "(_gP, _gR, _gS, idx, _gK) then error(\"[ZeroLua:P05]\", 0) end\n")) or ""

	emit([=[
	local function ]=] .. V.nonceWord .. [=[(v)
		v = tonumber(v) or 0
		if v < 0 then v = -v end
		v = math.floor(v) % 4294967296
		return string.char(v % 256, math.floor(v / 256) % 256, math.floor(v / 65536) % 256, math.floor(v / 16777216) % 256)
	end

	local function ]=] .. V.deriveKey .. [=[(protoSalt, streamSalt)
		-- P9: the seed no longer travels through a published `(seal + offset)` literal; tamper
		-- detection lives in the container-hash check and the attestation accumulator.
		local _delta = 0
		local nonce = ]=] .. V.nonceWord .. [=[(]=] .. RuntimeFingerprint.wordExpr(fingerprintVar, "proto") .. [=[) .. ]=] .. V.nonceWord .. [=[((protoSalt or 17) + _delta) .. ]=] .. V.nonceWord .. [=[(streamSalt or 31)
		local out = chacha20_crypt(_rootKey, nonce, 0, string.rep(string.char(0), 32))
		local k1, k2, k3, k4 = string.byte(out, 1, 4)
		local res = { k1, k2, k3, k4 }
		res.fullKey = out
		return res
	end

	local ]=] .. V.topKey .. [=[, ]=] .. V.topKLen .. [=[
	local ]=] .. V.consumeSynthGrant .. [=[

	local function ]=] .. V.synthStr .. [=[(packed, idx, sSalt, _gP, _gR, _gS, _gK, _oS)
]=] .. synthGateCode .. [=[
        local ciphertext
        if type(packed) == "string" then ciphertext = packed
        elseif type(packed) == "table" then
            local parts = {}; for i = 1, #packed do parts[i] = string.char(packed[i]) end
            ciphertext = table.concat(parts)
        else return packed end
        if #ciphertext == 0 then return "" end
        local _deltaB = 0
        local salt = (sSalt or ]=] .. tostring(topProtoSalt) .. [=[) + _deltaB
        local nonceKey = ]=] .. V.nonceWord .. [=[(]=] .. RuntimeFingerprint.wordExpr(fingerprintVar, "poolKey") .. [=[) .. ]=] .. V.nonceWord .. [=[(idx or 1) .. ]=] .. V.nonceWord .. [=[(salt)
        local key = chacha20_crypt(_rootKey, nonceKey, 0, string.rep("\0", 32))
        local nonceMsg = ]=] .. V.nonceWord .. [=[(]=] .. RuntimeFingerprint.wordExpr(fingerprintVar, "poolMsg") .. [=[) .. ]=] .. V.nonceWord .. [=[(idx or 1) .. ]=] .. V.nonceWord .. [=[(salt)
        return chacha20_crypt(key, nonceMsg, 0, ciphertext)
    end
]=])

	-- P5: cross-module integrity fragments. Both values are derived from the build key
	-- material, so a segment transplanted from another build cannot satisfy the check.
	-- P7: execution-bound opening material. The recipe opening tuple for a region includes a term
	-- derived from the region record's wire commitment (slot 6, only meaningful once the region
	-- prolog has been decoded and verified) and its load-bearing guard word (slot 28, only
	-- present when the guard chain actually ran). Metadata-only tooling has neither, so the
	-- opening tuple cannot be reproduced without executing the VM. Nil material fails closed.
	emit("\tlocal function " .. V.execBindFn .. "(reg)\n"
		.. "\t\tif type(reg) ~= \"table\" then return nil end\n"
		.. "\t\tlocal _c, _w, _r = reg[6], reg[28], reg[1]\n"
		.. "\t\tif type(_c) ~= \"number\" or type(_w) ~= \"number\" then return nil end\n"
		.. "\t\treturn ((_c * 31 + _w * 17 + ((_r or 0) * 7919)) % 4294967296)\n"
		.. "\tend\n"
		.. "\tlocal " .. V.execBindRegistry .. " = {}\n")

	local function p5IntegrityFragment(domainTag, saltValue)
		local acc = ((saltValue or 1) % 65521) * 31 + domainTag * 17 + 101
		local rk = (keyMaterial and keyMaterial.rootKey) or ""
		for i = 1, math.min(#rk, 32) do
			acc = (acc * 131 + string.byte(rk, i) * (i + 7) + domainTag * 13 + (profile and profile.protoSalt or 0) * 3) % 4294967291
		end
		return acc % 2147483647
	end
	local p5FragVm = p5IntegrityFragment(0x51, baseSalt)
	local p5FragConst = p5IntegrityFragment(0x9C, baseSalt)
	local p5Expect = (p5FragConst * 31 + p5FragVm * 17) % 4294967291
		local fingerprintDomainExprs = {
		recipeKey = RuntimeFingerprint.wordExpr(fingerprintVar, "recipeKey"),
		recipeMsg = RuntimeFingerprint.wordExpr(fingerprintVar, "recipeMsg"),
		poolKey = RuntimeFingerprint.wordExpr(fingerprintVar, "poolKey"),
		poolMsg = RuntimeFingerprint.wordExpr(fingerprintVar, "poolMsg"),
	}
	emit(ConstantRuntime.generateRuntimeDecoder(baseSalt, "protoKey", constantCacheCapacity, profileBuild, V.b85Decode, V.nonceWord, ((isInstructionLeaseBinding and isVNext == true) and V.consumeSynthGrant or nil), p5FragConst, p5FragVm, p5Expect, fingerprintDomainExprs) .. "\n")

	local StdApiNames = require("zerolua.std_api_names")
	local apiHashCoeffs = (profile and profile.apiHashCoeffs) or StdApiNames.getCoeffs(baseSalt)
	local apiMult = apiHashCoeffs.mult or 131
	local apiOffset = apiHashCoeffs.offset or 5381
	local apiMod = apiHashCoeffs.mod or 2147483647
	local encK = (baseSalt % 199) + 23

	local hWs = StdApiNames.computeHash("workspace", apiMult, apiMod, apiOffset)
	local hGame = StdApiNames.computeHash("game", apiMult, apiMod, apiOffset)
	local hWsCap = StdApiNames.computeHash("Workspace", apiMult, apiMod, apiOffset)
	local hUnpack = StdApiNames.computeHash("unpack", apiMult, apiMod, apiOffset)
	local hTypeof = StdApiNames.computeHash("typeof", apiMult, apiMod, apiOffset)
	local hIter = StdApiNames.computeHash("__iter", apiMult, apiMod, apiOffset)
	local hCall = StdApiNames.computeHash("__call", apiMult, apiMod, apiOffset)
	local hNext = StdApiNames.computeHash("next", apiMult, apiMod, apiOffset)
	local hGetService = StdApiNames.computeHash("GetService", apiMult, apiMod, apiOffset)
	local hPlayers = StdApiNames.computeHash("Players", apiMult, apiMod, apiOffset)
	local hLocalPlayer = StdApiNames.computeHash("LocalPlayer", apiMult, apiMod, apiOffset)
	local hCharacter = StdApiNames.computeHash("Character", apiMult, apiMod, apiOffset)

	do
		local _stdNames = StdApiNames.list
		local _cHash = StdApiNames.computeHash
		local _attB = (expectedSig % 251) + 17
		local _pairs = {}
		for _, name in ipairs(_stdNames) do
			local hash = _cHash(name, apiMult, apiMod, apiOffset)
			local hMod = (hash % 61) + 3
			local rolling = (_attB * 17 + encK * 31 + hMod * 13 + 53) % 256
			local escParts = {}
			for j = 1, #name do
				local charByte = string.byte(name, j)
				local mask = (rolling * 11 + j * 19 + hMod * 7 + encK * 5) % 256
				local enc = (charByte + mask) % 256
				rolling = (rolling * 37 + enc * 13 + charByte * 7 + 29) % 256
				table.insert(escParts, string.format("\\%03d", enc))
			end
			table.insert(_pairs, "[" .. tostring(hash) .. "]=\"" .. table.concat(escParts) .. "\"")
		end
		emit("\n\tlocal " .. V.encGlobals .. " = { " .. table.concat(_pairs, ",") .. " }\n")
	end

	emit("\tlocal " .. V.ringBuf .. " = {}\n\tlocal " .. V.ringIdx .. " = 0\n\tlocal " .. V.customGlobals .. " = {}\n")

	emit([=[
		local _cH1, _cS1 = -1, nil
	local _cH2, _cS2 = -1, nil
	local _cH3, _cS3 = -1, nil
	local _cH4, _cS4 = -1, nil
	local function ]=] .. V.getStdName .. [=[(h)
		if h == _cH1 then return _cS1 end
		if h == _cH2 then
			_cH1, _cH2 = _cH2, _cH1
			_cS1, _cS2 = _cS2, _cS1
			return _cS1
		end
		if h == _cH3 then
			_cH1, _cH3 = _cH3, _cH1
			_cS1, _cS3 = _cS3, _cS1
			return _cS1
		end
		if h == _cH4 then
			_cH1, _cH4 = _cH4, _cH1
			_cS1, _cS4 = _cS4, _cS1
			return _cS1
		end

		if ]=] .. V.vmActive .. [=[ <= 0 then
			if type(]=] .. V.encGlobals .. [=[) == "table" then for _k in pairs(]=] .. V.encGlobals .. [=[) do ]=] .. V.encGlobals .. [=[[_k] = nil end end
			error(]=] .. failClosedErr .. [=[, 0)
		end
		]=] .. V.kConsecutiveReads .. [=[ = (]=] .. V.kConsecutiveReads .. [=[ or 0) + 1
		if ]=] .. V.kConsecutiveReads .. [=[ > 100 then
			if type(]=] .. V.encGlobals .. [=[) == "table" then for _k in pairs(]=] .. V.encGlobals .. [=[) do ]=] .. V.encGlobals .. [=[[_k] = nil end end
			error(]=] .. failClosedErr .. [=[, 0)
		end
		local raw = ]=] .. V.encGlobals .. [=[[h]
		if raw then
			local _attB = (]=] .. V.attestSig .. [=[ % 251) + 17
			local _k = ]=] .. tostring(encK) .. [=[;
			local _hMod = (h % 61) + 3
			local _rolling = (_attB * 17 + _k * 31 + _hMod * 13 + 53) % 256
			local _chars = {}
			for _j = 1, #raw do
				local _enc = ]=] .. V.sByte .. [=[(raw, _j)
				local _mask = (_rolling * 11 + _j * 19 + _hMod * 7 + _k * 5) % 256
				local _orig = (_enc - _mask + 256) % 256
				_chars[_j] = _orig
				_rolling = (_rolling * 37 + _enc * 13 + _orig * 7 + 29) % 256
			end
			local _s = ]=] .. V.sChar .. [=[(]=] .. V.packUnpack .. [=[(_chars, 1, #_chars))
			_cH4, _cS4 = _cH3, _cS3
			_cH3, _cS3 = _cH2, _cS2
			_cH2, _cS2 = _cH1, _cS1
			_cH1, _cS1 = h, _s
			]=] .. V.ringIdx .. [=[ = (]=] .. V.ringIdx .. [=[ % 16) + 1
			]=] .. V.ringBuf .. [=[[]=] .. V.ringIdx .. [=[] = _s
			return _s
		end
		return ]=] .. V.customGlobals .. [=[[h]
	end
]=])

	emit([=[
	local function ]=] .. V.pHash .. [=[(s)
		local h = ]=] .. tostring(apiOffset) .. [=[
		for i = 1, #s do
			h = (h * ]=] .. tostring(apiMult) .. [=[ + ]=] .. V.sByte .. [=[(s, i)) % ]=] .. tostring(apiMod) .. [=[
		end
		return h
	end
]=])

	emit([=[
	local function ]=] .. V.resolveEnv .. [=[(env, kVal)
		if kVal == nil then return nil end
		if env and ]=] .. V.isType .. [=[(env, 2) then
			local v = env[kVal]
			if v ~= nil then return v end
		end
		local cached = ]=] .. V.envCache .. [=[[kVal]
		if cached ~= nil then
			if cached == ]=] .. V.nilSentinel .. [=[ then return nil end
			return cached
		end
		local sName = (]=] .. V.isType .. [=[(kVal, 4) and ]=] .. V.getStdName .. [=[(kVal)) or (]=] .. V.isType .. [=[(kVal, 3) and kVal)
		if sName then
			local v = (env and env[sName])
				or (]=] .. V.gEnv .. [=[ and ]=] .. V.gEnv .. [=[[sName])
				or (getgenv and ]=] .. V.fastProbeEnv .. [=[(getgenv) and ]=] .. V.fastProbeEnv .. [=[(getgenv)[sName])
				or (getrenv and ]=] .. V.fastProbeEnv .. [=[(getrenv) and ]=] .. V.fastProbeEnv .. [=[(getrenv)[sName])
				or (getfenv and ]=] .. V.fastProbeEnv .. [=[(getfenv, 0) and ]=] .. V.fastProbeEnv .. [=[(getfenv, 0)[sName])
				or (getfenv and ]=] .. V.fastProbeEnv .. [=[(getfenv) and ]=] .. V.fastProbeEnv .. [=[(getfenv)[sName])
				or (_G and ]=] .. V.isType .. [=[(_G, 2) and _G[sName])
				or (shared and ]=] .. V.isType .. [=[(shared, 2) and shared[sName])
			if v ~= nil then
				]=] .. V.envCache .. [=[[kVal] = v
				return v
			end
			if kVal == ]=] .. tostring(hWs) .. [=[ or sName == ]=] .. V.getStdName .. [=[(]=] .. tostring(hWs) .. [=[) then
				local _gameName = ]=] .. V.getStdName .. [=[(]=] .. tostring(hGame) .. [=[)
				local _wsCapName = ]=] .. V.getStdName .. [=[(]=] .. tostring(hWsCap) .. [=[)
				local g = (]=] .. V.gEnv .. [=[ and ]=] .. V.gEnv .. [=[[_gameName]) or (getgenv and getgenv()[_gameName]) or (_G and _G[_gameName])
				if g then
					local ok, ws = _p_pcall(function() return g[_wsCapName] or (g.GetService and g:GetService(_wsCapName)) end)
					if ok and ws ~= nil then
						]=] .. V.envCache .. [=[[kVal] = ws
						return ws
					end
				end
			end
			if kVal == ]=] .. tostring(hGame) .. [=[ or sName == ]=] .. V.getStdName .. [=[(]=] .. tostring(hGame) .. [=[) or sName == "game" then
				local g = (]=] .. V.gEnv .. [=[ and ]=] .. V.gEnv .. [=[["game"]) or (getgenv and getgenv().game) or (getrenv and getrenv().game) or (_G and _G.game) or game
				if g ~= nil then ]=] .. V.envCache .. [=[[kVal] = g; return g end
			end
			if sName == "task" then
				local t = (]=] .. V.gEnv .. [=[ and ]=] .. V.gEnv .. [=[["task"]) or (getgenv and getgenv().task) or (getrenv and getrenv().task) or (_G and _G.task) or task
				if t ~= nil then ]=] .. V.envCache .. [=[[kVal] = t; return t end
			end
			if sName == "script" then
				local sc = (env and env.script) or (]=] .. V.gEnv .. [=[ and ]=] .. V.gEnv .. [=[.script) or (getfenv and getfenv(0).script) or (getfenv and getfenv().script) or script
				if sc ~= nil then ]=] .. V.envCache .. [=[[kVal] = sc; return sc end
			end
			if kVal == ]=] .. tostring(hUnpack) .. [=[ or sName == ]=] .. V.getStdName .. [=[(]=] .. tostring(hUnpack) .. [=[) then
				local unp = unpack or (table and table.unpack) or (_G and (_G.unpack or (_G.table and _G.table.unpack)))
				if unp ~= nil then
					]=] .. V.envCache .. [=[[kVal] = unp
					return unp
				end
			end
			if kVal == ]=] .. tostring(hTypeof) .. [=[ or sName == ]=] .. V.getStdName .. [=[(]=] .. tostring(hTypeof) .. [=[) then
				local tf = typeof or type
				if tf ~= nil then
					]=] .. V.envCache .. [=[[kVal] = tf
					return tf
				end
			end
		end
		]=] .. V.envCache .. [=[[kVal] = ]=] .. V.nilSentinel .. [=[
		return nil
	end
]=])

	local closureBuildSeal = (baseSalt * 31337 + buildEntropy * 911 + (profile.seed or 0) * 101 + 5381) % 65521
	local _closureRootSeal = (closureBuildSeal * 31 + 1013) % 65536
	local _rootLaunchMarker = ((baseSalt or 0) * 13 + 739) % 2147483647
	emit("	local " .. V.topBc .. ", " .. V.outerVM .. "\n")
	emit("	local " .. V.stepRegionDepth .. " = 0\n")
	emit("	local " .. V.secretAuth .. " = {}\n")
	emit("	local " .. V.pushFrame .. ", " .. V.popFrame .. "\n")
	emit("	local " .. V.registerProtoTree .. "\n")
	emit("	local " .. V.stepExpectedRegion .. "\n")
	emit("\tlocal " .. V.canonicalProvider .. ", " .. V.materializeChild .. "\n")
	emit("	local " .. V.validateClosureTicket .. ", " .. V.createClosure .. "\n")
	emit("	local " .. V.activeFrameTicket .. "\n")
	emit("	local " .. V.activeFrameExpectedRegion .. " = 1\n")
	emit("	local " .. V.activeFrameBc .. " = nil\n")
	emit("	local " .. V.activeFrameK .. " = nil\n")
	emit("	local " .. V.frameDepth .. " = 0\n")
	emit("	local " .. V.frameFns .. ", " .. V.frameTickets .. " = {}, {}\n")
	emit("	local _thStacks = setmetatable({}, { __mode = \"k\" })\n")
	emit("	local function _getThread()\n")
	emit("		local th = (coroutine and coroutine.running and coroutine.running()) or 1\n")
	emit("		local s = _thStacks[th]\n")
	emit("		if not s then\n")
	emit("			s = { depth = 0, bcs = {}, pools = {}, fns = {}, tickets = {}, expectedRegions = {}, stepDepth = 0, loadedReg = nil, activeConst = nil, activeReg = nil, activeNode = nil }\n")
	emit("			_thStacks[th] = s\n")
	emit("		end\n")
	emit("		return s\n")
	emit("	end\n")
	emit("	do\n")
	emit("		local " .. V.closureStore .. " = setmetatable({}, { __mode = \"k\" })\n")
	emit("		local " .. V.protoPools .. ", " .. V.protoChildren .. " = {}, {}\n")
	emit("		local " .. V.emptyPool .. " = {}\n")
 emit([=[
  local ]=] .. V.canonicalProviders .. [=[ = setmetatable({}, { __mode = "k" })
  local _childDescriptors = setmetatable({}, { __mode = "k" })
  function ]=] .. V.materializeChild .. [=[(entry, auth, _gP, _gR, _gS, _gX, _gK)
   if auth ~= ]=] .. V.secretAuth .. [=[ then error("[ZeroLua:C02]", 0) end
   if type(entry) ~= "function" then return entry end
   local cached = _childDescriptors[entry]
   if not cached then
       local _prevTok = auth[2]
       auth[2] = function(s) return ((]=] .. tostring(baseSalt) .. [=[ * 53 + s * 97 + 389) % 65536) end
       cached = entry(auth, _gP, _gR, _gS, _gX, _gK)
       auth[2] = _prevTok
       _childDescriptors[entry] = cached
   end
   return cached
  end
 ]=])
	emit("		local " .. V.rootLaunched .. ", " .. V.registered .. " = false, false\n")
	emit("		local " .. V.frameBcs .. ", " .. V.framePools .. " = {}, {}\n\n")

	emit("		function " .. V.stepExpectedRegion .. "(rid)\n")
	emit("			local s = _getThread()\n")
	emit("			if s.depth > 0 then s.expectedRegions[s.depth] = rid end\n")
	emit("			" .. V.activeFrameExpectedRegion .. " = rid\n")
	emit("		end\n")


	emit("		function " .. V.registerProtoTree .. "(rootBc, rootK, callerAuth)\n")
	emit("			if callerAuth ~= " .. V.secretAuth .. " or " .. V.registered .. " or rootBc ~= " .. V.topBc .. " then\n")
	emit("				error(\"[ZeroLua Debug] Invalid prototype registration\", 0)\n")
	emit("			end\n")
	emit("\t\t\t" .. V.canonicalProviders .. "[rootBc] = rootBc[4]\n")
	if isLazyChildMaterialization then
		emit("			" .. V.protoPools .. "[rootBc] = rootK or " .. V.emptyPool .. "\n")
		emit("			local children = {}\n")
		emit("			" .. V.protoChildren .. "[rootBc] = children\n")
		emit("			local K = rootK or " .. V.emptyPool .. "\n")
		emit("			for index, child in pairs(K) do\n")
		emit("				if type(child) == \"function\" or (type(child) == \"table\" and type(child[1]) == \"table\" and type(child[1][1]) == \"number\") then\n")
		emit("					children[index] = child\n")
		emit("				end\n")
		emit("			end\n")
		emit("			rootBc[6] = {}\n")
		emit("			" .. V.registered .. " = true\n")
	else
		emit("			local function visit(bc, K)\n")
		emit("				K = K or " .. V.emptyPool .. "\n")
		emit("				if " .. V.protoChildren .. "[bc] then\n")
		emit("					if " .. V.protoPools .. "[bc] ~= K then error(\"[ZeroLua Debug] Prototype pool identity mismatch\", 0) end\n")
		emit("					return\n")
		emit("				end\n")
		emit("				local indices = bc[6]\n")
		emit("				local children = {}\n")
		emit("				" .. V.protoPools .. "[bc], " .. V.protoChildren .. "[bc] = K, children\n")
		emit("				if indices and #indices > 0 then\n")
		emit("					for i = 1, #indices do\n")
		emit("						local index = indices[i]\n")
		emit("						local child = K[index]\n")
		emit("						if type(index) == \"number\" and type(child) == \"table\" then\n")
		emit("							children[index] = child\n")
		emit("							visit(child, child[5])\n")
		emit("						end\n")
		emit("					end\n")
		emit("				else\n")
		emit("					for index, child in pairs(K) do\n")
		emit("						if type(child) == \"table\" and type(child[1]) == \"table\" and type(child[1][1]) == \"number\" and (type(child[4]) == \"table\" or type(child[4]) == \"function\") then\n")
		emit("							children[index] = child\n")
		emit("							visit(child, child[5])\n")
		emit("						end\n")
		emit("					end\n")
		emit("				end\n")
		emit("			end\n")
		emit("			visit(rootBc, rootK)\n")
		emit("			local function cleanChildRelations(bc)\n")
		emit("				bc[6] = {}\n")
		emit("				local children = " .. V.protoChildren .. "[bc]\n")
		emit("				if children then\n")
		emit("					for _, child in pairs(children) do\n")
		emit("						if type(child) == \"table\" then cleanChildRelations(child) end\n")
		emit("					end\n")
		emit("				end\n")
		emit("			end\n")
		emit("			cleanChildRelations(rootBc)\n")
		emit("			" .. V.registered .. " = true\n")
	end
	emit("		end\n\n")

	emit("		local " .. V.rootLaunchTag .. " = " .. tostring(_rootLaunchMarker) .. "\n")
	emit("		function " .. V.pushFrame .. "(bc, K, callerAuth, invokeFn, ticket, uvs)\n")
	emit("			if callerAuth ~= " .. V.secretAuth .. " then error(" .. failClosedErr .. ", 0) end\n")
	emit("			local _isRootAttempt = (invokeFn == " .. V.rootLaunchTag .. ")\n")
	emit("			local s = _getThread()\n")
	emit("			if _isRootAttempt then\n")
	emit("				if " .. V.rootLaunched .. " or s.depth ~= 0 then error(" .. failClosedErr .. ", 0) end\n")
	emit("				if bc ~= " .. V.topBc .. " or ticket ~= " .. tostring(_closureRootSeal) .. " or (uvs and #uvs > 0) then error(" .. failClosedErr .. ", 0) end\n")
	emit("				if not " .. V.registered .. " then\n")
	emit("					" .. V.registerProtoTree .. "(bc, K, callerAuth)\n")
	emit("				end\n")
	emit("				" .. V.rootLaunched .. " = true\n")
	emit("				" .. V.rootLaunchTag .. " = invokeFn\n")
	emit("			else\n")
	emit("				if not " .. V.rootLaunched .. " then error(" .. failClosedErr .. ", 0) end\n")
	emit("				local entry = " .. V.closureStore .. "[invokeFn]\n")
	emit("				if not entry or entry." .. V.regAuth .. " ~= " .. V.secretAuth .. " or entry." .. V.regBc .. " ~= bc or entry." .. V.regTicket .. " ~= ticket then error(" .. failClosedErr .. ", 0) end\n")
	emit("			end\n")
	emit("			local pool = " .. V.protoPools .. "[bc]\n")
	emit("			if not " .. V.registered .. " or not pool or (K ~= pool and not (K == nil and pool == " .. V.emptyPool .. ")) then error(" .. failClosedErr .. ", 0) end\n")
	emit("			local prevBc = s.bcs[s.depth]\n")
	emit("			local prevK = s.pools[s.depth]\n")
	emit("			s.depth = s.depth + 1\n")
	emit("			s.bcs[s.depth] = bc\n")
	emit("			s.pools[s.depth] = pool\n")
	emit("			s.fns[s.depth] = invokeFn\n")
	emit("			s.tickets[s.depth] = ticket\n")
	emit("			s.expectedRegions[s.depth] = 1\n")
	emit("			" .. V.activeFrameBc .. " = bc\n")
	emit("			" .. V.activeFrameK .. " = pool\n")
	emit("			" .. V.activeFrameTicket .. " = ticket\n")
	emit("			" .. V.activeFrameExpectedRegion .. " = 1\n")
	emit("			" .. V.frameDepth .. " = s.depth\n")
	emit("			" .. V.frameBcs .. "[s.depth], " .. V.framePools .. "[s.depth] = bc, pool\n")
	emit("			" .. V.frameFns .. "[s.depth], " .. V.frameTickets .. "[s.depth] = invokeFn, ticket\n")
	emit("			return prevBc, prevK, s.depth, pool\n")
	emit("		end\n\n")

	emit("		function " .. V.popFrame .. "(prevBc, prevK, callerAuth, frameDepth)\n")
	emit("			if callerAuth ~= " .. V.secretAuth .. " then error(" .. failClosedErr .. ", 0) end\n")
	emit("			local s = _getThread()\n")
	emit("			if s.depth <= 0 or frameDepth ~= s.depth or prevBc ~= s.bcs[s.depth - 1] or prevK ~= s.pools[s.depth - 1] then error(" .. failClosedErr .. ", 0) end\n")
	emit("			s.bcs[s.depth], s.pools[s.depth] = nil, nil\n")
	emit("			s.fns[s.depth], s.tickets[s.depth] = nil, nil\n")
	emit("			s.expectedRegions[s.depth] = nil\n")
	emit("			s.depth = s.depth - 1\n")
	emit("			local topBc = s.bcs[s.depth]\n")
	emit("			local topPool = s.pools[s.depth]\n")
	emit("			local topTicket = s.tickets[s.depth]\n")
	emit("			local topExp = s.expectedRegions[s.depth] or 1\n")
	emit("			" .. V.activeFrameBc .. ", " .. V.activeFrameK .. " = topBc, topPool\n")
	emit("			" .. V.activeFrameTicket .. " = topTicket\n")
	emit("			" .. V.activeFrameExpectedRegion .. " = topExp\n")
	emit("			" .. V.frameDepth .. " = s.depth\n")
	emit("			" .. V.frameBcs .. "[s.depth + 1], " .. V.framePools .. "[s.depth + 1] = nil, nil\n")
	emit("			" .. V.frameFns .. "[s.depth + 1], " .. V.frameTickets .. "[s.depth + 1] = nil, nil\n")
	emit("		end\n\n")



	emit("		function " .. V.canonicalProvider .. "(bc, pool, invokeFn, ticket)\n")
	emit("			local s = _getThread()\n")
	emit("			if s.depth <= 0 or s.bcs[s.depth] ~= bc or s.pools[s.depth] ~= pool or s.fns[s.depth] ~= invokeFn or s.tickets[s.depth] ~= ticket then return nil end\n")
	emit("			return " .. V.canonicalProviders .. "[bc]\n")
	emit("		end\n")
	emit("		function " .. V.validateClosureTicket .. "(fn, bc, ticket)\n")
	emit("			local entry = " .. V.closureStore .. "[fn]\n")
	emit("			if not entry or entry." .. V.regAuth .. " ~= " .. V.secretAuth .. " then return false end\n")
	emit("			return entry." .. V.regBc .. " == bc and entry." .. V.regTicket .. " == ticket\n")
	emit("		end\n")

	emit("		local " .. V.closureEpoch .. " = " .. tostring((closureBuildSeal * 17 + 101) % 65521) .. "\n")
	emit("		local " .. V.closureIdentity .. " = {}\n")
	emit("		local " .. V.closureSession .. " = 0\n")
	emit("		do\n")
	emit("			local _id = tostring(" .. V.closureIdentity .. ")\n")
	emit("			for _i = 1, #_id do\n")
	emit("				" .. V.closureSession .. " = (" .. V.closureSession .. " * 131 + string.byte(_id, _i)) % 65521\n")
	emit("			end\n")
	emit("		end\n")

	emit("		function " .. V.createClosure .. "(childBc, K, env, uvs, bank, regA1, regA2, regA3, regOffset, outerFn, rMap, callerAuth, childIndex)\n")
	emit("			if callerAuth ~= " .. V.secretAuth .. " then error(" .. failClosedErr .. ", 0) end\n")
	emit("			local s = _getThread()\n")
	emit("			if s.depth <= 0 or not s.bcs[s.depth] then error(" .. failClosedErr .. ", 0) end\n")
	emit("			local parentBc = s.bcs[s.depth]\n")
	emit("			local _children = " .. V.protoChildren .. "[parentBc]\n")
	emit("			if type(childBc) == \"function\" then\n")
	emit("				childBc = " .. V.materializeChild .. "(childBc, " .. V.secretAuth .. ")\n")
	emit("			end\n")
 emit([=[
   local _expectedChild = _children and _children[childIndex]
   _expectedChild = ]=] .. V.materializeChild .. [=[(_expectedChild, ]=] .. V.secretAuth .. [=[)
   if K ~= s.pools[s.depth] or outerFn ~= ]=] .. V.outerVM .. [=[ or childIndex == nil or not _children or _expectedChild ~= childBc then
 ]=])

	emit("				error(" .. failClosedErr .. ", 0)\n")
	emit("			end\n")
	emit("			_children[childIndex] = childBc\n")
	if isLazyChildMaterialization then
		emit("			if not " .. V.protoPools .. "[childBc] then\n")
		emit("				local subPool = childBc[5] or " .. V.emptyPool .. "\n")
		emit("				" .. V.protoPools .. "[childBc] = subPool\n")
		emit("\t\t\t\t" .. V.canonicalProviders .. "[childBc] = childBc[4]\n")
		emit("				local subChildren = {}\n")
		emit("				" .. V.protoChildren .. "[childBc] = subChildren\n")
		emit("				for index, subChild in pairs(subPool) do\n")
		emit("					if type(subChild) == \"function\" or (type(subChild) == \"table\" and type(subChild[1]) == \"table\" and type(subChild[1][1]) == \"number\") then\n")
		emit("						subChildren[index] = subChild\n")
		emit("					end\n")
		emit("				end\n")
		emit("				childBc[6] = {}\n")
		emit("			end\n")
	end
	emit("			local childPool = " .. V.protoPools .. "[childBc]\n")
	emit("			local _isUv = " .. V.isUvCell .. "\n")
	emit("			local _uTag = " .. V.uvTag .. "\n")
	emit("			local childUvs = {}\n")
	emit("			local upvalDesc = (childBc and childBc[" .. tostring(idxUv) .. "]) or {}\n")
	emit("			for i = 1, #upvalDesc do\n")
	emit("				local desc = upvalDesc[i]\n")
	emit("				if desc[1] == 1 or desc[1] == true then\n")
	emit("					local parentCell = uvs and uvs[desc[2] + 1]\n")
	emit("					if not _isUv(parentCell) then\n")
	emit("						local _nCell = { [_uTag] = true }\n")
	emit("						" .. V.rawset .. "(_nCell, 1, parentCell)\n")
	emit("						parentCell = _nCell\n")
	emit("						if uvs then uvs[desc[2] + 1] = parentCell end\n")
	emit("					end\n")
	emit("					childUvs[i] = parentCell\n")
	emit("				else\n")
	emit("					local p = (type(rMap) == " .. dynBytes("table") .. " and rMap[desc[2]]) or (type(rMap) == " .. dynBytes("function") .. " and rMap(desc[2])) or (rMap and rMap(desc[2])) or (((desc[2]) * regA1 + regOffset) % " .. V.regMod .. " + 1)\n")
	emit("					local cell = bank[p]\n")
	emit("					if not _isUv(cell) then\n")
	emit("						local _nCell = { [_uTag] = true }\n")
	emit("						" .. V.rawset .. "(_nCell, 1, cell)\n")
	emit("						cell = _nCell\n")
	emit("						bank[p] = cell\n")
	emit("					end\n")
	emit("					childUvs[i] = cell\n")
	emit("				end\n")
	emit("			end\n")
	emit("			" .. V.closureEpoch .. " = (" .. V.closureEpoch .. " * 109 + " .. V.closureSession .. " * 17 + #childUvs * 31 + 1013) % 65521\n")
	emit("			local _fnFamily = (" .. V.closureEpoch .. " % 8) + 1\n")
	emit("			local _fnBuildSeal = " .. tostring(closureBuildSeal) .. "\n")
	emit("			local _fnTicket = (" .. tostring((baseSalt % 997) * 31 + 101) .. " + #childUvs * 17 + " .. V.closureEpoch .. " * 13) % 65536\n")
	emit("			local _entry = { " .. V.regBc .. " = childBc, " .. V.regPool .. " = childPool, " .. V.regTicket .. " = _fnTicket, " .. V.regAuth .. " = " .. V.secretAuth .. " }\n")
	emit("			local function " .. V.invokeFn .. "(_litFam, _litSeal, ...)\n")
	if not isProduction then
		emit("				_telemetry.wrapperEntryCount = (_telemetry.wrapperEntryCount or 0) + 1\n")
	end
	emit("				if _litFam ~= _fnFamily or _litSeal ~= _fnBuildSeal then\n")
	emit("					error(\"[ZeroLua Debug] Closure invocation seal or family mismatch (family=\" .. tostring(_litFam) .. \" vs \" .. tostring(_fnFamily) .. \")\", 0)\n")
	emit("				end\n")
	emit("				_fnTicket = (_fnTicket * 41 + 1013) % 65536\n")
	emit("				_entry." .. V.regTicket .. " = _fnTicket\n")
	emit("				return outerFn(childBc, childPool, env, childUvs, _fnTicket, " .. V.invokeFn .. ", nil, ...)\n")
	emit("			end\n")
	emit("			" .. V.closureStore .. "[" .. V.invokeFn .. "] = _entry\n")
	emit("			if _fnFamily == 1 then return function(...) return " .. V.invokeFn .. "(1, " .. tostring(closureBuildSeal) .. ", ...) end\n")
	emit("			elseif _fnFamily == 2 then return function(...) return " .. V.invokeFn .. "(2, " .. tostring(closureBuildSeal) .. ", ...) end\n")
	emit("			elseif _fnFamily == 3 then return function(...) return " .. V.invokeFn .. "(3, " .. tostring(closureBuildSeal) .. ", ...) end\n")
	emit("			elseif _fnFamily == 4 then return function(...) return " .. V.invokeFn .. "(4, " .. tostring(closureBuildSeal) .. ", ...) end\n")
	emit("			elseif _fnFamily == 5 then return function(...) return " .. V.invokeFn .. "(5, " .. tostring(closureBuildSeal) .. ", ...) end\n")
	emit("			elseif _fnFamily == 6 then return function(...) return " .. V.invokeFn .. "(6, " .. tostring(closureBuildSeal) .. ", ...) end\n")
	emit("			elseif _fnFamily == 7 then return function(...) return " .. V.invokeFn .. "(7, " .. tostring(closureBuildSeal) .. ", ...) end\n")
	emit("			else return function(...) return " .. V.invokeFn .. "(8, " .. tostring(closureBuildSeal) .. ", ...) end end\n")
	emit("		end\n")
	emit("	end\n")

	local aluMapObj = (profile and profile.aluMap) or KeySchedule.deriveAluMap(profile and profile.protoKey, (profile and profile.seed) or 1337)
	local capMapObj = (profile and profile.capMap) or KeySchedule.deriveCapMap(profile and profile.protoKey, (profile and profile.seed) or 1337)

	local aluEntries = {}
	for slot = 1, 15 do
		for op, s in pairs(aluMapObj) do
			if type(op) == "string" and s == slot then
				if op == "ADD" or op == "ADD_K" then
					table.insert(aluEntries, "[" .. slot .. "] = function(b, c) if type(b) == 'number' and type(c) == 'number' then return b - (-c) else return b + c end end")
				elseif op == "SUB" then
					table.insert(aluEntries, "[" .. slot .. "] = function(b, c) return b - c end")
				elseif op == "MUL" then
					table.insert(aluEntries, "[" .. slot .. "] = function(b, c) return b * c end")
				elseif op == "DIV" then
					table.insert(aluEntries, "[" .. slot .. "] = function(b, c) return b / c end")
				elseif op == "MOD" then
					table.insert(aluEntries, "[" .. slot .. "] = function(b, c) return b % c end")
				elseif op == "POW" then
					table.insert(aluEntries, "[" .. slot .. "] = function(b, c) return b ^ c end")
				elseif op == "UNM" then
					table.insert(aluEntries, "[" .. slot .. "] = function(b, c) return -b end")
				elseif op == "NOT" then
					table.insert(aluEntries, "[" .. slot .. "] = function(b, c) return (b == nil or b == false) end")
				elseif op == "LEN" then
					table.insert(aluEntries, "[" .. slot .. "] = function(b, c) return (b ~= nil and #b) or 0 end")
				elseif op == "CONCAT" then
					table.insert(aluEntries, "[" .. slot .. "] = function(b, c) return tostring(b or '') .. tostring(c or '') end")
				end
			end
		end
	end

	local capMapEntries = {
		"[1] = " .. tostring(capMapObj["INVOKE"] or 1),
		"[2] = " .. tostring(capMapObj["CLOSURE"] or 2),
		"[3] = " .. tostring(capMapObj["RESOLVE_ENV"] or 3),
		"[4] = " .. tostring(capMapObj["VARARG"] or 4),
		"[5] = " .. tostring(capMapObj["CONSTANT"] or 5),
		"[6] = " .. tostring(capMapObj["SET_ENV"] or 6),
		"[7] = " .. tostring(capMapObj["NEW_TABLE"] or 7),
	}

	local MicroISA = require("zerolua.compiler.micro_isa")
	local microOpMap = (profile and profile.microOpcodeMap) or MicroISA.getOpcodePermutation(baseSalt)

	emit("\tlocal function " .. V.readBank .. "(bnk, rMap, uTag, r)\n")
	emit("\t\tif r == nil then return nil end\n")
	emit("\t\tlocal p = (" .. V.isType .. "(rMap, 2) and rMap[r]) or (" .. V.isType .. "(rMap, 1) and rMap(r)) or (rMap and rMap(r)) or (r + 1)\n\t\tif p == nil then return nil end\n\t\tlocal cell = bnk[p]\n\t\tif " .. V.isType .. "(cell, 2) and " .. V.rawget .. "(cell, uTag) then return cell[1] end\n\t\treturn cell\n\tend\n")
	emit("\tlocal _callArgs, _callSArgs, _retScratch, _capS, _microRetScratch, _capHigh = {}, {}, {}, {}, {}, 0\n")
	emit("\tlocal function " .. V.writeBank .. "(bnk, rMap, uTag, r, v, nIdx)\n")
	emit("\t\tif r == nil then return end\n")
	emit("\t\tlocal p = (" .. V.isType .. "(rMap, 2) and rMap[r]) or (" .. V.isType .. "(rMap, 1) and rMap(r)) or (rMap and rMap(r)) or (r + 1)\n\t\tif p == nil then return end\n\t\tlocal cell = bnk[p]\n\t\tif " .. V.isType .. "(cell, 2) and " .. V.rawget .. "(cell, uTag) then " .. V.rawset .. "(cell, 1, v) else bnk[p] = v end\n\tend\n")
	emit("	local function " .. V.capture .. "(...)\n		local n = select('#', ...)\n		return n, { ... }\n	end\n")
	emit("	local function " .. V.safeIndex .. "(t, k)\n		return t[k]\n	end\n	local function " .. V.safeNewIndex .. "(t, k, v)\n		t[k] = v\n	end\n	local function " .. V.safeCallAndCapture .. "(fn, ...)\n		return " .. V.capture .. "(fn(...))\n	end\n")
	emit("	local function " .. V.capturePcall .. "(_ok, ...)\n		if not _ok then return 0, {} end\n		local n = select('#', ...)\n		return n, { ... }\n	end\n")
	emit("\tlocal aluMap = { " .. table.concat(aluEntries, ", ") .. " }\n")
	emit("\tlocal capMap = { " .. table.concat(capMapEntries, ", ") .. " }\n\n")

	-- Hot prototypes always use the fused decision-tree form. It preserves the
	-- per-build token ordering while avoiding a fresh table and handler-closure
	-- set on every region execution.
	-- P3: the seed is used as-is. The old %3 quantisation worked around a dispatch
	-- short-circuit that is now a hard build error, so the workaround is removed.
	local decoderLayoutSeed = profile and profile.seed or 0
	local inlinePref = true
	emit("\tlocal _vmCallDepth = 0\n\n")
	local grammarFamily = (profile and profile.grammarFamily) or 1
	emit("	local " .. V.decodeRegion .. ", " .. V.verifyConsumerPermit .. "\n")
	emit("	" .. V.decodeRegion .. ", " .. V.verifyConsumerPermit .. ", " .. V.consumeSynthGrant .. " = " .. RegionDecoder.generateRuntimeFusedExecutor(isProduction, V.readBank, V.writeBank, microOpMap, decoderLayoutSeed, stateCoupling, adversaryTrace, profileBuild, leakageAudit, inlinePref, usedMicroTokens, V.attestDelta, profile and (profile.formatVersion or profile.instructionFormat), profile and profile.vNextOpMap, grammarFamily, V.canonicalProvider, V.b85Decode, V.fsBeginHook, V.fsEndHook, profile and profile.dispatchMode) .. ";\n\n")

	-- Runtime state must not be reachable by walking serialized prototype tables.
	emit("\tlocal _protoState = setmetatable({}, { __mode = \"k\" })\n")
	emit("\tlocal function " .. V.initProtoDesc .. "(bc, " .. V.rawRegions .. ")\n")
	emit("\t\tlocal meta = bc[" .. tostring(idxMeta) .. "] or {}\n")
	emit("\t\tlocal _metaSalt = meta[" .. tostring(metaSlots[1]) .. "] or 0\n")
	emit("\t\tlocal numParams = meta[" .. tostring(metaSlots[2]) .. "] or 0\n")
	emit("\t\tlocal _metaPackMode = meta[" .. tostring(metaSlots[3]) .. "] or 1\n")
	emit("\t\tlocal _metaRegPack = meta[" .. tostring(metaSlots[4]) .. "] or 257\n")
	emit("\t\tlocal _metaByteLen = meta[" .. tostring(metaSlots[5]) .. "]\n")
	emit("\t\tlocal rawByteLen = (_metaByteLen and ((_metaByteLen - " .. tostring(baseSalt) .. " * 29 + " .. V.regModLarge .. ") % " .. V.regMod .. ")) or 0\n")
	emit("\t\tlocal protoSalt = (_metaSalt - " .. tostring(baseSalt) .. " * 17 + " .. V.regModLarge .. ") % " .. V.regMod .. "\n")
	emit("\t\tlocal packMode = (_metaPackMode - " .. tostring(baseSalt) .. " * 19 + " .. V.regModLarge .. ") % " .. V.regMod .. "\n")
	emit("\t\tlocal regPack = (_metaRegPack - " .. tostring(baseSalt) .. " * 23 + " .. V.regModLarge .. ") % " .. V.regMod .. "\n")
	emit([=[
		local protoKeyMode = (packMode % 4); if protoKeyMode == 0 then protoKeyMode = 1 end
		local protoLayout = math.floor(packMode / 4) % 8
		local protoDispMode = math.floor(packMode / 32) % 8; if protoDispMode == 0 then protoDispMode = 1 end
		local regA1 = ((regPack % 31) * 2 + 1)
		local regA2 = (((regPack * 7 + protoSalt * 13 + 13) % 16) * 2)
		local regA3 = (((regPack * 11 + protoSalt * 17 + 29) % 8) * 4)
		local regOffset = (regPack * 17 + protoSalt * 19 + (protoSalt % 7) * 41 + 73) % ]=] .. V.regMod .. [=[
]=])
	emit("\t\tlocal _rMap = " .. RegisterMapper.generateRuntimeMapper("regA1", "regOffset", nil, "regA2", V.regMod) .. "\n")
	emit([=[
		local protoDCoeff = (protoSalt * 31 + 17) % 256; if protoDCoeff % 2 == 0 then protoDCoeff = protoDCoeff + 1 end
		local protoDOffset = (protoSalt * 43 + 71) % 256
]=])
	emit("\t\tlocal _vSt = ((protoSalt * 31 + packMode * 17 + regPack * 13 + 101) % " .. tostring(stateMod) .. ")\n")
	emit("\t\tlocal _opDec = " .. OperandCodec.generateRuntimeDecoder(nil, "protoSalt", "_vSt") .. "\n")
	emit("\t\tlocal protoKey = " .. V.deriveKey .. "(protoSalt, rawByteLen)\n")
	emit("\t\tlocal _pkLen = #protoKey; if _pkLen == 0 then protoKey = { 17, 31, 53, 97 }; _pkLen = 4 end\n")
	emit("\t\tlocal protoResolverDomain = (protoSalt * 31 + " .. tostring(profile.resolverDomain % 65536) .. ") % 65536\n")
	emit("\t\tlocal _resCont = function(_cReg, _outc, _stVal)\n")
	if not isProduction then
		emit("\t\t\tlocal _kSabRes = '__SABOTAGE_RESOLVER'\n")
		emit("\t\t\tif _G and _G[_kSabRes] then local _sab = _G[_kSabRes](_cReg, _outc, _stVal); if type(_sab) ~= 'table' and (type(_sab) ~= 'number' or _sab < 0) then error(" .. failClosedErr .. ", 0) end; return _sab end\n")
	end
	emit("\t\t\tif _outc == 5 then return 5, 0 end\n")
	emit("\t\t\tlocal _tId = 0\n")
	emit("\t\t\tif _outc == 6 then\n")
	emit("\t\t\t\t_tId = _cReg[5] or 0\n")
	emit("\t\t\t\tif not _tId or _tId <= 0 then return 5, 0 end\n")
	emit("\t\t\telseif _outc == 3 or _outc == 4 then\n")
	emit("\t\t\t\t_tId = _cReg[4] or 0\n")
	emit("\t\t\tend\n")
	emit("			if not _tId or _tId <= 0 then error(" .. failClosedErr .. ", 0) end\n")
	emit("			local _stComm = _cReg[6] or 0\n")
	emit("			local _cTok = (_outc * 8192 + _tId) % 65536\n")
	emit("			local _resTok = " .. OuterVM.generateTransitionSnippet("_cReg[1]", "_cTok", "_stVal", "protoResolverDomain", "_stComm") .. "\n")
	emit("			local _decTok = " .. OuterVM.generateDecodeSnippet("_resTok", "_cReg[1]", "_stVal", "protoResolverDomain", "_stComm") .. "\n")
	emit([=[
			local _decOutcome = math.floor(_decTok / 8192)
			local _decTargetId = _decTok % 8192
			if _decOutcome ~= _outc or _decTargetId ~= _tId then
]=])
	emit("				error(" .. failClosedErr .. ", 0)\n")
	emit([=[
			end
			return _decOutcome, _decTargetId, _resTok
		end
		local _ps19 = (protoSalt * 19 + 71) % 256
		local _ps37 = (protoSalt * 37 + 137) % 256
		local _ps43 = (protoSalt * 43) % 256
		local function _kByte(pos)
			local kVal = protoKey[((pos - 1) % _pkLen) + 1] or 17
			local k2 = protoKey[((pos * 3 - 1) % _pkLen) + 1] or 31
			local s0 = (kVal * 37 + _ps19 + pos * 23) % 256
			local s1 = (k2 * 53 + _ps37 + pos * 31) % 256
			local f1 = (s0 * 73 + s1 * 89 + kVal * 31 + _ps43) % 256
			local f2 = (s1 * 47 + s0 * 59 + k2 * 17 + pos * 29) % 256
			return (f1 * 53 + f2 * 67 + pos * 41) % 256
		end
		local _kWin = {}
		local _kWinTag = {}
		local _getKB = function(pos)
			local slot = (pos % 32) + 1
			if _kWinTag[slot] ~= pos then
				local b = _kByte(pos)
				_kWinTag[slot] = pos
				_kWin[slot] = b
				return b
			end
			return _kWin[slot]
		end
		local _rMapByDomain = {}
		for _dom = 1, 4 do
			local _t = {}
			for _r = 0, 63 do
				_t[_r] = _rMap(_r, _dom)
			end
			_rMapByDomain[_dom] = setmetatable(_t, { __call = function(t, r) return _rMap(r, _dom) end })
		end
		local desc = {
			protoSalt, numParams, _rMap, _vSt, _opDec, protoKey, _resCont, _getKB, nil, meta, _rMapByDomain
		}
		desc[19] = nil
		local _rawPol = bc[26]
		]=] .. V.secretAuth .. [=[[3] = ]=] .. tostring(((baseSalt or 0) * 41 + 107) % 65536) .. [=[
		desc[26] = (type(_rawPol) == "function") and _rawPol(]=] .. V.secretAuth .. [=[) or _rawPol
		]=] .. V.secretAuth .. [=[[3] = nil
		_protoState[bc] = desc
		return desc
	end
]=])

	emit("\tlocal " .. V.getRegionCache .. ", " .. V.purgeRegionCache .. "\n")
	emit("\tdo\n")
	emit("\t\tlocal " .. V.cacheStore .. " = setmetatable({}, { __mode = 'k' })\n")
	emit("\t\tlocal _sSalt = " .. tostring(v_sessSalt) .. "\n")
	emit("\t\t" .. V.getRegionCache .. " = function(bc, tok)\n")
	emit("\t\t\tif tok ~= _sSalt or type(bc) ~= 'table' then if _telemetry then _telemetry.tokMiss = (_telemetry.tokMiss or 0) + 1 end; return { items = {}, ring = {}, head = 1 } end\n\t\t\tif not bc[1] then if _telemetry then _telemetry.bc1Nil = (_telemetry.bc1Nil or 0) + 1 end; return { items = {}, ring = {}, head = 1 } end\n")
	emit("\t\t\tlocal c = " .. V.cacheStore .. "[bc]\n")
	emit("\t\t\tif not c then c = { items = {}, ring = {}, head = 1 }; " .. V.cacheStore .. "[bc] = c end\n")
	emit("\t\t\treturn c\n")
	emit("\t\tend\n")
	emit("\t\t" .. V.purgeRegionCache .. " = function()\n")
	emit("\t\t\tfor k in pairs(" .. V.cacheStore .. ") do " .. V.cacheStore .. "[k] = nil end\n")
	emit("\t\t\t_sSalt = (_sSalt * 1337 + 5381) % 65536\n\t\t\tif _telemetry then _telemetry.purgeCalls = (_telemetry.purgeCalls or 0) + 1 end\n")
	emit("\t\tend\n")
	emit("\tend\n")
	emit("	local function " .. V.rawOuterVM .. "(bc, K, env, uvs, instanceTicket, invokeFn, vargs, ...)\n")
	emit("		local s = _getThread()\n")
	emit("		if s.depth <= 0 or s.bcs[s.depth] ~= bc or s.pools[s.depth] ~= K or s.fns[s.depth] ~= invokeFn or s.tickets[s.depth] ~= instanceTicket then error(" .. failClosedErr .. ", 0) end\n")
	emit("		local " .. V.activeConsumerConst .. " = nil\n")
	emit("		local " .. V.activeConsumerReg .. " = nil\n")
	emit("		local " .. V.activeConsumerNode .. " = nil\n")
	if not isProduction then
		emit("		local rawCode = bc[" .. tostring(idxCode) .. "] or \"\"\n")
		emit("		if " .. V.isType .. "(rawCode, 3) then\n			rawCode = " .. V.b85Decode .. "(rawCode)\n			bc[" .. tostring(idxCode) .. "] = rawCode\n		end\n")
	end
	emit("		local " .. V.rawRegions .. " = bc[4]\n")
	emit("		if not " .. V.rawRegions .. " then\n			" .. V.purgeRegionCache .. "()\n			error(" .. failClosedErr .. ", 0)\n		end\n")
	if profileBuild then emit("\t\tlocal _profDescStart = os.clock()\n") end

	emit([=[
		local desc = _protoState[bc] or ]=] .. V.initProtoDesc .. [=[(bc, ]=] .. V.rawRegions .. [=[)
		local protoSalt = desc[1]
		local numParams = desc[2]
		local ]=] .. V.regMap .. [=[ = desc[3]
		local ]=] .. V.vmState .. [=[ = desc[4]
		local ]=] .. V.opDecode .. [=[ = desc[5]
		local protoKey = desc[6]
		local ]=] .. V.resolveCont .. [=[ = desc[7]
		local ]=] .. V.getKByte .. [=[ = desc[8]
		local _rMapIdx = desc[9]
		local meta = desc[10]
		local _rMapByDomain = desc[11]
		local _rMapSlots = desc[19]
		local _pkLen = (protoKey and #protoKey) or 4; if _pkLen == 0 then _pkLen = 4 end
		local _bsEff = ]=] .. tostring(baseSalt % 65536) .. [=[;
]=])
	if profileBuild then
		emit("		if _telemetry then local _p = _telemetry; _p.descriptorMs = (_p.descriptorMs or 0) + (os.clock() - _profDescStart) * 1000; _p.descriptorCalls = (_p.descriptorCalls or 0) + 1 end\n")
		emit("		local " .. V.kProf .. " = (_G and _G.__ZERO_PROF and '__ZERO_PROF') or (_G and _G.__ZERO_PROF_SINK and '__ZERO_PROF_SINK') or '_telemetry'\n")
	end

	if not isProduction then
		emit("		local " .. V.activeCode .. " = {}\n")
	end

	emit([=[
		]=] .. V.vmActive .. [=[ = ]=] .. V.vmActive .. [=[ + 1
		]=] .. V.kConsecutiveReads .. [=[ = 0
		local ]=] .. V.regLoadsConsecutive .. [=[ = 0
		local _regCache = ]=] .. V.getRegionCache .. [=[(bc, ]=] .. tostring(v_sessSalt) .. [=[)
		local _actRegs = _regCache.items
		local _aluMaskCache = {}
		local ]=] .. V.loadedRegion .. [=[ = nil
		local _rootSalt = ]=] .. tostring(rootSaltNum) .. [=[
		local ]=] .. V.lastEdgeSeal .. [=[ = ]=] .. tostring(initSealNum) .. [=[
		local ]=] .. V.lastAllowedRegionId .. [=[ = 1
		local function ]=] .. V.loadRegion .. [=[(regionId, chainToken, auth, edgeSeal)
			if auth ~= ]=] .. V.secretAuth .. [=[ then
				error("[ZeroLua Debug] Invariant Violation: Unauthorized region load without execution authority", 0)
			end
			]=] .. (isVNext and [=[
			if regionId == 1 then
				local _isInitial = (edgeSeal == ]=] .. tostring(initSealNum) .. [=[ and ]=] .. V.lastAllowedRegionId .. [=[ == 1)
				local _isBranch = (]=] .. V.lastEdgeSeal .. [=[ ~= nil and edgeSeal == ]=] .. V.lastEdgeSeal .. [=[ and ]=] .. V.lastAllowedRegionId .. [=[ == 1)
				if not (_isInitial or _isBranch) then
					error(]=] .. failClosedErr .. [=[, 0)
				end
				]=] .. V.lastEdgeSeal .. [=[ = nil
				]=] .. V.lastAllowedRegionId .. [=[ = nil
			else
				if not ]=] .. V.lastEdgeSeal .. [=[ or edgeSeal ~= ]=] .. V.lastEdgeSeal .. [=[ or not ]=] .. V.lastAllowedRegionId .. [=[ or regionId ~= ]=] .. V.lastAllowedRegionId .. [=[ then
					error(]=] .. failClosedErr .. [=[, 0)
				end
				]=] .. V.lastEdgeSeal .. [=[ = nil
				]=] .. V.lastAllowedRegionId .. [=[ = nil
			end
			]=] or "") .. [=[
			if edgeSeal ~= nil and edgeSeal == 0 and regionId > 1 then
				error(]=] .. failClosedErr .. [=[, 0)
			end
			]=] .. (not isProduction and "_telemetry.regionAccesses = (_telemetry.regionAccesses or 0) + 1\n			" or "") .. [=[
			local _sTh = _getThread()
			if _sTh.depth <= 0 and regionId ~= 1 then
				if type(_rMapIdx) == "table" then
					for _k in pairs(_rMapIdx) do _rMapIdx[_k] = nil end
				end
				]=] .. V.purgeRegionCache .. [=[()
				error(]=] .. failClosedErr .. [=[, 0)
			end
			if ]=] .. V.regLoadsConsecutive .. [=[ > 10 then
				if type(_rMapIdx) == "table" then
					for _k in pairs(_rMapIdx) do _rMapIdx[_k] = nil end
				end
				]=] .. V.purgeRegionCache .. [=[()
				error(]=] .. failClosedErr .. [=[, 0)
			end
			local _cached = _actRegs[regionId]
			if _cached and _cached[18] == chainToken then
				]=] .. (not isProduction and "_telemetry.regionHits = (_telemetry.regionHits or 0) + 1\n" or "") .. [=[
				]=] .. V.activeFrameTicket .. [=[ = _sTh.tickets[_sTh.depth] or ]=] .. V.activeFrameTicket .. [=[;
				]=] .. V.activeFrameExpectedRegion .. [=[ = regionId;
				return _cached
			end
			]=] .. V.activeFrameTicket .. [=[ = _sTh.tickets[_sTh.depth] or ]=] .. V.activeFrameTicket .. [=[;
			]=] .. V.activeFrameExpectedRegion .. [=[ = regionId;
			]=] .. V.secretAuth .. [=[[1] = (]=] .. tostring(baseSalt) .. [=[ * 37 + protoSalt * 1013 + 57) % 2147483647
			local rPack, rGuardWord = ]=] .. V.rawRegions .. [=[(]=] .. V.secretAuth .. [=[, ]=] .. V.activeFrameTicket .. [=[, regionId)
			]=] .. V.secretAuth .. [=[[1] = nil
			if not rPack or type(rPack) ~= type(math) then
				]=] .. V.purgeRegionCache .. [=[()
				error(]=] .. failClosedErr .. [=[, 0)
			end
			if _cached then
				]=] .. (not isProduction and "_telemetry.regionMissContext = (_telemetry.regionMissContext or 0) + 1\n					_telemetry.lastA = _cached[18]\n					_telemetry.lastB = chainToken\n				" or "") .. [=[
			else
				]=] .. (not isProduction and "_telemetry.regionMissAbsent = (_telemetry.regionMissAbsent or 0) + 1\n					_telemetry.bcs = _telemetry.bcs or {}; _telemetry.bcs[tostring(bc)] = (_telemetry.bcs[tostring(bc)] or 0) + 1\n			" or "") .. [=[
			end
	]=])

		if not isProduction then
			emit([=[
			_telemetry.regionRebuilds = (_telemetry.regionRebuilds or 0) + 1
			if ]=] .. V.loadedRegion .. [=[ then
				for _p = ]=] .. V.loadedRegion .. [=[[2], ]=] .. V.loadedRegion .. [=[[3] - 1 do
					]=] .. V.activeCode .. [=[[_p] = nil
				end
			end

			local _rMapSlots = desc[19]
			local rSlots = (_rMapSlots and _rMapSlots[regionId])
			if not rSlots then
				local _st = (]=] .. tostring(baseSalt) .. [=[ * 31 + (regionId or 0) * 1013) % 2147483646 + 1
				rSlots = {1,2,3,4,5,6,7,8,9,10,11,12,13}
				for _i = 13, 2, -1 do _st = (_st * 16807) % 2147483647; local _j = (_st % _i) + 1; rSlots[_i], rSlots[_j] = rSlots[_j], rSlots[_i] end
			end

			local _encBytesCache = desc[18]
			if not _encBytesCache then
				_encBytesCache = setmetatable({}, {__mode="v"})
				desc[18] = _encBytesCache
			end
			local encBytes = _encBytesCache[rPack]
			if not encBytes then
				encBytes = ]=] .. V.b85Decode .. [=[(rPack[rSlots[2]])
				_encBytesCache[rPack] = encBytes
			end
			local _comm = rPack[rSlots[11]] or 0
			local _maskDip = (_comm * ]=] .. tostring(dynCoeffs.dipComm) .. [=[ + ]=] .. tostring(baseSalt) .. [=[ * ]=] .. tostring(dynCoeffs.dipSalt) .. [=[) % 65536
			local startDip = ((rPack[rSlots[5]] or 0) - _maskDip + 655360) % 65536
			local _maskEnd = (_comm * ]=] .. tostring(dynCoeffs.endComm) .. [=[ + ]=] .. tostring(baseSalt) .. [=[ * ]=] .. tostring(dynCoeffs.endSalt) .. [=[) % 65536
			local endDip = ((rPack[rSlots[6]] or 0) - _maskEnd + 655360) % 65536
			local rolling = (]=] .. tostring(baseSalt) .. [=[ * ]=] .. tostring(dynCoeffs.rollBase) .. [=[ + regionId * ]=] .. tostring(dynCoeffs.rollReg) .. [=[) % 256
			local encLen = (encBytes and #encBytes) or 0
			]=] .. (not isProduction and "_telemetry.decodedBytes = (_telemetry.decodedBytes or 0) + encLen\n			" or "") .. [=[
			for bPos = 1, encLen do
				local enc = encBytes[bPos]
				local b = (enc - rolling * ]=] .. tostring(dynCoeffs.encRoll) .. [=[ - ]=] .. tostring(baseSalt) .. [=[ * ]=] .. tostring(dynCoeffs.encSalt) .. [=[ - bPos * ]=] .. tostring(dynCoeffs.encPos) .. [=[) % 256
				rolling = (rolling * ]=] .. tostring(dynCoeffs.updRoll) .. [=[ + enc * ]=] .. tostring(dynCoeffs.updEnc) .. [=[ + b * ]=] .. tostring(dynCoeffs.updDec) .. [=[ + bPos * ]=] .. tostring(dynCoeffs.updPos) .. [=[) % 256
				]=] .. V.activeCode .. [=[[startDip + bPos - 1] = b
			end
	]=])
		end

		emit([=[
			local _rMapSlots = desc[19]
			local rSlots = (_rMapSlots and _rMapSlots[regionId])
			if not rSlots then
				local _st = (]=] .. tostring(baseSalt) .. [=[ * 31 + (regionId or 0) * 1013) % 2147483646 + 1
				rSlots = {1,2,3,4,5,6,7,8,9,10,11,12,13}
				for _i = 13, 2, -1 do _st = (_st * 16807) % 2147483647; local _j = (_st % _i) + 1; rSlots[_i], rSlots[_j] = rSlots[_j], rSlots[_i] end
			end
			local _comm = rPack[rSlots[11]] or 0
			local _maskDip = (_comm * ]=] .. tostring(dynCoeffs.dipComm) .. [=[ + ]=] .. tostring(baseSalt) .. [=[ * ]=] .. tostring(dynCoeffs.dipSalt) .. [=[) % 65536
			local startDip = ((rPack[rSlots[5]] or 0) - _maskDip + 655360) % 65536
			local _maskEnd = (_comm * ]=] .. tostring(dynCoeffs.endComm) .. [=[ + ]=] .. tostring(baseSalt) .. [=[ * ]=] .. tostring(dynCoeffs.endSalt) .. [=[) % 65536
			local endDip = ((rPack[rSlots[6]] or 0) - _maskEnd + 655360) % 65536
			local _pk0 = protoKey[1] or 17
			local _pk1 = protoKey[2] or 31
			local _pk2 = protoKey[3] or 53
			local _pk3 = protoKey[4] or 97
			if regionId == 1 then
				chainToken = chainToken or ((regionId * 1337 + ]=] .. tostring(baseSalt) .. [=[ * 31 + _pk0 * 53 + _pk1 * 17 + 101) % 65536)
			elseif not chainToken then
				if type(_rMapIdx) == "table" then
					for _k in pairs(_rMapIdx) do _rMapIdx[_k] = nil end
				end
				]=] .. V.purgeRegionCache .. [=[()
				error(]=] .. failClosedErr .. [=[, 0)
			end
			local _ctxMask = (]=] .. tostring(baseSalt) .. [=[ * 37 + regionId * 59 + _pk0 * 73 + _pk1 * 29 + _pk2 * 101 + _pk3 * 13 + (chainToken % 1000) * 41 + 104729) % 9000000 + 1000000
			local _rawCtx = rPack[rSlots[8]] or 1101300
			local _regCtx = (_rawCtx - _ctxMask + 10000000) % 10000000
			local _regDom = math.floor(_regCtx / 1000000) % 10
			if _regDom < 1 or _regDom > 4 then
				_regDom = ((_regDom - 1) % 4) + 1
			end
			local _codMode = math.floor(_regCtx / 100000) % 10
			if _codMode < 1 or _codMode > 4 then
				_codMode = ((_codMode - 1) % 4) + 1
			end
			local _cKey = math.floor(_regCtx / 100) % 1000
			local _rState = _regCtx % 100
			local _rMap = (_rMapByDomain and _rMapByDomain[_regDom]) or setmetatable({}, { __call = function(t, r) return ]=] .. V.regMap .. [=[(r, _regDom) end })
			local _opDec = nil

			local encNodes = rPack[rSlots[3]]
			local _encNodesCache = desc[17]
			if not _encNodesCache then
				_encNodesCache = setmetatable({}, {__mode="v"})
				desc[17] = _encNodesCache
			end
			local cachedNodes = _encNodesCache[rPack]
			if not cachedNodes then
				if encNodes and ]=] .. V.isType .. [=[(encNodes, 3) then
					cachedNodes = ]=] .. V.b85Decode .. [=[(encNodes)
				else
					cachedNodes = encNodes
				end
				_encNodesCache[rPack] = cachedNodes
			end
			encNodes = cachedNodes

			local _aluMask = rPack[rSlots[9]] or 65535
			local _aluCache = desc[16]
			if not _aluCache then
				_aluCache = {}
				desc[16] = _aluCache
			end
			local _localAlu = _aluCache[_aluMask]
			if not _localAlu then
				_localAlu = {}
				for _s = 1, 15 do
					if (_aluMask % (2^_s)) >= (2^(_s - 1)) then
						_localAlu[_s] = aluMap[_s]
					end
				end
				_aluCache[_aluMask] = _localAlu
			end

			local _stComm = rPack[rSlots[11]] or 0
			local _maskNext = (_stComm * ]=] .. tostring(dynCoeffs.nextComm) .. [=[ + ]=] .. tostring(baseSalt) .. [=[ * ]=] .. tostring(dynCoeffs.nextSalt) .. [=[ + regionId * ]=] .. tostring(dynCoeffs.nextReg) .. [=[) % 65536
			local _unmaskedNext = ((rPack[rSlots[10]] or 0) - _maskNext + 655360) % 65536
			local _maskJump = (_stComm * ]=] .. tostring(dynCoeffs.jumpComm) .. [=[ + ]=] .. tostring(baseSalt) .. [=[ * ]=] .. tostring(dynCoeffs.jumpSalt) .. [=[ + regionId * ]=] .. tostring(dynCoeffs.jumpReg) .. [=[) % 65536
			local _unmaskedJump = ((rPack[rSlots[7]] or 0) - _maskJump + 655360) % 65536

			local _builtRegion = {
				regionId,
				startDip,
				endDip,
				_unmaskedJump,
				_unmaskedNext,
				_stComm,
				encNodes,
				_rMap,
				_localAlu,
				_regDom,
				_codMode,
				_cKey,
				_rState,
				nil,
				_regCtx,
				_aluMask,
				rPack[rSlots[13]],
				chainToken
			}
			-- P8: carry the load-bearing guard word from the raw region record into the runtime
			-- record, so the constant decoder can require it (removing the guard kills resolution).
			_builtRegion[28] = rGuardWord
			local _bindVal = ]=] .. V.execBindFn .. [=[(_builtRegion)
			if _bindVal then ]=] .. V.execBindRegistry .. [=[[regionId] = _bindVal end
			local _protoPolicies = desc and desc[26]
			if _protoPolicies then
				_builtRegion[26] = _protoPolicies[regionId]
			end
			if ]=] .. tostring(cacheCapacity) .. [=[ > 0 then
				local wasActive = (_actRegs[regionId] ~= nil)
				_actRegs[regionId] = _builtRegion
				if not wasActive then
					if #_regCache.ring >= ]=] .. tostring(cacheCapacity) .. [=[ then
						local _old = _regCache.ring[_regCache.head]
						if _old then 
							_actRegs[_old] = nil 
							]=] .. (not isProduction and "_telemetry.cacheEvictions = (_telemetry.cacheEvictions or 0) + 1\n" or "") .. [=[
						end
						_regCache.ring[_regCache.head] = regionId
						_regCache.head = (_regCache.head % ]=] .. tostring(cacheCapacity) .. [=[) + 1
					else
						table.insert(_regCache.ring, regionId)
					end
				end
			end

			return _builtRegion
		end
]=])

	emit([=[
		local ]=] .. V.Bank .. [=[ = {}
		local _frameScratch = {}
		local ]=] .. V.currentLease .. [=[ = {
			]=] .. V.leaseRid .. [=[ = 0,
			]=] .. V.leaseSite .. [=[ = 0,
			]=] .. V.leaseBudget .. [=[ = 0,
			]=] .. V.leaseActive .. [=[ = false,
			]=] .. V.leaseEpoch .. [=[ = 0,
		}
		local function ]=] .. V.beginInstructionLease .. [=[(regId, siteOffset, budget, auth, consumerPermit)
			if auth ~= ]=] .. V.secretAuth .. [=[ then
				error("[ZeroLua:L01]", 0)
			end
			if consumerPermit == nil then error("[ZeroLua:P01]", 0) end
			]=] .. V.currentLease .. [=[.]=] .. V.leasePermit .. [=[ = consumerPermit
			]=] .. V.currentLease .. [=[.]=] .. V.leaseRid .. [=[ = regId
			]=] .. V.currentLease .. [=[.]=] .. V.leaseSite .. [=[ = siteOffset
			]=] .. V.currentLease .. [=[.]=] .. V.leaseBudget .. [=[ = budget or 1
			]=] .. V.currentLease .. [=[.]=] .. V.leaseActive .. [=[ = true
			]=] .. V.currentLease .. [=[.]=] .. V.leaseEpoch .. [=[ = ]=] .. V.currentLease .. [=[.]=] .. V.leaseEpoch .. [=[ + 1
		end
		local function ]=] .. V.endInstructionLease .. [=[()
			]=] .. V.currentLease .. [=[.]=] .. V.leaseActive .. [=[ = false
			]=] .. V.currentLease .. [=[.]=] .. V.leaseBudget .. [=[ = 0
			]=] .. V.currentLease .. [=[.]=] .. V.leasePermit .. [=[ = nil
		end
		uvs = (type(uvs) == "table" and uvs) or {}
		local ]=] .. V.inArgCount .. [=[ = select("#", ...)
		local ]=] .. V.va .. [=[ = (type(vargs) == "table" and vargs) or nil
		if not ]=] .. V.va .. [=[ then
			local _vaCount = math.max(0, ]=] .. V.inArgCount .. [=[ - numParams)
			if _vaCount == 0 then
				]=] .. V.va .. [=[ = ]=] .. V.emptyVa .. [=[
			else
				]=] .. V.va .. [=[ = { n = _vaCount }
				for _vi = 1, _vaCount do
					]=] .. V.va .. [=[[_vi] = select(numParams + _vi, ...)
				end
			end
		end
		local _rootSaltNum = ]=] .. tostring(rootSaltNum) .. [=[
		local _initSealNum = ]=] .. tostring(initSealNum) .. [=[
		local _initTransToken = ((1 * 1337 + ]=] .. tostring(baseSalt) .. [=[ * 31 + (protoKey[1] or 17) * 53 + (protoKey[2] or 31) * 17 + 101) % 65536)
		]=] .. V.lastEdgeSeal .. [=[ = ]=] .. tostring(initSealNum) .. [=[
		]=] .. V.lastAllowedRegionId .. [=[ = 1
		local _initRegion = ]=] .. V.loadRegion .. [=[(1, _initTransToken, ]=] .. V.secretAuth .. [=[, ]=] .. tostring(initSealNum) .. [=[)
		local _initRMap = (_initRegion and _initRegion[8]) or function(r) return ]=] .. V.regMap .. [=[(r, 1) end
		for _i = 1, numParams do
			local _phy = _initRMap(_i - 1)
			local _val = nil
			if _i <= ]=] .. V.inArgCount .. [=[ then _val = select(_i, ...) end
			]=] .. V.Bank .. [=[[_phy] = _val
		end

		local ]=] .. V.isRet .. [=[ = false
		local ]=] .. V.retCount .. [=[ = 0
		local ]=] .. V.ret1 .. [=[, ]=] .. V.ret2 .. [=[, ]=] .. V.ret3 .. [=[
		local ]=] .. V.retTbl .. [=[ = nil
		local ]=] .. V.retCountN .. [=[ = 0
]=])

	emit([=[
		local function ]=] .. V.recvRet .. [=[(...)
			local _n = select("#", ...)
			if _n == 0 then
				]=] .. V.retCount .. [=[ = 0
			elseif _n == 1 then
				]=] .. V.ret1 .. [=[ = ...
				]=] .. V.retCount .. [=[ = 1
			elseif _n == 2 then
				local _r1, _r2 = ...
				]=] .. V.ret1 .. [=[ = _r1; ]=] .. V.ret2 .. [=[ = _r2; ]=] .. V.retCount .. [=[ = 2
			elseif _n == 3 then
				local _r1, _r2, _r3 = ...
				]=] .. V.ret1 .. [=[ = _r1; ]=] .. V.ret2 .. [=[ = _r2; ]=] .. V.ret3 .. [=[ = _r3; ]=] .. V.retCount .. [=[ = 3
			else
				]=] .. V.retTbl .. [=[ = { ... }
				]=] .. V.retCount .. [=[ = -1
				]=] .. V.retCountN .. [=[ = _n
			end
		end
]=])

	emit([=[
		local function ]=] .. V.recvPcall .. [=[(_ok, ...)
			if not _ok then
				]=] .. V.retCount .. [=[ = 0
				return
			end
			local _n = select("#", ...)
			if _n == 0 then
				]=] .. V.retCount .. [=[ = 0
			elseif _n == 1 then
				]=] .. V.ret1 .. [=[ = ...
				]=] .. V.retCount .. [=[ = 1
			elseif _n == 2 then
				local _r1, _r2 = ...
				]=] .. V.ret1 .. [=[ = _r1; ]=] .. V.ret2 .. [=[ = _r2; ]=] .. V.retCount .. [=[ = 2
			elseif _n == 3 then
				local _r1, _r2, _r3 = ...
				]=] .. V.ret1 .. [=[ = _r1; ]=] .. V.ret2 .. [=[ = _r2; ]=] .. V.ret3 .. [=[ = _r3; ]=] .. V.retCount .. [=[ = 3
			else
				]=] .. V.retTbl .. [=[ = { ... }
				]=] .. V.retCount .. [=[ = -1
				]=] .. V.retCountN .. [=[ = _n
			end
		end
]=])

	local cacheEvictionSnippet
	if cacheCapacity > 0 then
		local profEvictionSnippet = profileBuild and [=[
						if _telemetry then
							_G[]=] .. V.kProf .. [=[].cacheEvictions = (_G[]=] .. V.kProf .. [=[].cacheEvictions or 0) + 1
						end
		]=] or ""

		local profScanRecordSnippet = profileBuild and [=[
				if _G and _G[]=] .. V.kProf .. [=[] then
					_G[]=] .. V.kProf .. [=[].cacheScans = (_G[]=] .. V.kProf .. [=[].cacheScans or 0) + _scans
					_G[]=] .. V.kProf .. [=[].cacheInsertions = (_G[]=] .. V.kProf .. [=[].cacheInsertions or 0) + 1
					if _scans > (_G[]=] .. V.kProf .. [=[].cacheMaxScans or 0) then
						_G[]=] .. V.kProf .. [=[].cacheMaxScans = _scans
					end
				end
		]=] or ""

		cacheEvictionSnippet = [=[
				local _slotFound = nil
				local _scans = 0
				for _step = 1, 4 do
					_scans = _scans + 1
					local _cand = _dynKRing[_dynKHead]
					if _cand == nil then
						_slotFound = _dynKHead
						_dynKHead = (_dynKHead % ]=] .. cacheCapacity .. [=[) + 1
						break
					elseif _dynKRef[_cand] and _step < 4 then
						_dynKRef[_cand] = nil
						_dynKHead = (_dynKHead % ]=] .. cacheCapacity .. [=[) + 1
					else
						_dynK[_cand] = nil
						_dynKRef[_cand] = nil
]=] .. profEvictionSnippet .. [=[
						_slotFound = _dynKHead
						_dynKHead = (_dynKHead % ]=] .. cacheCapacity .. [=[) + 1
						break
					end
				end
				if not _slotFound then
					local _cand = _dynKRing[_dynKHead]
					if _cand ~= nil then
						_dynK[_cand] = nil
						_dynKRef[_cand] = nil
]=] .. profEvictionSnippet .. [=[
					end
					_slotFound = _dynKHead
					_dynKHead = (_dynKHead % ]=] .. cacheCapacity .. [=[) + 1
				end
]=] .. profScanRecordSnippet .. [=[
				_dynKRing[_slotFound] = idx
				_dynK[idx] = res
				_dynKRef[idx] = true
				desc[14] = _dynKHead
		]=]
	else
		cacheEvictionSnippet = ""
	end

	local profAccessSnippet = profileBuild and [=[
			if _G and _G[]=] .. V.kProf .. [=[] then
				_G[]=] .. V.kProf .. [=[].constantAccesses = (_G[]=] .. V.kProf .. [=[].constantAccesses or 0) + 1
			end
	]=] or ""

	local profHitSnippet = profileBuild and [=[
				if _G and _G[]=] .. V.kProf .. [=[] then
					_G[]=] .. V.kProf .. [=[].constantCacheHits = (_G[]=] .. V.kProf .. [=[].constantCacheHits or 0) + 1
				end
	]=] or ""

	local profActualDecodeSnippet = profileBuild and [=[
				if _G and _G[]=] .. V.kProf .. [=[] then
					_G[]=] .. V.kProf .. [=[].actualConstantDecodes = (_G[]=] .. V.kProf .. [=[].actualConstantDecodes or 0) + 1
				end
	]=] or ""

	emit([=[
		local _dynK = desc[12]
		local _dynKRing = desc[13]
		local _dynKHead = desc[14] or 1
		local _dynKRef = desc[15]
		if not _dynK then
			_dynK = {}
			_dynKRing = {}
			_dynKRef = {}
			desc[12] = _dynK
			desc[13] = _dynKRing
			desc[14] = _dynKHead
			desc[15] = _dynKRef
		end
		local function ]=] .. V.getK .. [=[(idx, reqNonce, reqRegId, reqNodeIdx, auth, reqKind)
			if auth ~= nil then
				if auth ~= ]=] .. V.secretAuth .. [=[ then
					error("[ZeroLua Debug] Invariant Violation: Unauthorized constant access without execution authority", 0)
				end
			]=] .. (isVNext and [=[
			else
				error("[ZeroLua Debug] Invariant Violation: Unauthorized constant access without execution authority", 0)
			]=] or "") .. [=[
			end
			]=] .. V.kConsecutiveReads .. [=[ = ]=] .. V.kConsecutiveReads .. [=[ + 1
			if ]=] .. V.vmActive .. [=[ <= 0 or ]=] .. V.kConsecutiveReads .. [=[ > 100 then
				if type(_dynK) == "table" then
					for _k in pairs(_dynK) do _dynK[_k] = nil end
				end
				error(]=] .. failClosedErr .. [=[, 0)
			end
			if reqNonce == nil or reqRegId == nil or reqNodeIdx == nil then
				error(]=] .. failClosedErr .. [=[, 0)
			else
				local _activeReg = ]=] .. V.loadedRegion .. [=[
				if not _activeReg or not _activeReg[25] or _activeReg[25] == 0 then
					error(]=] .. failClosedErr .. [=[, 0)
				end
				if (]=] .. V.stepRegionDepth .. [=[ <= 0 and (s == nil or s.depth <= 0)) or ]=] .. V.activeConsumerConst .. [=[ == nil or idx ~= ]=] .. V.activeConsumerConst .. [=[ or reqRegId ~= ]=] .. V.activeConsumerReg .. [=[ or reqNodeIdx ~= ]=] .. V.activeConsumerNode .. [=[ then
					error(]=] .. failClosedErr .. [=[, 0)
				end
				]=] .. V.activeConsumerConst .. [=[ = nil
				]=] .. V.activeConsumerReg .. [=[ = nil
				]=] .. V.activeConsumerNode .. [=[ = nil
				if reqRegId ~= _activeReg[1] or reqNodeIdx ~= _activeReg[25] then
					error(]=] .. failClosedErr .. [=[, 0)
				end
				local _curKey = (]=] .. V.loadedRegion .. [=[ and ]=] .. V.loadedRegion .. [=[[12]) or 13
				local _expNonce = (reqRegId * 1013 + reqNodeIdx * 31 + idx * 997 + _curKey * 17 + 5381) % 65536
				if reqNonce ~= _expNonce then
					if type(_dynK) == "table" then
						for _k in pairs(_dynK) do _dynK[_k] = nil end
					end
					error(]=] .. failClosedErr .. [=[, 0)
				end
				-- P4 Â§5.3#1: the body slot of the consumer site is resolved inline at each
				-- synthesis call (see below), because the emitted fragments are assembled
				-- separately and a local declared here would not survive that boundary.
				]=] .. (isConstantSiteBinding and [=[
				local _regPolicy = _activeReg[26]
				if not _regPolicy then
					error("[ZeroLua Security] Missing site policy for active region", 0)
				end
				-- P8: the region guard is load-bearing. It publishes the record word at slot 28; if the
				-- guard was removed (or its value recomputed wrongly) every constant resolution fails
				-- closed here instead of silently working.
				local _gr = _activeReg[28]
				if type(_gr) ~= "number" or (_gr % 7) ~= 3 then
					error("[ZeroLua:P11]", 0)
				end
				local _siteRule = _regPolicy[reqNodeIdx]
				if not _siteRule then
					error("[ZeroLua Security] Invalid instruction site boundary for constant resolution", 0)
				end
				local _ruleKind = _siteRule[1]
				local _rulePoolIdx = _siteRule[2]
				-- P4 Â§5.3#1: the consumer site states which opaque body of the pool entry it may
				-- open; the entry itself does not publish the site <-> body mapping.

				if reqKind ~= nil and _ruleKind ~= reqKind then
					error("[ZeroLua Security] Access kind mismatch for instruction site", 0)
				end
				if idx ~= _rulePoolIdx then
					error("[ZeroLua Security] Constant pool index not permitted for instruction site", 0)
				end
				]=] or "") .. [=[
				]=] .. (isInstructionLeaseBinding and [=[
				if not ]=] .. V.currentLease .. [=[ or not ]=] .. V.currentLease .. [=[.]=] .. V.leaseActive .. [=[ then
					error("[ZeroLua Security] Instruction lease is not active", 0)
				end
				if ]=] .. V.currentLease .. [=[.]=] .. V.leaseRid .. [=[ ~= reqRegId or ]=] .. V.currentLease .. [=[.]=] .. V.leaseSite .. [=[ ~= reqNodeIdx then
					error("[ZeroLua Security] Instruction lease site mismatch", 0)
				end
				if not ]=] .. V.verifyConsumerPermit .. [=[ or not ]=] .. V.verifyConsumerPermit .. [=[(]=] .. V.currentLease .. [=[.]=] .. V.leasePermit .. [=[, K, reqRegId, reqNodeIdx, idx, reqKind) then
					error("[ZeroLua:P02]", 0)
				end
				if ]=] .. V.currentLease .. [=[.]=] .. V.leaseBudget .. [=[ <= 0 then
					error("[ZeroLua Security] Instruction lease budget exhausted", 0)
				end
				]=] .. V.currentLease .. [=[.]=] .. V.leaseBudget .. [=[ = ]=] .. V.currentLease .. [=[.]=] .. V.leaseBudget .. [=[ - 1
				if ]=] .. V.currentLease .. [=[.]=] .. V.leaseBudget .. [=[ <= 0 then
					]=] .. V.currentLease .. [=[.]=] .. V.leaseActive .. [=[ = false
				end
				]=] or "") .. [=[
			end
			local _kPool = K
			if not _kPool then return end
	]=])
	if profileBuild then
		emit(profAccessSnippet)
	end
	if cacheCapacity > 0 then
		emit([=[
			local _hit = _dynK[idx]
			if _hit ~= nil then
				_dynKRef[idx] = true
		]=])
		if profileBuild then
			emit(profHitSnippet)
		end
		if isInstructionLeaseBinding and isVNext then
			emit([=[
				if not ]=] .. V.consumeSynthGrant .. [=[(K, reqRegId, reqNodeIdx, idx, reqKind) then error("[ZeroLua:P05]", 0) end
			]=])
		end
		emit([=[
				return _hit
			end
		]=])
	end
	emit([=[
			local entry = _kPool[idx]
			if entry == nil then return end
			local res = entry
			if ]=] .. V.isType .. [=[(entry, 2) and #entry == 2 and entry[1] and entry[1] <= 0 then
				local _off = -entry[1]
				local _len = entry[2] or 0
				if _len == 0 then return "" end
				local _slice = {}
				for _j = 1, _len do
					_slice[_j] = ]=] .. V.rawKBlob .. [=[[_off + _j - 1] or 0
				end
				res = ]=] .. V.synthStr .. [=[(_slice, idx, protoSalt, K, reqRegId, reqNodeIdx, reqKind, ((]=] .. V.loadedRegion .. [=[ and ]=] .. V.loadedRegion .. [=[[26] and ]=] .. V.loadedRegion .. [=[[26][reqNodeIdx]) and ]=] .. V.loadedRegion .. [=[[26][reqNodeIdx][5]) or nil)
			elseif ]=] .. V.isType .. [=[(entry, 2) and entry[1] == true then
				res = _synthesizeConstant(entry, idx, protoKey, ]=] .. tostring(baseSalt) .. [=[, (]=] .. V.loadedRegion .. [=[ and ]=] .. V.loadedRegion .. [=[[1]) or 0, protoSalt, desc, K, reqRegId, reqNodeIdx, idx, reqKind, ((]=] .. V.loadedRegion .. [=[ and ]=] .. V.loadedRegion .. [=[[26] and ]=] .. V.loadedRegion .. [=[[26][reqNodeIdx]) and ]=] .. V.loadedRegion .. [=[[26][reqNodeIdx][5]) or nil, ]=] .. V.execBindFn .. [=[(]=] .. V.loadedRegion .. [=[))
			elseif ]=] .. V.isType .. [=[(entry, 2) and (#entry > 0 and ]=] .. V.isType .. [=[(entry[1], 4) and not ]=] .. V.isType .. [=[(entry[2], 2) and not ]=] .. V.isType .. [=[(entry[3], 3)) then
				res = ]=] .. V.synthStr .. [=[(entry, idx, protoSalt, K, reqRegId, reqNodeIdx, reqKind, ((]=] .. V.loadedRegion .. [=[ and ]=] .. V.loadedRegion .. [=[[26] and ]=] .. V.loadedRegion .. [=[[26][reqNodeIdx]) and ]=] .. V.loadedRegion .. [=[[26][reqNodeIdx][5]) or nil)
			elseif ]=] .. V.isType .. [=[(entry, 2) and ]=] .. V.isType .. [=[(entry[1], 3) and not ]=] .. V.isType .. [=[(entry[2], 2) and not ]=] .. V.isType .. [=[(entry[3], 4) then
				local _parts = {}
				local _bsEff = (]=] .. tostring(baseSalt) .. [=[ * 31 + ]=] .. opaqueSeedExpr(topProtoSalt, 131072) .. [=[ * 17 + (idx * 11) + (]=] .. V.attestDelta .. [=[ * 31337)) % 65536;
				local _cipherEngine = (((idx * 13 + protoSalt * 17) % 4) + 1)
				for _fi, _frag in ipairs(entry) do
					local _fdec = {}
					local _fBytes = ]=] .. V.b85Decode .. [=[(_frag)
					local _prev = (idx * 37 + _fi * 41 + protoSalt * 7 + (idx * idx * 3) % 256) % 256
					for _j = 1, #_fBytes do
						local _b = _fBytes[_j]
						local _dec = _b
						if _cipherEngine == 1 then
							local _kVal = protoKey[((idx * 7 + _fi * 11 + _j * 13 + _prev) % _pkLen) + 1] or 42
							local _sVal = (_bsEff * 19 + idx * 31 + _fi * 47 + _j * 23 + _kVal * 17 + _prev * 13) % 256
							_dec = (_b - _sVal + 256) % 256
							_prev = (_prev * 31 + _b * 17 + _dec * 7) % 256
						elseif _cipherEngine == 2 then
							local _kVal = protoKey[((idx * 17 + _fi * 19 + _j * 23 + _prev) % _pkLen) + 1] or 53
							local _poly = (((_j * 17 + idx * 23 + _fi * 43 + _prev * 7 + (_bsEff % 256)) % 256) * _j + _kVal * 13 + 59) % 256
							_dec = (_b - _poly + 256) % 256
							_prev = (_prev * 41 + _b * 23 + _dec * 11 + 17) % 256
						elseif _cipherEngine == 3 then
							local _kVal = protoKey[((idx * 31 + _fi * 19 + _j * 29 + _prev) % _pkLen) + 1] or 79
							local _sVal = (_bsEff * 29 + idx * 43 + _fi * 53 + _j * 37 + _kVal * 19 + _prev * 11 + 43) % 256
							_dec = (_b - _sVal + 256) % 256
							_prev = (_prev * 47 + _b * 29 + _dec * 13 + 31) % 256
						else
							local _kVal = protoKey[((idx * 13 + _fi * 29 + _j * 17 + _prev) % _pkLen) + 1] or 97
							local _add = (_bsEff * 11 + idx * 19 + _fi * 23 + _j * 31 + _kVal * 7 + _prev * 5) % 256
							_dec = (((_b - _add + 256) % 256) * 43) % 256
							_prev = (_prev * 53 + _b * 29 + _dec * 13 + 37) % 256
						end
						_fdec[_j] = ]=])
	emit(V.sChar .. "(_dec)\n					end\n					_parts[_fi] = " .. V.tConcat .. "(_fdec)\n				end\n				res = " .. V.tConcat .. "(_parts)\n")
	emit("			elseif " .. V.isType .. "(entry, 3) then\n" ..
	"				local _fBytes = " .. V.b85Decode .. "(entry)\n" ..
	"				res = " .. V.synthStr .. "(_fBytes, idx, protoSalt, K, reqRegId, reqNodeIdx, reqKind, ((\" .. V.loadedRegion .. \" and \" .. V.loadedRegion .. \"[26] and \" .. V.loadedRegion .. \"[26][reqNodeIdx]) and \" .. V.loadedRegion .. \"[26][reqNodeIdx][5]) or nil)\n" ..
	"			elseif " .. V.isType .. "(entry, 1) then\n" ..
	"				if reqKind == 4 then\n" ..
	"					res = " .. V.materializeChild .. "(entry, " .. V.secretAuth .. ", K, reqRegId, reqNodeIdx, idx, reqKind)\n" ..
	"				else\n" ..
	"					error(\"[ZeroLua Security] Direct descriptor access invalid kind\", 0)\n" ..
	"				end\n" ..
	"			end\n")
	emit("\t\t\tif " .. V.isType .. "(res, 4) and " .. V.encGlobals .. "[res] ~= nil then\n")
	emit("\t\t\t\tres = " .. V.getStdName .. "(res)\n")
	emit("\t\t\tend\n")
	emit("\t\t\tif res ~= nil then\n")
	if profileBuild then
		emit(profActualDecodeSnippet)
	end
	emit(cacheEvictionSnippet)
	emit([=[
			end
			return res
		end
	]=])


	emit("		local function " .. V.hostBridge .. "(cap, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11)\n")
	emit("			if _telemetry then local _zp = _telemetry; local _kHBC = " .. dynBytes("hostBridgeCalls") .. "; local _kCaps = " .. dynBytes("caps") .. "; _zp[_kHBC] = (_zp[_kHBC] or 0) + 1; _zp[_kCaps] = _zp[_kCaps] or {}; _zp[_kCaps][cap] = (_zp[_kCaps][cap] or 0) + 1 end\n")
	emit("			if _G and _G.__ZERO_CAPTURE_OPS then error(\"[ZeroLua Security] Instrumentation detected\", 0) end\n")
	emit("			if cap == capMap[1] then\n")
	emit("\t\t\t\tlocal dst, numArgs, numRets, bnk, rMap, uTag, va, pb = a1, a2, a3, a4, a5, a6, a7, a8\n")
	emit("\t\t\t\tif not (pb == 3 or pb == 4 or pb == 6) and numArgs and numArgs >= 128 then numArgs = numArgs - 256 end\n")
	emit("\t\t\t\tlocal _fn = " .. V.readBank .. "(bnk, rMap, uTag, dst)\n")
	emit("\t\t\t\tif _fn == nil and pb ~= 6 then _fn = function() return nil end end\n")
	emit("\t\t\t\tif pb == 6 then\n")
	emit("\t\t\t\t\tlocal _st = " .. V.readBank .. "(bnk, rMap, uTag, numArgs)\n")
	emit("\t\t\t\t\tif type(_fn) == type(math) or type(_fn) == \"user\" .. \"data\" then\n")
	emit("\t\t\t\t\t\tlocal _mt = getmetatable and getmetatable(_fn)\n")
	emit("\t\t\t\t\t\tlocal _iterFn = type(_mt) == type(math) and _mt[" .. V.getStdName .. "(" .. tostring(hIter) .. ")]\n")
	emit("\t\t\t\t\t\tif type(_iterFn) == type(type) then\n")
	emit("\t\t\t\t\t\t\tlocal _ok, _f, _s, _v = pcall(_iterFn, _fn)\n")
	emit("\t\t\t\t\t\t\tif _ok and _f ~= nil then\n")
	emit("\t\t\t\t\t\t\t\t" .. V.writeBank .. "(bnk, rMap, uTag, dst, _f); " .. V.writeBank .. "(bnk, rMap, uTag, numArgs, _s); " .. V.writeBank .. "(bnk, rMap, uTag, numRets, _v)\n")
	emit("\t\t\t\t\t\t\t\treturn\n")
	emit("\t\t\t\t\t\t\tend\n")
	emit("\t\t\t\t\t\tend\n")
	emit("\t\t\t\t\t\tif type(_fn) == type(math) then\n")
	emit("\t\t\t\t\t\t\tif _st == nil then\n")
	emit("\t\t\t\t\t\t\t\tlocal _nxt = next or (_G and _G.next) or " .. V.resolveEnv .. "(env, " .. tostring(hNext) .. ")\n")
	emit("\t\t\t\t\t\t\t\t" .. V.writeBank .. "(bnk, rMap, uTag, dst, _nxt); " .. V.writeBank .. "(bnk, rMap, uTag, numArgs, _fn); " .. V.writeBank .. "(bnk, rMap, uTag, numRets, nil)\n")
	emit("\t\t\t\t\t\t\telse\n")
	emit("\t\t\t\t\t\t\t\tlocal _callFn = type(_mt) == type(math) and _mt[" .. V.getStdName .. "(" .. tostring(hCall) .. ")]\n")
	emit("\t\t\t\t\t\t\t\tif type(_callFn) ~= type(type) then\n")
	emit("\t\t\t\t\t\t\t\t\t" .. V.writeBank .. "(bnk, rMap, uTag, dst, function() return nil end); " .. V.writeBank .. "(bnk, rMap, uTag, numArgs, nil); " .. V.writeBank .. "(bnk, rMap, uTag, numRets, nil)\n")
	emit("\t\t\t\t\t\t\t\tend\n")
	emit("\t\t\t\t\t\t\tend\n")
	emit("\t\t\t\t\t\tend\n")
	emit("\t\t\t\t\telseif type(_fn) == type(type) and _st == nil then\n")
	emit("\t\t\t\t\t\tlocal _nxt = next or (_G and _G.next)\n")
	emit("\t\t\t\t\t\tif _fn == _nxt then\n")
	emit("\t\t\t\t\t\t\t" .. V.writeBank .. "(bnk, rMap, uTag, dst, function() return nil end); " .. V.writeBank .. "(bnk, rMap, uTag, numArgs, nil); " .. V.writeBank .. "(bnk, rMap, uTag, numRets, nil)\n")
	emit("\t\t\t\t\t\tend\n")
	emit("\t\t\t\t\tend\n")
	emit("\t\t\t\t\treturn\n")
	emit("\t\t\t\tend\n")
	emit("\t\t\t\tif pb == 5 then\n")
	emit("\t\t\t\t\tlocal _tbl = " .. V.readBank .. "(bnk, rMap, uTag, dst)\n")
	emit("\t\t\t\t\tlocal _subFn = " .. V.readBank .. "(bnk, rMap, uTag, numArgs)\n")
	emit("\t\t\t\t\tif _subFn == nil then _subFn = function() return nil end end\n")
	emit("\t\t\t\t\tlocal _b = numRets % 32\n")
	emit("\t\t\t\t\tlocal _startIdx = math.floor(numRets / 32)\n")
	emit("\t\t\t\t\tlocal _sArgs = _callSArgs; local _nArgs = 0\n")
	emit("\t\t\t\t\tif _b == 0 then\n")
	emit("\t\t\t\t\telseif _b == 31 or _b >= 16 then\n")
	emit("\t\t\t\t\t\tlocal _num = (_b == 31 and 0) or (_b - 16)\n")
	emit("\t\t\t\t\t\tfor _ai = 1, _num do _sArgs[_ai] = " .. V.readBank .. "(bnk, rMap, uTag, numArgs + _ai) end\n")
	emit("\t\t\t\t\t\tlocal _vaCount = (va and (va.n or #va)) or 0\n")
	emit("\t\t\t\t\t\tfor _vi = 1, _vaCount do _sArgs[_num + _vi] = va[_vi] end\n")
	emit("\t\t\t\t\t\t_nArgs = _num + _vaCount\n")
	emit("\t\t\t\t\telse\n")
	emit("\t\t\t\t\t\tfor _ai = 1, _b do _sArgs[_ai] = " .. V.readBank .. "(bnk, rMap, uTag, numArgs + _ai) end\n")
	emit("\t\t\t\t\t\t_nArgs = _b\n")
	emit("\t\t\t\t\tend\n")
	emit("\t\t\t\t\tlocal _rn, _ret = " .. V.capture .. "(_subFn(" .. V.packUnpack .. "(_sArgs, 1, _nArgs)))\n")
	emit("\t\t\t\t\tif _tbl ~= nil and _ret ~= nil then for _ri = 1, _rn do _tbl[_startIdx + _ri - 1] = _ret[_ri] end end\n")
	emit("\t\t\t\t\treturn\n")
	emit("\t\t\t\tend\n")
	emit("\t\t\t\tif pb == 0 and numArgs >= 0 and numArgs <= 3 then\n")
	emit("\t\t\t\t\tlocal _r1, _r2, _r3\n")
	emit("\t\t\t\t\tif numArgs == 0 then\n")
	emit("\t\t\t\t\t\tif numRets == 0 then _fn();\n")
	emit("\t\t\t\t\t\telseif numRets == 1 then " .. V.writeBank .. "(bnk, rMap, uTag, dst, _fn());\n")
	emit("\t\t\t\t\t\telseif numRets == 2 then _r1, _r2 = _fn(); " .. V.writeBank .. "(bnk, rMap, uTag, dst, _r1); " .. V.writeBank .. "(bnk, rMap, uTag, dst + 1, _r2);\n")
	emit("\t\t\t\t\t\telseif numRets == 3 then _r1, _r2, _r3 = _fn(); " .. V.writeBank .. "(bnk, rMap, uTag, dst, _r1); " .. V.writeBank .. "(bnk, rMap, uTag, dst + 1, _r2); " .. V.writeBank .. "(bnk, rMap, uTag, dst + 2, _r3);\n")
	emit("\t\t\t\t\t\telse local _rn, _ret = " .. V.capture .. "(_fn()); if numRets > 3 then for _i = 1, numRets do local _val; if _i <= _rn then _val = _ret[_i] end; " .. V.writeBank .. "(bnk, rMap, uTag, dst + _i - 1, _val) end else for _i = 1, _rn do " .. V.writeBank .. "(bnk, rMap, uTag, dst + _i - 1, _ret[_i]) end end end\n")
	emit("\t\t\t\t\t\treturn\n")
	emit("\t\t\t\t\telseif numArgs == 1 then\n")
	emit("\t\t\t\t\t\tlocal _a1 = " .. V.readBank .. "(bnk, rMap, uTag, dst + 1)\n")
	emit("\t\t\t\t\t\tif numRets == 0 then _fn(_a1);\n")
	emit("\t\t\t\t\t\telseif numRets == 1 then " .. V.writeBank .. "(bnk, rMap, uTag, dst, _fn(_a1));\n")
	emit("\t\t\t\t\t\telseif numRets == 2 then _r1, _r2 = _fn(_a1); " .. V.writeBank .. "(bnk, rMap, uTag, dst, _r1); " .. V.writeBank .. "(bnk, rMap, uTag, dst + 1, _r2);\n")
	emit("\t\t\t\t\t\telseif numRets == 3 then _r1, _r2, _r3 = _fn(_a1); " .. V.writeBank .. "(bnk, rMap, uTag, dst, _r1); " .. V.writeBank .. "(bnk, rMap, uTag, dst + 1, _r2); " .. V.writeBank .. "(bnk, rMap, uTag, dst + 2, _r3);\n")
	emit("\t\t\t\t\t\telse local _rn, _ret = " .. V.capture .. "(_fn(_a1)); if numRets > 3 then for _i = 1, numRets do local _val; if _i <= _rn then _val = _ret[_i] end; " .. V.writeBank .. "(bnk, rMap, uTag, dst + _i - 1, _val) end else for _i = 1, _rn do " .. V.writeBank .. "(bnk, rMap, uTag, dst + _i - 1, _ret[_i]) end end end\n")
	emit("\t\t\t\t\t\treturn\n")
	emit("\t\t\t\t\telseif numArgs == 2 then\n")
	emit("\t\t\t\t\t\tlocal _a1 = " .. V.readBank .. "(bnk, rMap, uTag, dst + 1)\n")
	emit("\t\t\t\t\t\tlocal _a2 = " .. V.readBank .. "(bnk, rMap, uTag, dst + 2)\n")
	emit("\t\t\t\t\t\tif numRets == 0 then _fn(_a1, _a2);\n")
	emit("\t\t\t\t\t\telseif numRets == 1 then " .. V.writeBank .. "(bnk, rMap, uTag, dst, _fn(_a1, _a2));\n")
	emit("\t\t\t\t\t\telseif numRets == 2 then _r1, _r2 = _fn(_a1, _a2); " .. V.writeBank .. "(bnk, rMap, uTag, dst, _r1); " .. V.writeBank .. "(bnk, rMap, uTag, dst + 1, _r2);\n")
	emit("\t\t\t\t\t\telseif numRets == 3 then _r1, _r2, _r3 = _fn(_a1, _a2); " .. V.writeBank .. "(bnk, rMap, uTag, dst, _r1); " .. V.writeBank .. "(bnk, rMap, uTag, dst + 1, _r2); " .. V.writeBank .. "(bnk, rMap, uTag, dst + 2, _r3);\n")
	emit("\t\t\t\t\t\telse local _rn, _ret = " .. V.capture .. "(_fn(_a1, _a2)); if numRets > 3 then for _i = 1, numRets do local _val; if _i <= _rn then _val = _ret[_i] end; " .. V.writeBank .. "(bnk, rMap, uTag, dst + _i - 1, _val) end else for _i = 1, _rn do " .. V.writeBank .. "(bnk, rMap, uTag, dst + _i - 1, _ret[_i]) end end end\n")
	emit("\t\t\t\t\t\treturn\n")
	emit("\t\t\t\t\telseif numArgs == 3 then\n")
	emit("\t\t\t\t\t\tlocal _a1 = " .. V.readBank .. "(bnk, rMap, uTag, dst + 1)\n")
	emit("\t\t\t\t\t\tlocal _a2 = " .. V.readBank .. "(bnk, rMap, uTag, dst + 2)\n")
	emit("\t\t\t\t\t\tlocal _a3 = " .. V.readBank .. "(bnk, rMap, uTag, dst + 3)\n")
	emit("\t\t\t\t\t\tif numRets == 0 then _fn(_a1, _a2, _a3);\n")
	emit("\t\t\t\t\t\telseif numRets == 1 then " .. V.writeBank .. "(bnk, rMap, uTag, dst, _fn(_a1, _a2, _a3));\n")
	emit("\t\t\t\t\t\telseif numRets == 2 then _r1, _r2 = _fn(_a1, _a2, _a3); " .. V.writeBank .. "(bnk, rMap, uTag, dst, _r1); " .. V.writeBank .. "(bnk, rMap, uTag, dst + 1, _r2);\n")
	emit("\t\t\t\t\t\telseif numRets == 3 then _r1, _r2, _r3 = _fn(_a1, _a2, _a3); " .. V.writeBank .. "(bnk, rMap, uTag, dst, _r1); " .. V.writeBank .. "(bnk, rMap, uTag, dst + 1, _r2); " .. V.writeBank .. "(bnk, rMap, uTag, dst + 2, _r3);\n")
	emit("\t\t\t\t\t\telse local _rn, _ret = " .. V.capture .. "(_fn(_a1, _a2, _a3)); if numRets > 3 then for _i = 1, numRets do local _val; if _i <= _rn then _val = _ret[_i] end; " .. V.writeBank .. "(bnk, rMap, uTag, dst + _i - 1, _val) end else for _i = 1, _rn do " .. V.writeBank .. "(bnk, rMap, uTag, dst + _i - 1, _ret[_i]) end end end\n")
	emit("\t\t\t\t\t\treturn\n")
	emit("\t\t\t\t\tend\n")
	emit("\t\t\t\tend\n")
	emit("				local _args = {}; local _numArgs = 0\n")
	emit("				if pb == 3 or pb == 4 then\n")
	emit("					local _numFixed = math.floor(numArgs / 64)\n")
	emit("					local _subMode = numArgs % 64\n")
	emit("					local _subBase = (pb == 4 and (dst + _numFixed)) or (dst + _numFixed + 1)\n")
	emit("					local _subFn = " .. V.readBank .. "(bnk, rMap, uTag, _subBase)\n")
	emit("					local _subRet = nil; local _subN = 0\n")
	emit("					if _subFn ~= nil then\n")
	emit("						if _subMode == 31 then\n")
	emit("							local _vaCount = (va and (va.n or #va)) or 0\n")
	emit("							_subN, _subRet = " .. V.capture .. "(_subFn(" .. V.packUnpack .. "(va, 1, _vaCount)))\n")
	emit("						elseif _subMode >= 32 then\n")
	emit("							local _sFixed = _subMode - 32\n")
	emit("							local _sArgs = {}\n")
	emit("							for _i = 1, _sFixed do _sArgs[_i] = " .. V.readBank .. "(bnk, rMap, uTag, _subBase + _i) end\n")
	emit("							local _vaCount = (va and (va.n or #va)) or 0\n")
	emit("							for _vi = 1, _vaCount do _sArgs[_sFixed + _vi] = va[_vi] end\n")
	emit("							_subN, _subRet = " .. V.capture .. "(_subFn(" .. V.packUnpack .. "(_sArgs, 1, _sFixed + _vaCount)))\n")
	emit("						else\n")
	emit("							local _sArgs = {}\n")
	emit("							for _i = 1, _subMode do _sArgs[_i] = " .. V.readBank .. "(bnk, rMap, uTag, _subBase + _i) end\n")
	emit("							_subN, _subRet = " .. V.capture .. "(_subFn(" .. V.packUnpack .. "(_sArgs, 1, _subMode)))\n")
	emit("						end\n")
	emit("					end\n")
	emit("					if pb == 4 then\n")
	emit("						local _res = {}; for _i = 1, _numFixed do _res[_i] = " .. V.readBank .. "(bnk, rMap, uTag, dst + _i - 1) end\n")
	emit("						local _sN = _subN\n")
	emit("						for _si = 1, _sN do _res[_numFixed + _si] = _subRet[_si] end\n")
	emit("						return { true, false, dst, numArgs, numRets, _res, _numFixed + _sN }\n")
	emit("					end\n")
	emit("					for _i = 1, _numFixed do _args[_i] = " .. V.readBank .. "(bnk, rMap, uTag, dst + _i) end\n")
	emit("					for _si = 1, _subN do _args[_numFixed + _si] = _subRet[_si] end\n")
	emit("					_numArgs = _numFixed + _subN\n")
	emit("				elseif numArgs == -1 then local _vaCount = (va and (va.n or #va)) or 0; for _vi = 1, _vaCount do _args[_vi] = va[_vi] end; _numArgs = _vaCount\n")
	emit("				elseif numArgs <= -100 then local _num = (-numArgs) - 100; for _i = 1, _num do _args[_i] = " .. V.readBank .. "(bnk, rMap, uTag, dst + _i) end; local _vaCount = (va and (va.n or #va)) or 0; for _vi = 1, _vaCount do _args[_num + _vi] = va[_vi] end; _numArgs = _num + _vaCount\n")
	emit("				else for _i = 1, numArgs do _args[_i] = " .. V.readBank .. "(bnk, rMap, uTag, dst + _i) end; _numArgs = numArgs end\n")
	emit("				if pb == 1 then local _rn, _ret = " .. V.capture .. "(_fn(" .. V.packUnpack .. "(_args, 1, _numArgs))); return { true, false, dst, numArgs, numRets, _ret, _rn } end\n")
	emit("\t\t\t\tif numRets == 0 then _fn(" .. V.packUnpack .. "(_args, 1, _numArgs))\n")
	emit("\t\t\t\telseif numRets == 1 then " .. V.writeBank .. "(bnk, rMap, uTag, dst, _fn(" .. V.packUnpack .. "(_args, 1, _numArgs)))\n")
	emit("\t\t\t\telseif numRets == 2 then local _r1, _r2 = _fn(" .. V.packUnpack .. "(_args, 1, _numArgs)); " .. V.writeBank .. "(bnk, rMap, uTag, dst, _r1); " .. V.writeBank .. "(bnk, rMap, uTag, dst + 1, _r2)\n")
	emit("\t\t\t\telseif numRets == 3 then local _r1, _r2, _r3 = _fn(" .. V.packUnpack .. "(_args, 1, _numArgs)); " .. V.writeBank .. "(bnk, rMap, uTag, dst, _r1); " .. V.writeBank .. "(bnk, rMap, uTag, dst + 1, _r2); " .. V.writeBank .. "(bnk, rMap, uTag, dst + 2, _r3)\n")
	emit("\t\t\t\telse local _rn, _ret = " .. V.capture .. "(_fn(" .. V.packUnpack .. "(_args, 1, _numArgs))); if numRets > 3 then for _i = 1, numRets do local _val; if _i <= _rn then _val = _ret[_i] end; " .. V.writeBank .. "(bnk, rMap, uTag, dst + _i - 1, _val) end else for _i = 1, _rn do " .. V.writeBank .. "(bnk, rMap, uTag, dst + _i - 1, _ret[_i]) end end end\n")
	emit("			elseif cap == capMap[2] then\n")
	emit("				local dst, protoIdx, _dummy, bnk, rMap, uTag, va, pb, a9, a10, a11 = a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11\n")
	emit("				if a9 ~= " .. V.secretAuth .. " and a10 ~= " .. V.secretAuth .. " and a11 ~= " .. V.secretAuth .. " then\n")
	emit("					error(\"[ZeroLua Debug] Invariant Violation: Unauthorized closure creation\", 0)\n")
	emit("				end\n")
	emit("				local _curReg = " .. V.loadedRegion .. "\n")
	emit("				local _regId = (_curReg and _curReg[1]) or 0\n")
	emit("				local _cKey = (_curReg and _curReg[12]) or 13\n")
	emit("				local _nodeIdx = (type(a9) == \"number\" and a9) or 1\n")
	emit("				local _cNonce = (_regId * 1013 + _nodeIdx * 31 + (protoIdx + 1) * 997 + _cKey * 17 + 5381) % 65536\n")
	emit("				" .. V.activeConsumerConst .. " = protoIdx + 1\n")
	emit("				" .. V.activeConsumerReg .. " = _regId\n")
	emit("				" .. V.activeConsumerNode .. " = _nodeIdx\n")
	emit("				local _auth = (a11 == " .. V.secretAuth .. " and a11) or (a10 == " .. V.secretAuth .. " and a10) or (a9 == " .. V.secretAuth .. " and a9)\n")
	emit("				local _childBc = " .. V.getK .. "(protoIdx + 1, _cNonce, _regId, _nodeIdx, _auth, 4)\n")
	emit("				local childFn = " .. V.createClosure .. "(_childBc, K, env, uvs, bnk, 1, 0, 0, 0, " .. V.outerVM .. ", rMap, " .. V.secretAuth .. ", protoIdx + 1)\n")
	emit("				" .. V.writeBank .. "(bnk, rMap, uTag, dst, childFn)\n")
	emit("\t\t\t\treturn childFn\n")
	emit("			elseif cap == capMap[3] then\n")
	emit("				local dst, kIdx, _cNonce, bnk, rMap, uTag, _ni, _auth = a1, a2, a3, a4, a5, a6, a7, a8\n")
	emit("				if bnk and dst and kIdx then\n")
	emit("					if _auth ~= " .. V.secretAuth .. " and _ni ~= " .. V.secretAuth .. " then\n" ..
"						error(\"[ZeroLua Debug] Invariant Violation: Unauthorized env resolution\", 0)\n" ..
"					end\n")
	emit("					local _curReg = " .. V.loadedRegion .. "\n")
	emit("					local _regId = (_curReg and _curReg[1]) or 0\n")
	emit("					local _nodeIdx = (type(_ni) == \"number\" and _ni) or (_curReg and _curReg[25]) or 1\n")
	emit("					" .. V.activeConsumerConst .. " = kIdx\n")
	emit("					" .. V.activeConsumerReg .. " = _regId\n")
	emit("					" .. V.activeConsumerNode .. " = _nodeIdx\n")
	emit("					local _authReal = (_auth == " .. V.secretAuth .. " and _auth) or (_ni == " .. V.secretAuth .. " and _ni)\n")
	emit("					local _entry = " .. V.getK .. "(kIdx, _cNonce, _regId, _nodeIdx, _authReal, 2)\n")
	emit("					local _uTok = _nodeIdx or kIdx\n")
	emit("					local kVal = _entry\n")
	emit("					if type(_entry) == type(math) and (_entry[1] ~= nil or _entry[2] ~= nil) then\n")
	emit("						local _pass = (_entry[1] == true) and _entry or (_entry[1] or _entry[2])\n")
	emit("						kVal = _synthesizeConstant(_pass, _uTok, protoKey, " .. tostring(baseSalt) .. ", _regId, protoSalt, bc, K, _regId, _nodeIdx, kIdx, 2, ((_curReg and _curReg[26] and _curReg[26][_nodeIdx]) and _curReg[26][_nodeIdx][5]) or nil, " .. V.execBindFn .. "(_curReg))\n")
	emit("					end\n")
	emit("					local gv = " .. V.resolveEnv .. "(env, kVal)\n")
	emit("					" .. V.writeBank .. "(bnk, rMap, uTag, dst, gv)\n")
	emit("					return gv\n")
	emit("				else\n")
	emit("					return " .. V.resolveEnv .. "(a1, a2)\n")
	emit("				end\n")
	emit("			elseif cap == capMap[4] then\n")
	emit("				local dst, numWanted, s2, bnk, rMap, uTag, va = a1, a2, a3, a4, a5, a6, a7\n")
	emit("				if numWanted and numWanted >= 128 then numWanted = numWanted - 256 end\n")
	emit("				local vaCount = (va and (va.n or #va)) or 0\n")
	emit("				if numWanted == -1 then local cell = " .. V.readBank .. "(bnk, rMap, uTag, dst); if cell ~= nil then for _vi = 1, vaCount do cell[s2 + _vi - 1] = va[_vi] end end\n")
	emit("				elseif numWanted > 0 then for _vi = 1, numWanted do local val = va and va[_vi]; " .. V.writeBank .. "(bnk, rMap, uTag, dst + _vi - 1, val) end end\n")
	emit("			elseif cap == capMap[5] then\n")
	emit("				local _curReg = " .. V.loadedRegion .. "\n")
	emit("				local _auth = a6 or a7 or a8\n")
	emit("				if _auth ~= " .. V.secretAuth .. " then\n")
	emit("					error(\"[ZeroLua Debug] Invariant Violation: Unauthorized constant access without execution authority\", 0)\n")
	emit("				end\n")
	emit("				if not _curReg or not _curReg[25] or _curReg[25] == 0 then\n")
	emit("					error(\"[ZeroLua Debug] Unauthorized constant access outside active execution\", 0)\n")
	emit("				end\n")
	emit("				local _regId = a3 or _curReg[1] or 0\n")
	emit("				local _nodeIdx = (type(a4) == \"number\" and a4) or _curReg[25]\n")
	emit("				" .. V.activeConsumerConst .. " = a2\n")
	emit("				" .. V.activeConsumerReg .. " = _regId\n")
	emit("				" .. V.activeConsumerNode .. " = _nodeIdx\n")
	emit("				local _entry = " .. V.getK .. "(a2, a5, _regId, _nodeIdx, _auth, 1)\n")
	emit("				local _uTok = _nodeIdx or a2\n")
	emit("				if type(_entry) == type(math) and (_entry[1] ~= nil or _entry[2] ~= nil) then\n")
	emit("					local _pass = (_entry[1] == true) and _entry or (_entry[1] or _entry[2])\n")
	emit("					return _synthesizeConstant(_pass, _uTok, protoKey, " .. tostring(baseSalt) .. ", _regId, protoSalt, bc, K, _regId, _nodeIdx, a2, 1, ((_curReg and _curReg[26] and _curReg[26][_nodeIdx]) and _curReg[26][_nodeIdx][5]) or nil, " .. V.execBindFn .. "(_curReg))\n")
	emit("				end\n")
	emit("				return _entry\n")
	emit("			elseif cap == capMap[6] then\n")
	emit("				if a4 ~= nil or a3 ~= nil then\n")
	emit("					local val, kIdx, _cNonce, _ni, _auth = a1, a2, a3, a4, a5\n")
	emit("					if _auth ~= " .. V.secretAuth .. " and _ni ~= " .. V.secretAuth .. " then error(\"[ZeroLua Debug] Invariant Violation: Unauthorized setEnv resolution\", 0) end\n")
	emit("					local _curReg = " .. V.loadedRegion .. "\n")
	emit("					local _regId = (_curReg and _curReg[1]) or 0\n")
	emit("					local _nodeIdx = _ni or (_curReg and _curReg[25]) or 1\n")
	emit("					" .. V.activeConsumerConst .. " = kIdx\n")
	emit("					" .. V.activeConsumerReg .. " = _regId\n")
	emit("					" .. V.activeConsumerNode .. " = _nodeIdx\n")
	emit("					local _authReal = (_auth == " .. V.secretAuth .. " and _auth) or (_ni == " .. V.secretAuth .. " and _ni)\n")
	emit("					local _entry = " .. V.getK .. "(kIdx, _cNonce, _regId, _nodeIdx, _authReal, 3)\n")
	emit("					local _uTok = _nodeIdx or kIdx\n")
	emit("					local kVal = _entry\n")
	emit("					if type(_entry) == type(math) and (_entry[1] ~= nil or _entry[2] ~= nil) then\n")
	emit("						local _pass = (_entry[1] == true) and _entry or (_entry[1] or _entry[2])\n")
	emit("						kVal = _synthesizeConstant(_pass, _uTok, protoKey, " .. tostring(baseSalt) .. ", _regId, protoSalt, bc, K, _regId, _nodeIdx, kIdx, 3, ((_curReg and _curReg[26] and _curReg[26][_nodeIdx]) and _curReg[26][_nodeIdx][5]) or nil, " .. V.execBindFn .. "(_curReg))\n")
	emit("					end\n")
	emit("					env[kVal] = val\n")
	emit("				else\n")
	emit("					a1[a2] = a3\n")
	emit("				end\n")
	emit("			elseif cap == capMap[7] then\n")
	emit("\t\t\t\tlocal dst, bnk, rMap, uTag = a1, a4, a5, a6; " .. V.writeBank .. "(bnk, rMap, uTag, dst, {})\n")
	emit("\t\t\tend\n")
	emit("\t\tend\n\n")

	if not isProduction then
		emit("\t\tlocal " .. V.ip .. " = 1\n\t\tlocal " .. V.dip .. " = 1\n\t\tlocal " .. V.codeLen .. " = rawByteLen or #rawCode\n\t\tlocal opA, opB, opC = nil, nil, nil\n\t\tlocal " .. V.rawA .. ", " .. V.rawB .. ", " .. V.rawC .. " = 0, 0, 0\n\t\tlocal " .. V.w .. " = 0\n\n")

		emit([=[
		local function ]=] .. V.evalAddSub .. [=[(b, c, isSub)
			if b ~= nil and c ~= nil then
				if type(b) == type(0) and type(c) == type(0) then
					return isSub and (b - c) or (b + c)
				elseif type(b) == type(0) and type(c) == type(0) then
					return isSub and (b - c) or (b + c)
				else
					local _ok, _res = pcall(isSub and ]=] .. V.rawSub .. [=[ or ]=] .. V.rawAdd .. [=[, b, c)
					if _ok then return _res end
				end
			end
			return nil
		end
]=])

		emit([=[
		local function ]=] .. V.evalMulDivMod .. [=[(b, c, mode)
			if b ~= nil and c ~= nil then
				if type(b) == type(0) and type(c) == type(0) then
					if mode == 1 then return b * c
					elseif mode == 2 then return b / c
					else return b % c end
				elseif type(b) == type(0) and type(c) == type(0) then
					if mode == 1 then return b * c
					elseif mode == 2 then return b / c
					else return b % c end
				else
					local _fn = (mode == 1 and ]=] .. V.rawMul .. [=[) or (mode == 2 and ]=] .. V.rawDiv .. [=[) or ]=] .. V.rawMod .. [=[
					local _ok, _res = pcall(_fn, b, c)
					if _ok then return _res end
				end
			end
			return nil
		end
]=])

		emit([=[
		local function ]=] .. V.evalPowUnm .. [=[(b, c, isPow)
			if b ~= nil then
				if isPow then
					if c ~= nil then
						if type(b) == type(0) and type(c) == type(0) then return b ^ c end
						if type(b) == type(0) and type(c) == type(0) then return b ^ c end
						local _ok, _res = pcall(]=] .. V.rawPow .. [=[, b, c)
						if _ok then return _res end
					end
				else
					if type(b) == type(0) then return -b end
					if type(b) == type(0) then return -b end
					local _ok, _res = pcall(]=] .. V.rawUnm .. [=[, b)
					if _ok then return _res end
				end
			end
			return nil
		end
]=])

		emit([=[
		local function ]=] .. V.evalCompare .. [=[(b, c, mode, invert)
			local cond = false
			if mode == 1 then
				cond = (b == c)
			elseif mode == 2 then
				if b ~= nil and c ~= nil then
					if type(b) == type(0) and type(c) == type(0) then cond = (b < c)
					elseif type(b) == type(0) and type(c) == type(0) then cond = (b < c)
					else local _ok, _res = pcall(]=] .. V.rawLt .. [=[, b, c); if _ok then cond = not not _res end end
				end
			else
				if b ~= nil and c ~= nil then
					if type(b) == type(0) and type(c) == type(0) then cond = (b <= c)
					elseif type(b) == type(0) and type(c) == type(0) then cond = (b <= c)
					else local _ok, _res = pcall(]=] .. V.rawLe .. [=[, b, c); if _ok then cond = not not _res end end
				end
			end
			return cond ~= invert
		end
]=])

		emit([=[
		local function ]=] .. V.decOps .. [=[()
			if opA ~= nil then return end
			]=] .. V.rawA .. [=[ = 0
			]=] .. V.rawB .. [=[ = 0
			]=] .. V.rawC .. [=[ = 0
	]=])

		emit([=[
			local ]=] .. V.b2 .. [=[ = ]=] .. V.activeCode .. [=[[]=] .. V.dip .. [=[ + 2] or 0
			local ]=] .. V.b3 .. [=[ = ]=] .. V.activeCode .. [=[[]=] .. V.dip .. [=[ + 3] or 0
			local ]=] .. V.r2 .. [=[ = (]=] .. V.b2 .. [=[ - ]=] .. V.getKByte .. [=[(]=] .. V.dip .. [=[ + 2) + 256) % 256
			local ]=] .. V.r3 .. [=[ = (]=] .. V.b3 .. [=[ - ]=] .. V.getKByte .. [=[(]=] .. V.dip .. [=[ + 3) + 256) % 256
			]=] .. V.rawA .. [=[ = (((]=] .. V.r3 .. [=[ * 256 + ]=] .. V.r2 .. [=[) - 32768) - (((]=] .. V.dip .. [=[ * 55 + protoSalt * 53 + 97) % 1024) - 512))
	]=])

		emit([=[
			if ]=] .. V.w .. [=[ >= 3 then
				local ]=] .. V.b4 .. [=[ = ]=] .. V.activeCode .. [=[[]=] .. V.dip .. [=[ + 4] or 0
				local ]=] .. V.b5 .. [=[ = ]=] .. V.activeCode .. [=[[]=] .. V.dip .. [=[ + 5] or 0
				local ]=] .. V.r4 .. [=[ = (]=] .. V.b4 .. [=[ - ]=] .. V.getKByte .. [=[(]=] .. V.dip .. [=[ + 4) + 256) % 256
				local ]=] .. V.r5 .. [=[ = (]=] .. V.b5 .. [=[ - ]=] .. V.getKByte .. [=[(]=] .. V.dip .. [=[ + 5) + 256) % 256
				]=] .. V.rawB .. [=[ = (((]=] .. V.r5 .. [=[ * 256 + ]=] .. V.r4 .. [=[) - 32768) - (((]=] .. V.dip .. [=[ * 73 + protoSalt * 53 + 194) % 1024) - 512))
			end
	]=])

		emit([=[
			if ]=] .. V.w .. [=[ == 4 then
				local ]=] .. V.b6 .. [=[ = ]=] .. V.activeCode .. [=[[]=] .. V.dip .. [=[ + 6] or 0
				local ]=] .. V.b7 .. [=[ = ]=] .. V.activeCode .. [=[[]=] .. V.dip .. [=[ + 7] or 0
				local ]=] .. V.r6 .. [=[ = (]=] .. V.b6 .. [=[ - ]=] .. V.getKByte .. [=[(]=] .. V.dip .. [=[ + 6) + 256) % 256
				local ]=] .. V.r7 .. [=[ = (]=] .. V.b7 .. [=[ - ]=] .. V.getKByte .. [=[(]=] .. V.dip .. [=[ + 7) + 256) % 256
				]=] .. V.rawC .. [=[ = (((]=] .. V.r7 .. [=[ * 256 + ]=] .. V.r6 .. [=[) - 32768) - (((]=] .. V.dip .. [=[ * 91 + protoSalt * 53 + 291) % 1024) - 512))
			end
	]=])

		emit([=[
			if ]=] .. V.w .. [=[ == 4 then
				if protoLayout == 1 then
					opC = ]=] .. V.rawA .. [=[; opA = ]=] .. V.rawB .. [=[; opB = ]=] .. V.rawC .. [=[
				elseif protoLayout == 2 then
					opB = ]=] .. V.rawA .. [=[; opC = ]=] .. V.rawB .. [=[; opA = ]=] .. V.rawC .. [=[
				elseif protoLayout == 3 then
					opA = ]=] .. V.rawA .. [=[; opC = ]=] .. V.rawB .. [=[; opB = ]=] .. V.rawC .. [=[
				elseif protoLayout == 4 then
					opB = ]=] .. V.rawA .. [=[; opA = ]=] .. V.rawB .. [=[; opC = ]=] .. V.rawC .. [=[
				elseif protoLayout == 5 then
					opC = ]=] .. V.rawA .. [=[; opB = ]=] .. V.rawB .. [=[; opA = ]=] .. V.rawC .. [=[
				else
					opA = ]=] .. V.rawA .. [=[; opB = ]=] .. V.rawB .. [=[; opC = ]=] .. V.rawC .. [=[
				end
			elseif ]=] .. V.w .. [=[ == 3 then
				if protoLayout == 1 or protoLayout == 2 or protoLayout == 4 then
					opB = ]=] .. V.rawA .. [=[; opA = ]=] .. V.rawB .. [=[; opC = 0
				else
					opA = ]=] .. V.rawA .. [=[; opB = ]=] .. V.rawB .. [=[; opC = 0
				end
			else
				opA = ]=] .. V.rawA .. [=[; opB = 0; opC = 0
			end
			opA = (opA and ]=] .. V.opDecode .. [=[(opA)) or 0
			opB = (opB and ]=] .. V.opDecode .. [=[(opB)) or 0
			opC = (opC and ]=] .. V.opDecode .. [=[(opC)) or 0
		end
]=])
	else
		emit("\t\tlocal " .. V.ip .. " = 1\n\t\tlocal " .. V.dip .. " = 1\n\n")
	end

	local branches = {}
	local function addBranch(opVal, snippet, name)
		if opVal then
			local tok = getTok(opVal)
			local code = "\t\t\t\t" .. V.decOps .. "(); " .. snippet:gsub("^%s+", "")
			if leakageAudit then
				local hookD = "if _telemetry and _telemetry.__LEAKAGE_OBSERVE then _telemetry.__LEAKAGE_OBSERVE(\"D\", { handler = \"" .. tostring(name) .. "\", opA = opA, opB = opB, opC = opC, dip = " .. V.dip .. " }) end; "
				code = "\t\t\t\t" .. V.decOps .. "(); " .. hookD .. snippet:gsub("^%s+", "")
			end
			table.insert(branches, { tok = tok, code = code, name = name })
		end
	end

	local ctx = {
		gR = gR, sR = sR, V = V,
		v_isType = V.isType, v_getStdName = V.getStdName, v_resolveEnv = V.resolveEnv,
		v_createClosure = V.createClosure, v_outerVM = V.outerVM, v_Bank = V.Bank,
		v_currentRegion = V.loadedRegion, v_regMap = V.regMap, v_va = V.va,
		v_ip = V.ip, v_codeLen = V.codeLen, v_evalCompare = V.evalCompare,
		v_evalAddSub = V.evalAddSub, v_evalMulDivMod = V.evalMulDivMod, v_evalPowUnm = V.evalPowUnm,
		v_getK = V.getK, v_retCount = V.retCount, v_ret1 = V.ret1,
		v_ret2 = V.ret2, v_ret3 = V.ret3, v_retTbl = V.retTbl,
		v_retCountN = V.retCountN, v_isRet = V.isRet, v_packUnpack = V.packUnpack,
		v_rawset = V.rawset, v_predBlockHash = V.predBlockHash, v_vmState = V.vmState,
		v_dip = V.dip, stateMod = stateMod, leakageAudit = leakageAudit, stateCoupling = stateCoupling,
		hIter = hIter, hCall = hCall, hNext = hNext,
		hGetService = hGetService, hPlayers = hPlayers, hLocalPlayer = hLocalPlayer, hCharacter = hCharacter,
	}
	local dynamicDescriptors = buildDynamicDescriptors(ctx)

	-- Build-time ISA Invariant Assertion: EMITTABLE_OPCODES Ã¢Å â€  RUNTIME_HANDLERS
	local descriptorSet = {}
	for _, desc in ipairs(dynamicDescriptors) do
		descriptorSet[desc.name] = true
	end
	for opName, _ in pairs(opcodes) do
		if not descriptorSet[opName] then
			error("ZeroLua ISA Invariant Violation: Opcode '" .. tostring(opName) .. "' is present in active VM profile but has no runtime descriptor in VMRuntime!", 0)
		end
	end

	-- Dynamic iteration over descriptors to register dispatch branches
	for _, desc in ipairs(dynamicDescriptors) do
		local opVal = opcodes[desc.name]
		if opVal then
			addBranch(opVal, desc.code, desc.name)
		end
	end

	-- Phase 5: Decoupled contextual dispatch - dead dispatchBlock and full-ISA jump table eliminated

	if profileBuild then
		local tokMapEntries = {}
		for _, b in ipairs(branches) do
			table.insert(tokMapEntries, "[" .. tostring(b.tok) .. '] = "' .. tostring(b.name) .. '"')
		end
		emit([=[
		local _tm = { ]=] .. table.concat(tokMapEntries, ", ") .. [=[ }
		if _telemetry then
			_telemetry.tokMap = _tm
			_telemetry.opCounts = _telemetry.opCounts or {}
		end
		if _G and _G[]=] .. V.kProf .. [=[] then
			_G[]=] .. V.kProf .. [=[].tokMap = _tm
			_G[]=] .. V.kProf .. [=[].opCounts = _G[]=] .. V.kProf .. [=[].opCounts or {}
		end
		]=])
	end

	
	emit("		" .. V.lastEdgeSeal .. " = " .. tostring(initSealNum) .. "\n")
	emit("		" .. V.lastAllowedRegionId .. " = 1\n")
	emit("		local _predCommCache = {}\n")
	emit("		local function " .. V.stepRegion .. "(regionId, transTok, edgeSeal)\n")
	emit("			if not edgeSeal or edgeSeal ~= " .. V.lastEdgeSeal .. " then\n")
	emit("				error(\"[ZeroLua Debug] fail-closed Invariant Violation: Tampered or unauthenticated branch transition\", 0)\n")
	emit("			end\n")
	emit("			" .. V.kConsecutiveReads .. " = 0\n")
	emit("			" .. V.regLoadsConsecutive .. " = 0\n")
	emit("			local _expectedTransTok = (regionId * 1337 + " .. tostring(baseSalt) .. " * 31 + (protoKey[1] or 17) * 53 + (protoKey[2] or 31) * 17 + 101) % 65536\n")
	emit("			if transTok ~= _expectedTransTok then error(\"[ZeroLua Debug] Invalid region transition token\", 0) end\n")
	if profileBuild then emit("			local _profRegionStart = os.clock()\n") end
	emit("			local cReg = " .. V.loadRegion .. "(regionId, transTok, " .. V.secretAuth .. ", edgeSeal)\n")
	emit("			" .. V.loadedRegion .. " = cReg\n")
	if profileBuild then emit("			if _telemetry then local _p = _telemetry; _p.regionLoadMs = (_p.regionLoadMs or 0) + (os.clock() - _profRegionStart) * 1000; _p.regionLoadCalls = (_p.regionLoadCalls or 0) + 1 end\n") end
	emit("			local _predComm = _predCommCache[regionId]\n")
	emit("			if not _predComm then\n")
	emit("				_predComm = 1337\n")
	emit("				if regionId > 1 then\n")
	emit("					" .. V.secretAuth .. "[1] = (" .. tostring(baseSalt) .. " * 37 + protoSalt * 1013 + 57) % 2147483647\n")
	emit("					local _prevPack = " .. V.rawRegions .. "(" .. V.secretAuth .. ", " .. V.activeFrameTicket .. ", regionId - 1)\n")
	emit("					" .. V.secretAuth .. "[1] = nil\n")
	emit("					if _prevPack then\n")
	emit("						local _pst = (" .. tostring(baseSalt) .. " * 31 + (regionId - 1) * 1013) % 2147483646 + 1\n")
	emit("						local _pSlots = {1,2,3,4,5,6,7,8,9,10,11,12,13}\n")
	emit("						for _pi = 13, 2, -1 do _pst = (_pst * 16807) % 2147483647; local _pj = (_pst % _pi) + 1; _pSlots[_pi], _pSlots[_pj] = _pSlots[_pj], _pSlots[_pi] end\n")
	emit("						_predComm = _prevPack[_pSlots[11]] or 1337\n")
	emit("					end\n")
	emit("				end\n")
	emit("				_predCommCache[regionId] = _predComm\n")
	emit("			end\n")
	local _passRuntimeState = stateCoupling == "per_instruction" or adversaryTrace
	if profileBuild then emit("			local _profDecodeStart = os.clock()\n") end
	emit("			" .. V.stepRegionDepth .. " = " .. V.stepRegionDepth .. " + 1\n")
	emit("			" .. V.loadedRegion .. " = cReg\n")
	emit("			" .. V.secretAuth .. "[1] = (" .. tostring(baseSalt) .. " * 37 + protoSalt * 1013 + 57) % 2147483647\n")
	emit("			local _microRet, _calcComm, _nextVmState = " .. V.decodeRegion .. "(cReg[7], " .. tostring(baseSalt) .. ", cReg[1], cReg[11], cReg[12], cReg[13], cReg[10], protoKey, transTok, _predComm, " .. V.Bank .. ", (cReg[8] or " .. V.regMap .. "), " .. V.uvTag .. ", K, env, uvs, " .. V.va .. ", " .. V.hostBridge .. ", aluMap, capMap, " .. V.synthStr .. ", cReg, _frameScratch, " .. V.secretAuth .. ", " .. V.vmState .. ", edgeSeal, " .. V.beginInstructionLease .. ", " .. V.endInstructionLease .. ", bc, invokeFn, instanceTicket)\n")
	emit("			" .. V.secretAuth .. "[1] = nil\n")
	emit("			" .. V.stepRegionDepth .. " = " .. V.stepRegionDepth .. " - 1\n")
	emit("			" .. V.loadedRegion .. " = nil\n")
	if profileBuild then emit("\t\t\tif _telemetry then local _p = _telemetry; _p.decodeExecuteMs = (_p.decodeExecuteMs or 0) + (os.clock() - _profDecodeStart) * 1000; _p.decodeExecuteCalls = (_p.decodeExecuteCalls or 0) + 1 end\n") end
	emit("\t\t\tif _nextVmState ~= nil then " .. V.vmState .. " = _nextVmState end\n")
	emit("			if cReg[6] and cReg[6] ~= 0 and _calcComm ~= cReg[6] then\n")
	emit("				" .. V.purgeRegionCache .. "()\n")
	emit("				error(" .. failClosedErr .. ", 0)\n")
	emit("			end\n")
	emit("			local _rPc = cReg[3]\n")
	emit("			if _microRet then\n")
	emit("\t\t\t\tif _microRet[1] then\n")
	emit("\t\t\t\t\t" .. V.isRet .. " = true\n")
	emit("\t\t\t\t\tlocal _opA = _microRet[3] or 0\n")
	emit("\t\t\t\t\tlocal _opB = _microRet[4] or 0\n")
	emit("\t\t\t\t\tlocal _opC = _microRet[5] or 0\n")
	emit("\t\t\t\t\tif _opB and _opB >= 128 then _opB = _opB - 256 end\n")
	emit("\t\t\t\t\tif _microRet[6] then\n")
	emit("\t\t\t\t\t\t" .. V.retTbl .. " = _microRet[6]\n")
	emit("\t\t\t\t\t\t" .. V.retCount .. " = -1\n")
	emit("\t\t\t\t\t\t" .. V.retCountN .. " = _microRet[7] or #_microRet[6]\n")
	emit("\t\t\t\t\telseif _opB == -2 then\n")
	emit("\t\t\t\t\t\t" .. V.retTbl .. " = " .. V.va .. "\n")
	emit("\t\t\t\t\t\t" .. V.retCount .. " = -1\n")
	emit("\t\t\t\t\t\t" .. V.retCountN .. " = (" .. V.va .. " and (" .. V.va .. ".n or #" .. V.va .. ")) or 0\n")
	emit("\t\t\t\t\telseif _opB <= -100 then\n")
	emit("\t\t\t\t\t\tlocal _num = ((-_opB) - 100)\n")
	emit("\t\t\t\t\t\tlocal _res = _retScratch\n")
	emit("\t\t\t\t\t\tlocal _cRMap = cReg[8] or " .. V.regMap .. "\n")
	emit("\t\t\t\t\t\tfor _i = 1, _num do _res[_i] = " .. V.readBank .. "(" .. V.Bank .. ", _cRMap, " .. V.uvTag .. ", _opA + _i - 1) end\n")
	emit("\t\t\t\t\t\tlocal _vaCount = (" .. V.va .. " and (" .. V.va .. ".n or #" .. V.va .. ")) or 0\n")
	emit("\t\t\t\t\t\tfor _vi = 1, _vaCount do _res[_num + _vi] = " .. V.va .. "[_vi] end\n")
	emit("\t\t\t\t\t\t" .. V.retTbl .. " = _res\n")
	emit("\t\t\t\t\t\t" .. V.retCount .. " = -1\n")
	emit("\t\t\t\t\t\t" .. V.retCountN .. " = _num + _vaCount\n")
	emit("\t\t\t\t\telseif _opB == -1 or _opB < _opA then\n")
	emit("\t\t\t\t\t\t" .. V.retCount .. " = 0\n")
	emit("\t\t\t\t\telseif _opB == _opA then\n")
	emit("\t\t\t\t\t\tlocal _cRMap = cReg[8] or " .. V.regMap .. "\n")
	emit("\t\t\t\t\t\t" .. V.retCount .. " = 1\n")
	emit("\t\t\t\t\t\t" .. V.ret1 .. " = " .. V.readBank .. "(" .. V.Bank .. ", _cRMap, " .. V.uvTag .. ", _opA)\n")
	emit("\t\t\t\t\telseif _opB == _opA + 1 then\n")
	emit("\t\t\t\t\t\tlocal _cRMap = cReg[8] or " .. V.regMap .. "\n")
	emit("\t\t\t\t\t\t" .. V.retCount .. " = 2\n")
	emit("\t\t\t\t\t\t" .. V.ret1 .. " = " .. V.readBank .. "(" .. V.Bank .. ", _cRMap, " .. V.uvTag .. ", _opA)\n")
	emit("\t\t\t\t\t\t" .. V.ret2 .. " = " .. V.readBank .. "(" .. V.Bank .. ", _cRMap, " .. V.uvTag .. ", _opA + 1)\n")
	emit("\t\t\t\t\telseif _opB == _opA + 2 then\n")
	emit("\t\t\t\t\t\tlocal _cRMap = cReg[8] or " .. V.regMap .. "\n")
	emit("\t\t\t\t\t\t" .. V.retCount .. " = 3\n")
	emit("\t\t\t\t\t\t" .. V.ret1 .. " = " .. V.readBank .. "(" .. V.Bank .. ", _cRMap, " .. V.uvTag .. ", _opA)\n")
	emit("\t\t\t\t\t\t" .. V.ret2 .. " = " .. V.readBank .. "(" .. V.Bank .. ", _cRMap, " .. V.uvTag .. ", _opA + 1)\n")
	emit("\t\t\t\t\t\t" .. V.ret3 .. " = " .. V.readBank .. "(" .. V.Bank .. ", _cRMap, " .. V.uvTag .. ", _opA + 2)\n")
	emit("\t\t\t\t\telse\n")
	emit("\t\t\t\t\t\tlocal _num = (_opB - _opA) + 1\n")
	emit("\t\t\t\t\t\tlocal _res = _retScratch\n")
	emit("\t\t\t\t\t\tlocal _cRMap = cReg[8] or " .. V.regMap .. "\n")
	emit("\t\t\t\t\t\tfor _i = 1, _num do _res[_i] = " .. V.readBank .. "(" .. V.Bank .. ", _cRMap, " .. V.uvTag .. ", _opA + _i - 1) end\n")
	emit("\t\t\t\t\t\t" .. V.retTbl .. " = _res\n")
	emit("\t\t\t\t\t\t" .. V.retCount .. " = -1\n")
	emit("\t\t\t\t\t\t" .. V.retCountN .. " = _num\n")
	emit("\t\t\t\t\tend\n")
	emit("\t\t\t\telseif _microRet[2] then\n")
	emit("\t\t\t\t\tlocal _jmpId = cReg[4] or 0\n")
	emit("\t\t\t\t\tif _jmpId and _jmpId > 0 then\n")
	emit("\t\t\t\t\t\tif _jmpId <= cReg[1] then\n")
	emit("\t\t\t\t\t\t\t_rPc = cReg[2] - 2\n")
	emit("\t\t\t\t\t\telse\n")
	emit("\t\t\t\t\t\t\t_rPc = cReg[3] + 2\n")
	emit("\t\t\t\t\t\tend\n")
	emit("\t\t\t\t\telse\n")
	emit("\t\t\t\t\t\t_rPc = cReg[3]\n")
	emit("\t\t\t\t\tend\n")
	emit("\t\t\t\telse\n")
	emit("\t\t\t\t\t_rPc = cReg[3]\n")
	emit("\t\t\t\tend\n")
	emit("\t\t\telse\n")
	emit("\t\t\t\t_rPc = cReg[3]\n")
	emit("\t\t\tend\n\n")
	emit("\t\t\tlocal _outcome = 1\n")
	emit("\t\t\tif " .. V.isRet .. " then\n")
	emit("\t\t\t\t_outcome = 5\n")
	emit("\t\t\telseif _rPc == cReg[3] then\n")
	emit("\t\t\t\t_outcome = 6\n")
	emit("\t\t\telseif _rPc < cReg[2] then\n")
	emit("\t\t\t\t_outcome = 4\n")
	emit("\t\t\telseif _rPc > cReg[3] then\n")
	emit("\t\t\t\t_outcome = 3\n")
	emit("\t\t\telse\n")
	emit("\t\t\t\t_outcome = 0\n")
	emit("\t\t\tend\n\n")
	emit("			if _outcome == 0 then error(" .. failClosedErr .. ", 0) end\n\n")
	emit("\t\t\tlocal _decOutcome, _decTargetId, _nextState = " .. V.resolveCont .. "(cReg, _outcome, " .. V.vmState .. ")\n")
	if stateCoupling == "amortized_bb" then
		-- Reuse the resolver's existing state- and outcome-bound token instead
		-- of running another mixer on every region visit.
		emit("\t\t\t" .. V.vmState .. " = _nextState or " .. V.vmState .. "\n")
	end
	emit("			if _decOutcome == 5 or " .. V.isRet .. " then\n")
	emit("				" .. V.isRet .. " = true\n")
	emit("				return nil, nil, nil\n")
	emit("			end\n")
	emit("			if _decTargetId and _decTargetId > 0 then\n")
	emit("				local _transToken = (_decTargetId * 1337 + " .. tostring(baseSalt) .. " * 31 + (protoKey[1] or 17) * 53 + (protoKey[2] or 31) * 17 + 101) % 65536\n")
	emit("				local _nextEdgeSeal = (_decTargetId * 1013 + ((_nextState or 0) * 31) + _decOutcome * 17 + " .. tostring((baseSalt * 13 + 37) % 65536) .. ") % 65536\n")
	-- Seal 0 is reserved as the tampered/no-seal sentinel: a raw value of 0 here
	-- would false-positive the fail-closed branch-transition checks on a valid build.
	emit("				if _nextEdgeSeal == 0 then _nextEdgeSeal = 1 end\n")
	emit("				" .. V.lastEdgeSeal .. " = _nextEdgeSeal\n")
	emit("				" .. V.lastAllowedRegionId .. " = _decTargetId\n" ..
				"				" .. V.stepExpectedRegion .. "(_decTargetId)\n" ..
				"				return _decTargetId, _transToken, _nextEdgeSeal\n")
	emit("			else\n")
	emit("				return nil, nil, nil\n")
	emit("			end\n")
	emit("		end\n\n")

	emit("		local " .. V.curId .. ", " .. V.curTok .. ", " .. V.curSeal .. " = 1, _initTransToken, " .. tostring(initSealNum) .. "\n")
	emit("		local _dbgStepCount = 0\n")
	emit("		while " .. V.curId .. " and not " .. V.isRet .. " do\n")
	emit("			if _G and _G.__ZERO_DEBUG_STEP then\n")
	emit("				_dbgStepCount = _dbgStepCount + 1\n")
	emit("				if _dbgStepCount % 100 == 0 or _dbgStepCount < 20 then\n")
	emit("					print('[STEP #' .. tostring(_dbgStepCount) .. '] region=' .. tostring(" .. V.curId .. "))\n")
	emit("				end\n")
	emit("				if _dbgStepCount > 10000 then\n")
	emit("					print('[STEP LIMIT REACHED IN TEST]')\n")
	emit("					break\n")
	emit("				end\n")
	emit("			end\n")
	emit("			local _nextId, _nextTok, _nextSeal = " .. V.stepRegion .. "(" .. V.curId .. ", " .. V.curTok .. ", " .. V.curSeal .. ")\n")
	emit("			" .. V.curId .. ", " .. V.curTok .. ", " .. V.curSeal .. " = _nextId, _nextTok, _nextSeal\n")
	emit("		end\n\n")
	emit("		if " .. V.isRet .. " then\n")
	emit("			" .. V.vmActive .. " = " .. V.vmActive .. " - 1\n")
	emit("			if type(_dynK) == 'table' then for _k in pairs(_dynK) do _dynK[_k] = nil end end\n")
	emit("			if type(_dynKRing) == 'table' then for _k in pairs(_dynKRing) do _dynKRing[_k] = nil end end\n")
	emit("			if type(_dynKRef) == 'table' then for _k in pairs(_dynKRef) do _dynKRef[_k] = nil end end\n")
	emit("			if " .. V.retCount .. " == 0 then return end\n")
	emit("			if " .. V.retCount .. " == 1 then return " .. V.ret1 .. " end\n")
	emit("			if " .. V.retCount .. " == 2 then return " .. V.ret1 .. ", " .. V.ret2 .. " end\n")
	emit("			if " .. V.retCount .. " == 3 then return " .. V.ret1 .. ", " .. V.ret2 .. ", " .. V.ret3 .. " end\n")
	emit("			return " .. V.packUnpack .. "(" .. V.retTbl .. ", 1, " .. V.retCountN .. ")\n")
	emit("		end\n")
	emit("		" .. V.vmActive .. " = " .. V.vmActive .. " - 1\n")
	emit("		if type(_dynK) == 'table' then for _k in pairs(_dynK) do _dynK[_k] = nil end end\n")
	emit("		if type(_dynKRing) == 'table' then for _k in pairs(_dynKRing) do _dynKRing[_k] = nil end end\n")
	emit("		if type(_dynKRef) == 'table' then for _k in pairs(_dynKRef) do _dynKRef[_k] = nil end end\n")
	emit("		return\n")
	emit("	end\n")

	if profileBuild then
		emit([=[
	local function legacyExecutor()
		if _G and _G[]=] .. V.kProf .. [=[] then
			_G[]=] .. V.kProf .. [=[].legacyExecutions = (_G[]=] .. V.kProf .. [=[].legacyExecutions or 0) + 1
			_G[]=] .. V.kProf .. [=[].legacyStreamReads = (_G[]=] .. V.kProf .. [=[].legacyStreamReads or 0) + 1
		end
	end
]=])
	end

	if adversaryTrace then
		emit("	local function " .. V.pcallForwarder .. "(ok, ...)\n")
		emit("		return ok, select(\"#\", ...), { ... }\n")
		emit("	end\n")
		emit("	" .. V.outerVM .. " = function(bc, K, env, uvs, instanceTicket, invokeFn, vargs, ...)\n")
		emit("		local _prevBc, _prevK, _frameDepth, _frameK = " .. V.pushFrame .. "(bc, K, " .. V.secretAuth .. ", invokeFn, instanceTicket, uvs)\n		K = _frameK\n")
		emit("		local _prevStepDepth = " .. V.stepRegionDepth .. "\n")
		emit("		local _prevLoadedReg = " .. V.loadedRegion .. "\n")
		emit("		local _prevEdgeSeal = " .. V.lastEdgeSeal .. "\n")
		emit("		local _prevAllowedReg = " .. V.lastAllowedRegionId .. "\n")
		emit("		local _prevExpReg = " .. V.activeFrameExpectedRegion .. "\n")
		emit("		local _prevFrameTicket = " .. V.activeFrameTicket .. "\n")
		emit("		local _prevActiveConst = " .. V.activeConsumerConst .. "\n")
		emit("		local _prevActiveReg = " .. V.activeConsumerReg .. "\n")
		emit("		local _prevActiveNode = " .. V.activeConsumerNode .. "\n")
		emit("		_vmCallDepth = _vmCallDepth + 1\n")
		emit("		local _hookOk, _hookErr\n")
		emit("		if _telemetry and _telemetry.__ADVERSARY_TRACE then\n")
		emit("			_hookOk, _hookErr = pcall(_telemetry.__ADVERSARY_TRACE, 0, 0, 0, 0, 0, 0, _vmCallDepth)\n")
		emit("		else\n")
		emit("			_hookOk = true\n")
		emit("		end\n")
		emit("		local _ok, _n, _res\n")
		emit("		if _hookOk then\n")
		emit("			_ok, _n, _res = " .. V.pcallForwarder .. "(pcall(" .. V.rawOuterVM .. ", bc, K, env, uvs, instanceTicket, invokeFn, vargs, ...))\n")
		emit("		else\n")
		emit("			_ok, _n, _res = false, 1, { _hookErr }\n")
		emit("		end\n")
		emit("		_vmCallDepth = _vmCallDepth - 1\n")
		emit("		" .. V.popFrame .. "(_prevBc, _prevK, " .. V.secretAuth .. ", _frameDepth)\n")
		emit("		" .. V.stepRegionDepth .. " = _prevStepDepth\n")
		emit("		" .. V.loadedRegion .. " = _prevLoadedReg\n")
		emit("		" .. V.lastEdgeSeal .. " = _prevEdgeSeal\n")
		emit("		" .. V.lastAllowedRegionId .. " = _prevAllowedReg\n")
		emit("		" .. V.activeFrameExpectedRegion .. " = _prevExpReg\n")
		emit("		" .. V.activeFrameTicket .. " = _prevFrameTicket\n")
		emit("		" .. V.activeConsumerConst .. " = _prevActiveConst\n")
		emit("		" .. V.activeConsumerReg .. " = _prevActiveReg\n")
		emit("		" .. V.activeConsumerNode .. " = _prevActiveNode\n")
		emit("		if not _hookOk then error(_hookErr, 0) end\n")
		emit("		if not _ok then error(_res[1], 0) end\n")
		emit("		local _unp = unpack or (table and table.unpack)\n")
		emit("		return _unp(_res, 1, _n)\n")
		emit("	end\n")
	else
		emit("	local function " .. V.pcallForwarder .. "(ok, ...)\n")
		emit("		return ok, select(\"#\", ...), { ... }\n")
		emit("	end\n")
		emit("	" .. V.outerVM .. " = function(bc, K, env, uvs, instanceTicket, invokeFn, vargs, ...)\n")
		emit("		local _prevBc, _prevK, _frameDepth, _frameK = " .. V.pushFrame .. "(bc, K, " .. V.secretAuth .. ", invokeFn, instanceTicket, uvs)\n		K = _frameK\n")
		emit("		local _prevStepDepth = " .. V.stepRegionDepth .. "\n")
		emit("		local _prevLoadedReg = " .. V.loadedRegion .. "\n")
		emit("		local _prevEdgeSeal = " .. V.lastEdgeSeal .. "\n")
		emit("		local _prevAllowedReg = " .. V.lastAllowedRegionId .. "\n")
		emit("		local _prevExpReg = " .. V.activeFrameExpectedRegion .. "\n")
		emit("		local _prevFrameTicket = " .. V.activeFrameTicket .. "\n")
		emit("		local _prevActiveConst = " .. V.activeConsumerConst .. "\n")
		emit("		local _prevActiveReg = " .. V.activeConsumerReg .. "\n")
		emit("		local _prevActiveNode = " .. V.activeConsumerNode .. "\n")
		emit("		local _ok, _n, _res = " .. V.pcallForwarder .. "(pcall(" .. V.rawOuterVM .. ", bc, K, env, uvs, instanceTicket, invokeFn, vargs, ...))\n")
		emit("		" .. V.popFrame .. "(_prevBc, _prevK, " .. V.secretAuth .. ", _frameDepth)\n")
		emit("		" .. V.stepRegionDepth .. " = _prevStepDepth\n")
		emit("		" .. V.loadedRegion .. " = _prevLoadedReg\n")
		emit("		" .. V.lastEdgeSeal .. " = _prevEdgeSeal\n")
		emit("		" .. V.lastAllowedRegionId .. " = _prevAllowedReg\n")
		emit("		" .. V.activeFrameExpectedRegion .. " = _prevExpReg\n")
		emit("		" .. V.activeFrameTicket .. " = _prevFrameTicket\n")
		emit("		" .. V.activeConsumerConst .. " = _prevActiveConst\n")
		emit("		" .. V.activeConsumerReg .. " = _prevActiveReg\n")
		emit("		" .. V.activeConsumerNode .. " = _prevActiveNode\n")
		emit("		if not _ok then error(_res[1], 0) end\n")
		emit("		local _unp = unpack or (table and table.unpack)\n")
		emit("		return _unp(_res, 1, _n)\n")
		emit("	end\n")
	end

	local topMetaArr = {}
	topMetaArr[metaSlots[1]] = tostring((topProtoSalt + baseSalt * 17) % 65536)
	topMetaArr[metaSlots[2]] = "0"
	topMetaArr[metaSlots[3]] = tostring(((topDispatchMode * 32 + topLayout * 4 + topKeyMode) + baseSalt * 19) % 65536)
	topMetaArr[metaSlots[4]] = tostring(((topRegMul * 256 + topRegOffset) + baseSalt * 23) % 65536)
	topMetaArr[metaSlots[5]] = tostring((rawByteLen + baseSalt * 29) % 65536)
	local topMetaPart = "{ " .. table.concat(topMetaArr, ", ") .. " }"
	local topCodePart = (isProduction and '""') or ('"' .. (codeStr or "") .. '"')
	local topRegionsPart = (type(encodedRegions) == "string" and encodedRegions) or "{}"
	local topBcTable
	if bcLayout == 1 then
		topBcTable = "{ [1] = " .. topMetaPart .. ", [2] = {}, [3] = " .. topCodePart .. ", [4] = " .. topRegionsPart .. " }"
	elseif bcLayout == 2 then
		topBcTable = "{ [1] = {}, [2] = " .. topCodePart .. ", [3] = " .. topMetaPart .. ", [4] = " .. topRegionsPart .. " }"
	else
		topBcTable = "{ [1] = " .. topMetaPart .. ", [2] = " .. topCodePart .. ", [3] = {}, [4] = " .. topRegionsPart .. " }"
	end

	local topEffectiveChildIndices = topChildIndices or "{}"
	if isLazyChildMaterialization or (profile and (profile.formatVersion == "vNext" or profile.instructionFormat == "vNext")) then
		topEffectiveChildIndices = "{}"
	end
	topBcTable = topBcTable:sub(1, -2) .. ", [6] = " .. topEffectiveChildIndices .. ", [26] = " .. serializeSitePolicies(topSitePolicies) .. " }"

	emit([=[
	local ]=] .. V.topK .. [=[;
	]=] .. V.topK .. [=[ = ]=] .. kStr .. [=[;
	]=] .. V.topBc .. [=[ = (function() local _b = ]=] .. topBcTable .. [=[; return _b end)();
	local ]=] .. V.topEnv .. [=[ = (]=] .. V.isType .. [=[(]=] .. V.gEnv .. [=[, 2) and setmetatable({}, { __index = ]=] .. V.gEnv .. [=[ })) or {}
	]=])

	-- Seal all prototypes/constants/regions before handing control to the payload.
	-- Kept outside the opcode path; subsequent runtime state still uses region commitments.
	local initialContainer = assert((loadstring or load)("return {" .. topBcTable .. "," .. kStr .. "}"))()
	local sealA, sealB = ContainerSeal.digest(initialContainer)
	emit("	local _sealA, _sealB = (" .. ContainerSeal.runtime .. ")({" .. V.topBc .. "," .. V.topK .. "})\n")
	emit("	local _sealDiff = (((_sealA - " .. string.format("%.0f", sealA) .. ") * 65599 + (_sealB - " .. string.format("%.0f", sealB) .. ") * 31) % 4294967291)\n")
	emit("	if not (_sealDiff == 0) then return error(\"[ZeroLua:C03#IntegrityFault]\", 0); end;\n")

	-- Both checksum lanes recover actual key-schedule inputs. Removing the diagnostic
	-- branch cannot restore keys for a modified container. No additional hot-path scan.
	-- P9: the byte-state base is rebuilt from the attestation accumulator instead of
	-- `sealA + (baseSalt - sealA)`, so no literal reconstructs a seed on its own.
	emit("	_integritySalt = ((" .. opaqueSeedExpr(baseSalt, 2147483647) .. " + _sealDiff) % 2147483647)\n")
	emit("	_integrityEntropy = ((" .. opaqueSeedExpr(buildEntropy, 2147483629) .. " + _sealDiff) % 2147483629)\n")
	emit("	" .. V.topKey .. " = " .. V.deriveKey .. "(" .. opaqueSeedExpr(topProtoSalt, 131072) .. "," .. opaqueSeedExpr(rawByteLen, 131072) .. ")\n")
	emit("	" .. V.topKLen .. " = #" .. V.topKey .. "\n")

	-- Decoy Honeypot Trap (misleading regex and AST dumpers with poison)

	emit("	local " .. V.decoy .. " = function(...)\n		local " .. V.decoyTrap .. " = { ... }\n		if #" .. V.decoyTrap .. " > 100 then error(\"[ZeroLua Debug] Decoy trap limit exceeded\", 0) end\n	end;\n")

	local entryLaunchStyle = (profile and profile.entryLaunchStyle) or ((baseSalt % 5) + 1)
	if profileBuild then
		-- Audit builds expose the selected family only through the existing profiler
		-- channel. Production output contains neither this field nor the profiler name.
		emit("	if _telemetry then _telemetry.entryLaunchStyle = " .. tostring(entryLaunchStyle) .. " end;\n")
		local pSeed = (profile and (profile.rawSeed or profile.seed)) or (keyMaterial and keyMaterial.seed) or 1337
		emit("	if _telemetry then _telemetry.provenanceSeed = " .. tostring(pSeed) .. " end;\n")
	end
	local rootTicketPass = "(((" .. tostring((_closureRootSeal - 1337) % 65536) .. " + 1337 + _sealDiff) % 65536))"
	local rootArgs = V.topBc .. ", " .. V.topK .. ", " .. V.topEnv .. ", {}, " .. rootTicketPass .. ", " .. tostring(_rootLaunchMarker) .. ", nil, ..."
	if entryLaunchStyle == 1 then

		emit("	local " .. V.proxy .. " = setmetatable({ [1] = " .. V.outerVM .. " }, { __call = function(t, ...)\n		return t[1](...)\n	end });\n")
		emit("	return " .. V.proxy .. "(" .. rootArgs .. ")\nend)(...)\n")
	elseif entryLaunchStyle == 2 then

		emit("	local " .. V.wrap .. " = (coroutine and coroutine.wrap) or function(f) return f end;\n")
		emit("	return " .. V.wrap .. "(function(...)\n		return " .. V.outerVM .. "(...)\n	end)(" .. rootArgs .. ")\nend)(...)\n")
	elseif entryLaunchStyle == 3 then

		emit("	local function " .. V.curry .. "(f)\n		return function(...)\n			return f(...)\n		end\n	end;\n")
		emit("	return " .. V.curry .. "(" .. V.outerVM .. ")(" .. rootArgs .. ")\nend)(...)\n")
	elseif entryLaunchStyle == 4 then

		local topSaltVal = tostring((topProtoSalt + baseSalt * 17) % 65536)
		emit("	local " .. V.dispatchTbl .. " = { [" .. topSaltVal .. "] = " .. V.outerVM .. " };\n")
		emit("	return " .. V.dispatchTbl .. "[" .. topSaltVal .. "](" .. rootArgs .. ")\nend)(...)\n")
	else

		emit("	local " .. V.idxProxy .. " = setmetatable({}, { __index = function(_, _)\n		return " .. V.outerVM .. "\n	end });\n")
		emit("	return " .. V.idxProxy .. "[1](" .. rootArgs .. ")\nend)(...)\n")
	end

	return table.concat(parts)
end

return VMRuntime







