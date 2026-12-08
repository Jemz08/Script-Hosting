local DispatchLayout = require("zerolua.compiler.dispatch_layout")
local GraphIntegrity = require("zerolua.compiler.graph_integrity")
-- This Script is Part of the Zero Lua Obfuscator v4.0
--
-- region_decoder.lua
--
-- Runtime Chained Rolling-State Stream Unwinder for Zero Lua v4.0.
-- Sequentially decodes context-dependent micro-op byte streams.

local RegionDecoder = {}

function RegionDecoder.decodeRegionStream(stream, baseSalt, regionIdx, codecMode, contextKey, regionState, regDomain, protoKey, chainToken, predCommitment)
	codecMode = codecMode or 1
	contextKey = contextKey or 13
	regionState = regionState or 0
	regDomain = regDomain or 1
	protoKey = protoKey or { 17, 31, 53, 97 }
	local _pkLen = #protoKey; if _pkLen == 0 then protoKey = { 17, 31, 53, 97 }; _pkLen = 4 end
	chainToken = chainToken or ((regionIdx * 1337 + baseSalt * 31 + (protoKey[1] or 17) * 53 + (protoKey[2] or 31) * 17 + 101) % 65536)
	local layoutMode = ((regDomain * 3 + codecMode * 5 + regionState * 7) % 8)
	local nodes = {}
	local _rawBytesScratch = {}
	local rolling = (baseSalt * 17 + regionIdx * 31 + contextKey * 19 + regionState * 13 + codecMode * 29 + (chainToken % 256) * 7) % 256
	local nodeIdx = 1

	local i = 1
	local streamLen = (stream and #stream) or 0
	local _wire = GraphIntegrity.beginWireCommitment(baseSalt, regionIdx, codecMode, contextKey, regionState, regDomain, protoKey, chainToken, predCommitment, streamLen)
	while i <= streamLen do
		local _rawBytesLen = 0
		for bIdx = 1, 10 do
			local enc = stream[i]
			if not enc then break end
			local pkByte = protoKey[((bIdx + regionIdx - 1) % _pkLen) + 1] or 17
			local bVal = (enc - rolling * 37 - baseSalt * 13 - contextKey * 7 - bIdx * 19 - codecMode * 11 - pkByte * 17) % 256
			_wire = GraphIntegrity.absorbWireByte(_wire, enc, bVal)
			_rawBytesScratch[bIdx] = bVal
			_rawBytesLen = bIdx
			rolling = (rolling * 53 + enc * 17 + bVal * 7 + nodeIdx * 11 + regionState * 3 + pkByte * 13) % 256
			i = i + 1
		end

		if _rawBytesLen == 10 then
			local c, pa, d_lo, d_hi, s1_lo, s1_hi, s2_lo, s2_hi, pb_lo, pb_hi
			if layoutMode == 1 then
				pa, c, s1_lo, s1_hi, d_lo, d_hi, pb_lo, pb_hi, s2_lo, s2_hi =
					_rawBytesScratch[1], _rawBytesScratch[2], _rawBytesScratch[3], _rawBytesScratch[4], _rawBytesScratch[5], _rawBytesScratch[6], _rawBytesScratch[7], _rawBytesScratch[8], _rawBytesScratch[9], _rawBytesScratch[10]
			elseif layoutMode == 2 then
				d_lo, d_hi, c, pa, s2_lo, s2_hi, s1_lo, s1_hi, pb_lo, pb_hi =
					_rawBytesScratch[1], _rawBytesScratch[2], _rawBytesScratch[3], _rawBytesScratch[4], _rawBytesScratch[5], _rawBytesScratch[6], _rawBytesScratch[7], _rawBytesScratch[8], _rawBytesScratch[9], _rawBytesScratch[10]
			elseif layoutMode == 3 then
				s1_lo, s1_hi, s2_lo, s2_hi, pb_lo, pb_hi, d_lo, d_hi, c, pa =
					_rawBytesScratch[1], _rawBytesScratch[2], _rawBytesScratch[3], _rawBytesScratch[4], _rawBytesScratch[5], _rawBytesScratch[6], _rawBytesScratch[7], _rawBytesScratch[8], _rawBytesScratch[9], _rawBytesScratch[10]
			elseif layoutMode == 4 then
				pb_lo, pb_hi, pa, c, d_lo, d_hi, s1_lo, s1_hi, s2_lo, s2_hi =
					_rawBytesScratch[1], _rawBytesScratch[2], _rawBytesScratch[3], _rawBytesScratch[4], _rawBytesScratch[5], _rawBytesScratch[6], _rawBytesScratch[7], _rawBytesScratch[8], _rawBytesScratch[9], _rawBytesScratch[10]
			elseif layoutMode == 5 then
				s2_lo, s2_hi, d_lo, d_hi, s1_lo, s1_hi, c, pa, pb_lo, pb_hi =
					_rawBytesScratch[1], _rawBytesScratch[2], _rawBytesScratch[3], _rawBytesScratch[4], _rawBytesScratch[5], _rawBytesScratch[6], _rawBytesScratch[7], _rawBytesScratch[8], _rawBytesScratch[9], _rawBytesScratch[10]
			elseif layoutMode == 6 then
				d_lo, d_hi, s1_lo, s1_hi, pb_lo, pb_hi, c, pa, s2_lo, s2_hi =
					_rawBytesScratch[1], _rawBytesScratch[2], _rawBytesScratch[3], _rawBytesScratch[4], _rawBytesScratch[5], _rawBytesScratch[6], _rawBytesScratch[7], _rawBytesScratch[8], _rawBytesScratch[9], _rawBytesScratch[10]
			elseif layoutMode == 7 then
				pa, c, pb_lo, pb_hi, s2_lo, s2_hi, d_lo, d_hi, s1_lo, s1_hi =
					_rawBytesScratch[1], _rawBytesScratch[2], _rawBytesScratch[3], _rawBytesScratch[4], _rawBytesScratch[5], _rawBytesScratch[6], _rawBytesScratch[7], _rawBytesScratch[8], _rawBytesScratch[9], _rawBytesScratch[10]
			else
				c, pa, d_lo, d_hi, s1_lo, s1_hi, s2_lo, s2_hi, pb_lo, pb_hi =
					_rawBytesScratch[1], _rawBytesScratch[2], _rawBytesScratch[3], _rawBytesScratch[4], _rawBytesScratch[5], _rawBytesScratch[6], _rawBytesScratch[7], _rawBytesScratch[8], _rawBytesScratch[9], _rawBytesScratch[10]
			end

			local mopA = ((contextKey % 7) * 2 + 1)
			local mopB = (contextKey * 3 + regionIdx * 5) % 16
			local invA = (mopA == 1 and 1) or (mopA == 3 and 11) or (mopA == 5 and 13) or (mopA == 7 and 7) or (mopA == 9 and 9) or (mopA == 11 and 3) or (mopA == 13 and 5) or 15
			local c_dec = ((c - mopB + 160) * invA) % 16
			if c_dec == 0 then c_dec = 16 end
			c = c_dec

			local d = d_lo + d_hi * 256
			if d >= 32768 then d = d - 65536 end
			local s1 = s1_lo + s1_hi * 256
			if s1 >= 32768 then s1 = s1 - 65536 end
			local s2 = s2_lo + s2_hi * 256
			if s2 >= 32768 then s2 = s2 - 65536 end
			local pb = pb_lo + pb_hi * 256
			if pb >= 32768 then pb = pb - 65536 end

			table.insert(nodes, { c, d, s1, s2, pa, pb })
			nodeIdx = nodeIdx + 1
		else
			break
		end
	end

	return nodes, GraphIntegrity.finishWireCommitment(_wire)
end

function RegionDecoder.generateRuntimeDecoder()
	local generated = [=[(function()
		local _rawBytesScratch = {}
		local _hasBuf = (buffer ~= nil and buffer.create ~= nil and buffer.readu8 ~= nil and buffer.writeu8 ~= nil)
		local _workBuf = _hasBuf and buffer.create(10) or nil
		local _wRead = _hasBuf and buffer.readu8 or nil
		local _wWrite = _hasBuf and buffer.writeu8 or nil

		return function(stream, baseSalt, regionIdx, codecMode, contextKey, regionState, regDomain, protoKey, chainToken, predCommitment)
		codecMode = codecMode or 1
		contextKey = contextKey or 13
		regionState = regionState or 0
		regDomain = regDomain or 1
		protoKey = protoKey or { 17, 31, 53, 97 }
		local _pkLen = #protoKey; if _pkLen == 0 then protoKey = { 17, 31, 53, 97 }; _pkLen = 4 end
		chainToken = chainToken or ((regionIdx * 1337 + baseSalt * 31 + (protoKey[1] or 17) * 53 + (protoKey[2] or 31) * 17 + 101) % 65536)
		local layoutMode = ((regDomain * 3 + codecMode * 5 + regionState * 7) % 8)
		local nodes = {}
		local rolling = (baseSalt * 17 + regionIdx * 31 + contextKey * 19 + regionState * 13 + codecMode * 29 + (chainToken % 256) * 7) % 256
		local nodeIdx = 1
		local i = 1
		local streamLen = (stream and #stream) or 0

		local _mA = ((contextKey % 7) * 2 + 1)
		local _mB = (contextKey * 3 + regionIdx * 5) % 16
		local _invA = (_mA == 1 and 1) or (_mA == 3 and 11) or (_mA == 5 and 13) or (_mA == 7 and 7) or (_mA == 9 and 9) or (_mA == 11 and 3) or (_mA == 13 and 5) or 15
		@WIRE_INIT@

		if _hasBuf and streamLen >= 10 then
			while i <= streamLen do
				for bIdx = 1, 10 do
					local enc = stream[i]
					if not enc then break end
					local pkByte = protoKey[((bIdx + regionIdx - 1) % _pkLen) + 1] or 17
					local bVal = (enc - rolling * 37 - baseSalt * 13 - contextKey * 7 - bIdx * 19 - codecMode * 11 - pkByte * 17) % 256
					@WIRE_STEP@
					_wWrite(_workBuf, bIdx - 1, bVal)
					rolling = (rolling * 53 + enc * 17 + bVal * 7 + nodeIdx * 11 + regionState * 3 + pkByte * 13) % 256
					i = i + 1
				end
				if i - 1 >= 10 * nodeIdx then
					local b1, b2, b3, b4, b5, b6, b7, b8, b9, b10 =
						_wRead(_workBuf, 0), _wRead(_workBuf, 1), _wRead(_workBuf, 2), _wRead(_workBuf, 3), _wRead(_workBuf, 4),
						_wRead(_workBuf, 5), _wRead(_workBuf, 6), _wRead(_workBuf, 7), _wRead(_workBuf, 8), _wRead(_workBuf, 9)
					local c, pa, d_lo, d_hi, s1_lo, s1_hi, s2_lo, s2_hi, pb_lo, pb_hi
					if layoutMode == 1 then
						pa, c, s1_lo, s1_hi, d_lo, d_hi, pb_lo, pb_hi, s2_lo, s2_hi = b1, b2, b3, b4, b5, b6, b7, b8, b9, b10
					elseif layoutMode == 2 then
						d_lo, d_hi, c, pa, s2_lo, s2_hi, s1_lo, s1_hi, pb_lo, pb_hi = b1, b2, b3, b4, b5, b6, b7, b8, b9, b10
					elseif layoutMode == 3 then
						s1_lo, s1_hi, s2_lo, s2_hi, pb_lo, pb_hi, d_lo, d_hi, c, pa = b1, b2, b3, b4, b5, b6, b7, b8, b9, b10
					elseif layoutMode == 4 then
						pb_lo, pb_hi, pa, c, d_lo, d_hi, s1_lo, s1_hi, s2_lo, s2_hi = b1, b2, b3, b4, b5, b6, b7, b8, b9, b10
					elseif layoutMode == 5 then
						s2_lo, s2_hi, d_lo, d_hi, s1_lo, s1_hi, c, pa, pb_lo, pb_hi = b1, b2, b3, b4, b5, b6, b7, b8, b9, b10
					elseif layoutMode == 6 then
						d_lo, d_hi, s1_lo, s1_hi, pb_lo, pb_hi, c, pa, s2_lo, s2_hi = b1, b2, b3, b4, b5, b6, b7, b8, b9, b10
					elseif layoutMode == 7 then
						pa, c, pb_lo, pb_hi, s2_lo, s2_hi, d_lo, d_hi, s1_lo, s1_hi = b1, b2, b3, b4, b5, b6, b7, b8, b9, b10
					else
						c, pa, d_lo, d_hi, s1_lo, s1_hi, s2_lo, s2_hi, pb_lo, pb_hi = b1, b2, b3, b4, b5, b6, b7, b8, b9, b10
					end
					local _c_dec = ((c - _mB + 160) * _invA) % 16
					if _c_dec == 0 then _c_dec = 16 end
					c = _c_dec

					local d = d_lo + d_hi * 256; if d >= 32768 then d = d - 65536 end
					local s1 = s1_lo + s1_hi * 256; if s1 >= 32768 then s1 = s1 - 65536 end
					local s2 = s2_lo + s2_hi * 256; if s2 >= 32768 then s2 = s2 - 65536 end
					local pb = pb_lo + pb_hi * 256; if pb >= 32768 then pb = pb - 65536 end
					nodes[nodeIdx] = { c, d, s1, s2, pa, pb }
					nodeIdx = nodeIdx + 1
				else
					break
				end
			end
			@WIRE_FINISH@
			return nodes, _calcComm
		end
		while i <= streamLen do
			local _rawBytesLen = 0
			for bIdx = 1, 10 do
				local enc = stream[i]
				if not enc then break end
				local pkByte = protoKey[((bIdx + regionIdx - 1) % _pkLen) + 1] or 17
				local bVal = (enc - rolling * 37 - baseSalt * 13 - contextKey * 7 - bIdx * 19 - codecMode * 11 - pkByte * 17) % 256
					@WIRE_STEP@
				_rawBytesScratch[bIdx] = bVal
				_rawBytesLen = bIdx
				rolling = (rolling * 53 + enc * 17 + bVal * 7 + nodeIdx * 11 + regionState * 3 + pkByte * 13) % 256
				i = i + 1
			end
			if _rawBytesLen == 10 then
				local c, pa, d_lo, d_hi, s1_lo, s1_hi, s2_lo, s2_hi, pb_lo, pb_hi
				if layoutMode == 1 then
					pa, c, s1_lo, s1_hi, d_lo, d_hi, pb_lo, pb_hi, s2_lo, s2_hi =
						_rawBytesScratch[1], _rawBytesScratch[2], _rawBytesScratch[3], _rawBytesScratch[4], _rawBytesScratch[5], _rawBytesScratch[6], _rawBytesScratch[7], _rawBytesScratch[8], _rawBytesScratch[9], _rawBytesScratch[10]
				elseif layoutMode == 2 then
					d_lo, d_hi, c, pa, s2_lo, s2_hi, s1_lo, s1_hi, pb_lo, pb_hi =
						_rawBytesScratch[1], _rawBytesScratch[2], _rawBytesScratch[3], _rawBytesScratch[4], _rawBytesScratch[5], _rawBytesScratch[6], _rawBytesScratch[7], _rawBytesScratch[8], _rawBytesScratch[9], _rawBytesScratch[10]
				elseif layoutMode == 3 then
					s1_lo, s1_hi, s2_lo, s2_hi, pb_lo, pb_hi, d_lo, d_hi, c, pa =
						_rawBytesScratch[1], _rawBytesScratch[2], _rawBytesScratch[3], _rawBytesScratch[4], _rawBytesScratch[5], _rawBytesScratch[6], _rawBytesScratch[7], _rawBytesScratch[8], _rawBytesScratch[9], _rawBytesScratch[10]
				elseif layoutMode == 4 then
					pb_lo, pb_hi, pa, c, d_lo, d_hi, s1_lo, s1_hi, s2_lo, s2_hi =
						_rawBytesScratch[1], _rawBytesScratch[2], _rawBytesScratch[3], _rawBytesScratch[4], _rawBytesScratch[5], _rawBytesScratch[6], _rawBytesScratch[7], _rawBytesScratch[8], _rawBytesScratch[9], _rawBytesScratch[10]
				elseif layoutMode == 5 then
					s2_lo, s2_hi, d_lo, d_hi, s1_lo, s1_hi, c, pa, pb_lo, pb_hi =
						_rawBytesScratch[1], _rawBytesScratch[2], _rawBytesScratch[3], _rawBytesScratch[4], _rawBytesScratch[5], _rawBytesScratch[6], _rawBytesScratch[7], _rawBytesScratch[8], _rawBytesScratch[9], _rawBytesScratch[10]
				elseif layoutMode == 6 then
					d_lo, d_hi, s1_lo, s1_hi, pb_lo, pb_hi, c, pa, s2_lo, s2_hi =
						_rawBytesScratch[1], _rawBytesScratch[2], _rawBytesScratch[3], _rawBytesScratch[4], _rawBytesScratch[5], _rawBytesScratch[6], _rawBytesScratch[7], _rawBytesScratch[8], _rawBytesScratch[9], _rawBytesScratch[10]
				elseif layoutMode == 7 then
					pa, c, pb_lo, pb_hi, s2_lo, s2_hi, d_lo, d_hi, s1_lo, s1_hi =
						_rawBytesScratch[1], _rawBytesScratch[2], _rawBytesScratch[3], _rawBytesScratch[4], _rawBytesScratch[5], _rawBytesScratch[6], _rawBytesScratch[7], _rawBytesScratch[8], _rawBytesScratch[9], _rawBytesScratch[10]
				else
					c, pa, d_lo, d_hi, s1_lo, s1_hi, s2_lo, s2_hi, pb_lo, pb_hi =
						_rawBytesScratch[1], _rawBytesScratch[2], _rawBytesScratch[3], _rawBytesScratch[4], _rawBytesScratch[5], _rawBytesScratch[6], _rawBytesScratch[7], _rawBytesScratch[8], _rawBytesScratch[9], _rawBytesScratch[10]
				end
				local _c_dec = ((c - _mB + 160) * _invA) % 16
				if _c_dec == 0 then _c_dec = 16 end
				c = _c_dec
				local d = d_lo + d_hi * 256
				if d >= 32768 then d = d - 65536 end
				local s1 = s1_lo + s1_hi * 256
				if s1 >= 32768 then s1 = s1 - 65536 end
				local s2 = s2_lo + s2_hi * 256
				if s2 >= 32768 then s2 = s2 - 65536 end
				local pb = pb_lo + pb_hi * 256
				if pb >= 32768 then pb = pb - 65536 end
				nodes[nodeIdx] = { c, d, s1, s2, pa, pb }
				nodeIdx = nodeIdx + 1
			else
				break
			end
		end
		@WIRE_FINISH@
		return nodes, _calcComm
	end
end)()]=]
	generated = generated:gsub("@WIRE_INIT@", function() return GraphIntegrity.generateWireInitializer() end)
	generated = generated:gsub("@WIRE_STEP@", function() return GraphIntegrity.generateWireByteStep("enc", "bVal") end)
	generated = generated:gsub("@WIRE_FINISH@", function() return GraphIntegrity.generateWireFinish() end)
	return generated
end

function RegionDecoder.generateRuntimeFusedExecutor(isProduction, readBankName, writeBankName, microOpMap, layoutSeed, stateCoupling, adversaryTrace, profileBuild, leakageAudit, preferInline, usedMicroTokens, attestDeltaStr, formatVersion, opMap, grammarFamily, canonicalProviderName, canonicalByteDecoderName, frameScratchBeginHookName, frameScratchEndHookName, dispatchArch)
	grammarFamily = grammarFamily or 1
	if formatVersion == "vNext" then
		return RegionDecoder.generateRuntimeVNextExecutor(isProduction, readBankName, writeBankName, layoutSeed, opMap, attestDeltaStr, grammarFamily, canonicalProviderName, canonicalByteDecoderName, frameScratchBeginHookName, frameScratchEndHookName)
	end
	local rBank = readBankName or "_readBank"
	local wBank = writeBankName or "_writeBank"

	local mop1  = (microOpMap and microOpMap[1]) or 1
	local mop2  = (microOpMap and microOpMap[2]) or 2
	local mop3  = (microOpMap and microOpMap[3]) or 3
	local mop4  = (microOpMap and microOpMap[4]) or 4
	local mop5  = (microOpMap and microOpMap[5]) or 5
	local mop6  = (microOpMap and microOpMap[6]) or 6
	local mop7  = (microOpMap and microOpMap[7]) or 7
	local mop8  = (microOpMap and microOpMap[8]) or 8
	local mop9  = (microOpMap and microOpMap[9]) or 9
	local mop10 = (microOpMap and microOpMap[10]) or 10
	local mop11 = (microOpMap and microOpMap[11]) or 11
	local mop12 = (microOpMap and microOpMap[12]) or 12
	local mop14 = (microOpMap and microOpMap[14]) or 14
	local mop15 = (microOpMap and microOpMap[15]) or 15
	local perInstructionState = stateCoupling == "per_instruction"
	local needsRuntimeState = perInstructionState or adversaryTrace
	local auditArg = needsRuntimeState and ", runtimeVmState" or ""
	local stateMul = (((layoutSeed or 17) * 2 + 101) % 251) * 2 + 1
	local stateSnippet = perInstructionState and ([=[
					runtimeVmState = ((runtimeVmState or 0) * %d + c * 131 + _d16 * 17 + _s1_16 * 7 + _s2_16 * 3 + regionIdx * 43 + _curNi * 29 + pa * 11) %% 65521
]=]):format(stateMul) or ""
	local traceSnippet = adversaryTrace and [=[
					if _G and _G.__ADVERSARY_TRACE then
						_G.__ADVERSARY_TRACE(c, _d16, _s1_16, _s2_16, regionIdx * 65536 + _curNi, runtimeVmState or 0, _vmCallDepth or 0)
					end
]=] or ""
	local profileNames = {
		[mop1] = "READ_MOVE_UPVALUE", [mop2] = "WRITE_MOVE", [mop3] = "LOADK_CONSTANT",
		[mop4] = "CAPABILITY_CALL", [mop5] = "COPY", [mop6] = "ADD_MUL_MOD_ALU",
		[mop7] = "COPY", [mop8] = "GETTABLE", [mop9] = "SETTABLE",
		[mop10] = "CALL", [mop11] = "RETURN", [mop12] = "FORLOOP_BRANCH", [mop14] = "COPY",
		[mop15] = "DIRECT_ALU",
	}
	local profileEntries = {}
	for tok, name in pairs(profileNames) do
		profileEntries[#profileEntries + 1] = "[" .. tostring(tok) .. ']="' .. name .. '"'
	end
	local profileDecl = profileBuild and ("local _profMicroNames={" .. table.concat(profileEntries, ",") .. "}\n") or ""
	local profileSnippet = profileBuild and [=[
					if _telemetry then
						local _zp = _telemetry
						local _pn = _profMicroNames[c] or tostring(c)
						_zp.dispatches = (_zp.dispatches or 0) + 1
						_zp.stateTransitions = (_zp.stateTransitions or 0) + 1
						_zp.opCounts = _zp.opCounts or {}
						_zp.opCounts[_pn] = (_zp.opCounts[_pn] or 0) + 1
					end
]=] or ""
	local leakagePreSnippet = leakageAudit and (perInstructionState and [=[
					local _auditA = (_d16 + (runtimeVmState or 0) * 17 + regionIdx * 31 + _curNi * 13) % 65536
					local _auditPayload = { tok=c, rawOp=(c * 29 + regionIdx * 17) % 256, rawA=_auditA, rawB=(_s1_16 + contextKey * 11) % 65536, rawC=(_s2_16 + regionState * 7) % 65536, opA=_d16, opB=_s1_16, opC=_s2_16, dip=regionIdx*65536+_curNi, vmState=runtimeVmState or 0, handler=_profMicroNames and _profMicroNames[c] or tostring(c) }
					if _telemetry and _telemetry.__LEAKAGE_OBSERVE then _telemetry.__LEAKAGE_OBSERVE("A", _auditPayload); _G.__LEAKAGE_OBSERVE("B", _auditPayload); _G.__LEAKAGE_OBSERVE("C", _auditPayload); _G.__LEAKAGE_OBSERVE("D", _auditPayload) end
]=] or [=[
					local _auditA = _d16
					local _auditPayload = { tok=c, rawOp=c, rawA=_auditA, rawB=_s1_16, rawC=_s2_16, opA=_auditA, opB=_s1_16, opC=_s2_16, dip=regionIdx*65536+_curNi, vmState=runtimeVmState or 0, handler=_profMicroNames and _profMicroNames[c] or tostring(c) }
					if _telemetry and _telemetry.__LEAKAGE_OBSERVE then _telemetry.__LEAKAGE_OBSERVE("A", _auditPayload); _G.__LEAKAGE_OBSERVE("B", _auditPayload); _G.__LEAKAGE_OBSERVE("C", _auditPayload); _G.__LEAKAGE_OBSERVE("D", _auditPayload) end
]=]) or ""
	local leakagePostSnippet = leakageAudit and [=[
					if _G and _G.__LEAKAGE_OBSERVE then
						_auditPayload.result = _S[_d16]
						_auditPayload.nextIp = regionIdx*65536+_curNi+1
						_auditPayload.vmState = runtimeVmState or 0
						_G.__LEAKAGE_OBSERVE("E", _auditPayload); _G.__LEAKAGE_OBSERVE("F", _auditPayload)
					end
]=] or ""

	local recordTraceInRuntime = (not isProduction or profileBuild or adversaryTrace)
	local traceParts = {}
	for byteIdx = 1, 10 do
		traceParts[#traceParts + 1] = ("_trace[_traceHigh + %d] = (_rawByte%d + _maskWord) %% 256"):format(byteIdx, byteIdx)
	end
	local traceRecording = recordTraceInRuntime and (table.concat(traceParts, "\n") .. "\n_traceHigh = _traceHigh + 10\n") or ""
	local traceStart = recordTraceInRuntime and "local _trace, _traceHigh = {}, 0\nlocal _maskWord = (contextKey * 37 + baseSalt * 13 + chainToken * 11 + 59) % 256\n" or ""
	local traceStore = recordTraceInRuntime and [=[
		if currentRegion then
			currentRegion[19] = _trace
			currentRegion[20] = _traceHigh
			currentRegion[21] = _calcComm
			if table.freeze then pcall(table.freeze, _trace) end
		end
]=] or ""
	local checkCommitment = [=[
		if currentRegion and currentRegion[6] ~= nil and _calcComm ~= currentRegion[6] then
			error("[ZeroLua Debug] fail-closed Invariant Violation: Region wire integrity mismatch", 0)
			return nil, _calcComm, runtimeVmState
		end
]=]
	-- Decode directly into raw scalar slots. Fold wire integrity into the same
	-- consumption path before handlers interpret their own operand bytes.
	local scalarDecodeParts = {}
	local scalarSetupParts = {
		"local _decodeBase = (baseSalt * 13 + contextKey * 7 + codecMode * 11 + ((" .. (attestDeltaStr or "0") .. ") * 17)) % 256\n",
		"local _rollingRegion = regionState * 3\n",
	}
	for byteIdx = 1, 10 do
		scalarSetupParts[#scalarSetupParts + 1] =
			("local _pk%d = protoKey[((%d + regionIdx - 1) %% _pkLen) + 1] or 17\n"):format(byteIdx, byteIdx)
		scalarDecodeParts[#scalarDecodeParts + 1] = (
			"local _enc%d = stream[i + %d]; if _enc%d == nil then break end\n"
			.. "b%d = (_enc%d - rolling * 37 - _decodeBase - %d * 19 - _pk%d * 17) %% 256\n"
			.. GraphIntegrity.generateWireByteStep("_enc" .. byteIdx, "b" .. byteIdx):gsub("%%", "%%%%") .. "\n"
			.. "rolling = (rolling * 53 + _enc%d * 17 + b%d * 7 + nodeIdx * 11 + _rollingRegion + _pk%d * 13) %% 256\n"
		):format(byteIdx, byteIdx - 1, byteIdx, byteIdx, byteIdx, byteIdx, byteIdx, byteIdx, byteIdx, byteIdx)
	end
	local scalarSetup = table.concat(scalarSetupParts)
	local scalarDecode = table.concat(scalarDecodeParts)
	local inlinedDecoderGetters = [=[
		local dst, src, s1, s2, pa, pb, _pb16, src1, src2, bankDst
		if layoutMode == 1 then
			pa = _rawByte1
			dst = (_rawByte5 + _rawByte6 * 256) % 65536
			src = (_rawByte3 + _rawByte4 * 256) % 65536
			s1 = src; s2 = (_rawByte9 + _rawByte10 * 256) % 65536
			_pb16 = (_rawByte7 + _rawByte8 * 256) % 65536
		elseif layoutMode == 2 then
			pa = _rawByte4
			dst = (_rawByte1 + _rawByte2 * 256) % 65536
			src = (_rawByte7 + _rawByte8 * 256) % 65536
			s1 = src; s2 = (_rawByte5 + _rawByte6 * 256) % 65536
			_pb16 = (_rawByte9 + _rawByte10 * 256) % 65536
		elseif layoutMode == 3 then
			pa = _rawByte10
			dst = (_rawByte7 + _rawByte8 * 256) % 65536
			src = (_rawByte1 + _rawByte2 * 256) % 65536
			s1 = src; s2 = (_rawByte3 + _rawByte4 * 256) % 65536
			_pb16 = (_rawByte5 + _rawByte6 * 256) % 65536
		elseif layoutMode == 4 then
			pa = _rawByte3
			dst = (_rawByte5 + _rawByte6 * 256) % 65536
			src = (_rawByte7 + _rawByte8 * 256) % 65536
			s1 = src; s2 = (_rawByte9 + _rawByte10 * 256) % 65536
			_pb16 = (_rawByte1 + _rawByte2 * 256) % 65536
		elseif layoutMode == 5 then
			pa = _rawByte8
			dst = (_rawByte3 + _rawByte4 * 256) % 65536
			src = (_rawByte5 + _rawByte6 * 256) % 65536
			s1 = src; s2 = (_rawByte1 + _rawByte2 * 256) % 65536
			_pb16 = (_rawByte9 + _rawByte10 * 256) % 65536
		elseif layoutMode == 6 then
			pa = _rawByte8
			dst = (_rawByte1 + _rawByte2 * 256) % 65536
			src = (_rawByte3 + _rawByte4 * 256) % 65536
			s1 = src; s2 = (_rawByte9 + _rawByte10 * 256) % 65536
			_pb16 = (_rawByte5 + _rawByte6 * 256) % 65536
		elseif layoutMode == 7 then
			pa = _rawByte1
			dst = (_rawByte7 + _rawByte8 * 256) % 65536
			src = (_rawByte9 + _rawByte10 * 256) % 65536
			s1 = src; s2 = (_rawByte5 + _rawByte6 * 256) % 65536
			_pb16 = (_rawByte3 + _rawByte4 * 256) % 65536
		else
			pa = _rawByte2
			dst = (_rawByte3 + _rawByte4 * 256) % 65536
			src = (_rawByte5 + _rawByte6 * 256) % 65536
			s1 = src; s2 = (_rawByte7 + _rawByte8 * 256) % 65536
			_pb16 = (_rawByte9 + _rawByte10 * 256) % 65536
		end
		pb = _pb16; bankDst = _pb16; src1 = s1; src2 = s2
	]=]

	local auditOperands = (needsRuntimeState or leakageAudit) and (inlinedDecoderGetters .. "local _d16, _s1_16, _s2_16 = dst, s1, s2\n") or ""

	local handlerSpecs = {
			{ id = mop1, args = "_ni", body = inlinedDecoderGetters .. [=[
				if pa == 10 then
					]=] .. wBank .. [=[(bank, regMap, uvTag, dst, ]=] .. rBank .. [=[(bank, regMap, uvTag, src))
				elseif pa == 3 then
					]=] .. wBank .. [=[(bank, regMap, uvTag, dst, src ~= 0, nodeIdx)
				elseif pa == 4 then
					for _r = dst, src do ]=] .. wBank .. [=[(bank, regMap, uvTag, _r, nil, nodeIdx) end
				elseif pa == 9 then
					local p = (type(regMap) == "table" and regMap[dst]) or (type(regMap) == "function" and regMap(dst)) or (dst + 1)
					local cell = bank[p]
					if type(cell) == "table" and _rawget(cell, uvTag) then bank[p] = _rawget(cell, 1) end
				elseif pa == 7 then
					local cell = uvs and uvs[src + 1]
					]=] .. wBank .. [=[(bank, regMap, uvTag, dst, cell and cell[1])
				elseif pa == 8 then
					local cell = uvs and uvs[src + 1]
					if cell then _rawset(cell, 1, ]=] .. rBank .. [=[(bank, regMap, uvTag, dst)) end
				else
					_scratchHigh = (dst > _scratchHigh and dst) or _scratchHigh; _S[dst] = (]=] .. rBank .. [=[(bank, regMap, uvTag, src))
				end
]=] },

			{ id = mop2, args = "_ni", body = inlinedDecoderGetters .. [=[
				]=] .. wBank .. [=[(bank, regMap, uvTag, dst, _S[src])
]=] },

			{ id = mop3, args = "_ni", body = inlinedDecoderGetters .. [=[
				local kIdx = (s1 + s2 * 256) + 1
				local _cNonce = (regionIdx * 1013 + _ni * 31 + kIdx * 997 + contextKey * 17 + 5381) % 65536
				local value = hostBridge(constCap, K, kIdx, regionIdx, _ni, _cNonce, _cs())
				_scratchHigh = (dst > _scratchHigh and dst) or _scratchHigh; _S[dst] = (value)
				if bankDst ~= 0 then ]=] .. wBank .. [=[(bank, regMap, uvTag, bankDst - 1, value) end
]=] },

			{ id = mop4, args = "_ni", body = inlinedDecoderGetters .. [=[
				if s1 >= 32768 then s1 = s1 - 65536 end
				if s2 >= 32768 then s2 = s2 - 65536 end
				if pb >= 32768 then pb = pb - 65536 end
				if pa > 0 then
					if pa == invokeCap then
						local res = hostBridge(invokeCap, dst, s1, s2, bank, regMap, uvTag, va, pb, _cs())
						if res and res[1] then retState = res;  end
					elseif pa == closureCap then
						hostBridge(closureCap, dst, s1, s2, bank, regMap, uvTag, va, pb, _ni, _cs())
					elseif pa == resolveEnvCap then
						local kIdx = (s1 + s2 * 256) + 1
						local _cNonce = (regionIdx * 1013 + _ni * 31 + kIdx * 997 + contextKey * 17 + 5381) % 65536
						hostBridge(resolveEnvCap, dst, kIdx, _cNonce, bank, regMap, uvTag, _ni, _cs())
					elseif pa == varargCap then
						hostBridge(varargCap, dst, s1, s2, bank, regMap, uvTag, va, pb, _cs())
					elseif pa == constCap then
						local kIdx = (s1 + s2 * 256) + 1
						local _cNonce = (regionIdx * 1013 + _ni * 31 + kIdx * 997 + contextKey * 17 + 5381) % 65536
						_scratchHigh = (dst > _scratchHigh and dst) or _scratchHigh; _S[dst] = (hostBridge(constCap, K, kIdx, regionIdx, _ni, _cNonce, _cs()))
					elseif pa == setEnvCap then
						local kIdx = (s1 + s2 * 256) + 1
						local _cNonce = (regionIdx * 1013 + _ni * 31 + kIdx * 997 + contextKey * 17 + 5381) % 65536
						local val = ]=] .. rBank .. [=[(bank, regMap, uvTag, dst)
						hostBridge(setEnvCap, val, kIdx, _cNonce, _ni, _cs())
					elseif pa == newTableCap then
						hostBridge(newTableCap, dst, 0, 0, bank, regMap, uvTag, nil, nil, nil, _cs())
					end
				else
					_scratchHigh = (dst > _scratchHigh and dst) or _scratchHigh; _S[dst] = (nil)
				end
]=] },

			{ id = mop5, isCopyScratch = true },
			{ id = mop7, isCopyScratch = true },
			{ id = mop14, isCopyScratch = true },

			{ id = mop6, args = "_ni", body = inlinedDecoderGetters .. [=[
				local b = _S[s1]
				local cVal = (s2 > 0 and _S[s2]) or 0
				local kernel = (currentRegion and currentRegion[9] and currentRegion[9][pa]) or (aluMap and aluMap[pa])
				if kernel then
					_scratchHigh = (dst > _scratchHigh and dst) or _scratchHigh; _S[dst] = (kernel(b, cVal))
				else
					error("[ZeroLua Debug] fail-closed Invariant Violation: Missing kernel for fused ALU op pa=" .. tostring(pa), 0)
				end
]=] },

			{ id = mop15, args = "_ni", body = inlinedDecoderGetters .. [=[
				local b = ]=] .. rBank .. [=[(bank, regMap, uvTag, src1)
				local cVal
				if _pb16 == 1 then
					local _kIdx = src2 + 1
					local _cNonce = (regionIdx * 1013 + _ni * 31 + _kIdx * 997 + contextKey * 17 + 5381) % 65536
					cVal = hostBridge(constCap, K, _kIdx, regionIdx, _ni, _cNonce, _cs())
				else
					cVal = ]=] .. rBank .. [=[(bank, regMap, uvTag, src2)
				end
				local kernel = (currentRegion and currentRegion[9] and currentRegion[9][pa]) or (aluMap and aluMap[pa])
				if not kernel then error("[ZeroLua Debug] fail-closed Invariant Violation: Missing kernel for fused op pa=" .. tostring(pa), 0) end
				]=] .. wBank .. [=[(bank, regMap, uvTag, dst, kernel(b, cVal))
]=] },

			{ id = mop8, args = "_ni", body = inlinedDecoderGetters .. [=[
				local tbl = _S[s1]
				local key = _S[s2]
				if tbl == nil then error("[ZeroLua Index Fault] Attempt to index nil table", 0) end
				_scratchHigh = (dst > _scratchHigh and dst) or _scratchHigh; _S[dst] = (tbl[key])
]=] },

			{ id = mop9, args = "_ni", body = inlinedDecoderGetters .. [=[
				local tbl = _S[dst]
				local key = _S[s1]
				local val = _S[s2]
				if tbl == nil then error("[ZeroLua Mutate Fault] Attempt to set field on nil table", 0) end
				tbl[key] = val
]=] },

			{ id = mop10, args = "_ni", body = inlinedDecoderGetters .. [=[
				if s1 >= 32768 then s1 = s1 - 65536 end
				if s2 >= 32768 then s2 = s2 - 65536 end
				if pb >= 32768 then pb = pb - 65536 end
				if pa == invokeCap then
					local res = hostBridge(invokeCap, dst, s1, s2, bank, regMap, uvTag, va, pb, _cs())
					if res and res[1] then retState = res end
				elseif pa == closureCap then
					hostBridge(closureCap, dst, s1, s2, bank, regMap, uvTag, va, pb, _ni, _cs())
				elseif pa == resolveEnvCap then
					local kIdx = (s1 + s2 * 256) + 1
					local _cNonce = (regionIdx * 1013 + _ni * 31 + kIdx * 997 + contextKey * 17 + 5381) % 65536
					hostBridge(resolveEnvCap, dst, kIdx, _cNonce, bank, regMap, uvTag, _ni, _cs())
				elseif pa == varargCap then
					local res = hostBridge(varargCap, dst, s1, s2, bank, regMap, uvTag, va, pb, _cs())
					if res and res[1] then retState = res end
				elseif pa == setEnvCap then
					local kIdx = (s1 + s2 * 256) + 1
					local _cNonce = (regionIdx * 1013 + _ni * 31 + kIdx * 997 + contextKey * 17 + 5381) % 65536
					local val = ]=] .. rBank .. [=[(bank, regMap, uvTag, dst)
					hostBridge(setEnvCap, val, kIdx, _cNonce, _ni, _cs())
				end
]=] },

			{ id = mop11, args = "_ni", body = inlinedDecoderGetters .. [=[
				if s1 >= 32768 then s1 = s1 - 65536 end
				if s2 >= 32768 then s2 = s2 - 65536 end
				retState = { true, false, dst, s1, s2 }
]=] },

			{ id = mop12, args = "_ni", body = inlinedDecoderGetters .. [=[
				if pb >= 32768 then pb = pb - 65536 end
				local cond = false
				if pa == 0 then
					cond = true
				elseif pa == 4 then
					local idx = _S[s1]
					local limit = _S[s2]
					local step = ]=] .. rBank .. [=[(bank, regMap, uvTag, pb + 2)
					cond = (step > 0 and idx <= limit) or (step <= 0 and idx >= limit)
					if cond then ]=] .. wBank .. [=[(bank, regMap, uvTag, pb + 3, idx) end
				else
					local b = _S[s1]
					local cVal = _S[s2]
					local matched = false
					if pa == 1 then matched = (b == cVal)
					elseif pa == 2 then matched = (b < cVal)
					elseif pa == 3 then matched = (b <= cVal) end
					cond = (matched == (pb ~= 0))
				end
				_scratchHigh = (dst > _scratchHigh and dst) or _scratchHigh; _S[dst] = (cond)
				retState = { false, cond }
]=] },
		}

	local layoutFragments = DispatchLayout.generate(layoutSeed, preferInline, usedMicroTokens, handlerSpecs, dispatchArch)
	
	local replaySnippet = recordTraceInRuntime and ([=[
		local _maskWord = (contextKey * 37 + baseSalt * 13 + chainToken * 11 + 59) % 256
		local _trace = currentRegion and currentRegion[19]
		local _traceHigh = currentRegion and currentRegion[20]
		if _trace then
			if _traceHigh ~= streamLen then error("[ZeroLua Debug] fail-closed Invariant Violation: Cached wire length mismatch", 0); return end
			]=] .. (profileBuild and "if _G and _G._telemetry then _G._telemetry.traceHit = (_G._telemetry.traceHit or 0) + 1 end\n			" or "") .. [=[
			local nodeIdx = 1
			for _idx = 1, _traceHigh, 10 do
				local _safeIdx = _idx
				for _b = 1, 10 do
					local enc = stream[_idx + _b - 1]
					local bVal = (_trace[_safeIdx + _b - 1] - _maskWord + 256) % 256
					@WIRE_STEP@
					_rawBytesScratch[_b] = bVal
				end
				_rawByte1, _rawByte2, _rawByte3, _rawByte4, _rawByte5 = _rawBytesScratch[1], _rawBytesScratch[2], _rawBytesScratch[3], _rawBytesScratch[4], _rawBytesScratch[5]
				_rawByte6, _rawByte7, _rawByte8, _rawByte9, _rawByte10 = _rawBytesScratch[6], _rawBytesScratch[7], _rawBytesScratch[8], _rawBytesScratch[9], _rawBytesScratch[10]
				local _rawC
				if layoutMode == 1 then _rawC = _rawBytesScratch[2]
				elseif layoutMode == 2 then _rawC = _rawBytesScratch[3]
				elseif layoutMode == 3 then _rawC = _rawBytesScratch[9]
				elseif layoutMode == 4 then _rawC = _rawBytesScratch[4]
				elseif layoutMode == 5 then _rawC = _rawBytesScratch[7]
				elseif layoutMode == 6 then _rawC = _rawBytesScratch[7]
				elseif layoutMode == 7 then _rawC = _rawBytesScratch[2]
				else _rawC = _rawBytesScratch[1] end
				local c = ((_rawC - _mB + 160) * _invA) % 16
				if c == 0 then c = 16 end

				local _curNi = nodeIdx
				nodeIdx = nodeIdx + 1
				if currentRegion then currentRegion[25] = _curNi end

				]=] .. auditOperands .. [=[
				]=] .. stateSnippet .. [=[
				]=] .. traceSnippet .. [=[
				]=] .. profileSnippet .. [=[
				]=] .. leakagePreSnippet .. [=[
				]=] .. layoutFragments.dispatch1 .. [=[
				]=] .. leakagePostSnippet .. [=[
				if currentRegion then currentRegion[25] = 0 end
			end
			if currentRegion then currentRegion[25] = nil end
			if frameScratch then for _k = 1, _scratchHigh do frameScratch[_k] = nil end; _scratchHigh = 0 end
			@WIRE_FINISH@
			]=] .. checkCommitment .. [=[
			return retState, _calcComm, runtimeVmState
		end
]=]) or ""

	local generated = [=[(function()
		local _rawBytesScratch = {}
		]=] .. profileDecl .. [=[
		-- Wire validation is folded into byte consumption below.

		return function(stream, baseSalt, regionIdx, codecMode, contextKey, regionState, regDomain, protoKey, chainToken, predCommitment, bank, regMap, uvTag, K, env, uvs, va, hostBridge, aluMap, capMap, synthStr, currentRegion, frameScratch, execSecret]=] .. auditArg .. [=[)
		codecMode = codecMode or 1
		contextKey = contextKey or 13
		regionState = regionState or 0
		regDomain = regDomain or 1
		protoKey = protoKey or { 17, 31, 53, 97 }
		local _pkLen = #protoKey; if _pkLen == 0 then protoKey = { 17, 31, 53, 97 }; _pkLen = 4 end
		chainToken = chainToken or ((regionIdx * 1337 + baseSalt * 31 + (protoKey[1] or 17) * 53 + (protoKey[2] or 31) * 17 + 101) % 65536)
		local layoutMode = ((regDomain * 3 + codecMode * 5 + regionState * 7) % 8)
		local rolling = (baseSalt * 17 + regionIdx * 31 + contextKey * 19 + regionState * 13 + codecMode * 29 + (chainToken % 256) * 7 + ((]=] .. (attestDeltaStr or "0") .. [=[) * 11)) % 256
		if (]=] .. (attestDeltaStr or "0") .. [=[) ~= 0 then
			error("[ZeroLua Debug] fail-closed Invariant Violation: Integrity attestation mismatch", 0)
		end
		local nodeIdx = 1
		local i = 1
		local streamLen = (stream and #stream) or 0

		if currentRegion and currentRegion[6] ~= nil and streamLen % 10 ~= 0 then
			error("[ZeroLua Debug] fail-closed Invariant Violation: Truncated region wire", 0)
			return
		end
		@WIRE_INIT@

		local _S = frameScratch or {}
		
		local _mA = ((contextKey % 7) * 2 + 1)
		local _mB = (contextKey * 3 + regionIdx * 5) % 16
		local _invA = (_mA == 1 and 1) or (_mA == 3 and 11) or (_mA == 5 and 13) or (_mA == 7 and 7) or (_mA == 9 and 9) or (_mA == 11 and 3) or (_mA == 13 and 5) or 15
		local _scratchHigh = 0
		local retState = nil
		local _rawByte1, _rawByte2, _rawByte3, _rawByte4, _rawByte5
		local _rawByte6, _rawByte7, _rawByte8, _rawByte9, _rawByte10
		local _rawget = rawget
		local _rawset = rawset

		local constCap      = (capMap and capMap[5]) or 5
		local invokeCap     = (capMap and capMap[1]) or 1
		local closureCap    = (capMap and capMap[2]) or 2
		local resolveEnvCap = (capMap and capMap[3]) or 3
		local varargCap     = (capMap and capMap[4]) or 4
		local setEnvCap     = (capMap and capMap[6]) or 6
		local newTableCap   = (capMap and capMap[7]) or 7

		local function _cs()
			local s = execSecret
			return s
		end

		]=] .. layoutFragments.subengines .. [=[
		]=] .. replaySnippet .. [=[
		]=] .. traceStart .. [=[

		if streamLen >= 10 then
			]=] .. scalarSetup .. [=[
			while i <= streamLen do
				if i + 9 > streamLen then break end
				local b1, b2, b3, b4, b5, b6, b7, b8, b9, b10
				]=] .. scalarDecode .. [=[
				i = i + 10
				if i - 1 >= 10 * nodeIdx then
					_rawByte1 = b1; _rawByte2 = b2; _rawByte3 = b3; _rawByte4 = b4; _rawByte5 = b5
					_rawByte6 = b6; _rawByte7 = b7; _rawByte8 = b8; _rawByte9 = b9; _rawByte10 = b10
					local _rawC
					if layoutMode == 1 then _rawC = b2
					elseif layoutMode == 2 then _rawC = b3
					elseif layoutMode == 3 then _rawC = b9
					elseif layoutMode == 4 then _rawC = b4
					elseif layoutMode == 5 then _rawC = b7
					elseif layoutMode == 6 then _rawC = b7
					elseif layoutMode == 7 then _rawC = b2
					else _rawC = b1 end
					local c = ((_rawC - _mB + 160) * _invA) % 16
					if c == 0 then c = 16 end
					]=] .. traceRecording .. [=[
					local _curNi = nodeIdx
					nodeIdx = nodeIdx + 1
					if currentRegion then currentRegion[25] = _curNi end

					]=] .. auditOperands .. [=[
				]=] .. stateSnippet .. [=[
					]=] .. traceSnippet .. [=[
					]=] .. profileSnippet .. [=[
					]=] .. leakagePreSnippet .. [=[
					]=] .. layoutFragments.dispatch1 .. [=[
					]=] .. leakagePostSnippet .. [=[
					if currentRegion then currentRegion[25] = 0 end
				else
					break
				end
			end
			if currentRegion then currentRegion[25] = nil end
			@WIRE_FINISH@
		]=] .. checkCommitment .. [=[
		]=] .. traceStore .. [=[
			if frameScratch then for _k = 1, _scratchHigh do frameScratch[_k] = nil end; _scratchHigh = 0 end
			return retState, _calcComm, runtimeVmState
		end

		while i <= streamLen do
			local _rawBytesLen = 0
			for bIdx = 1, 10 do
				local enc = stream[i]
				if not enc then break end
				local pkByte = protoKey[((bIdx + regionIdx - 1) % _pkLen) + 1] or 17
				local bVal = (enc - rolling * 37 - baseSalt * 13 - contextKey * 7 - bIdx * 19 - codecMode * 11 - pkByte * 17) % 256
				@WIRE_STEP@
				_rawBytesScratch[bIdx] = bVal
				_rawBytesLen = bIdx
				rolling = (rolling * 53 + enc * 17 + bVal * 7 + nodeIdx * 11 + regionState * 3 + pkByte * 13) % 256
				i = i + 1
			end
			if _rawBytesLen == 10 then
				_rawByte1 = _rawBytesScratch[1]; _rawByte2 = _rawBytesScratch[2]; _rawByte3 = _rawBytesScratch[3]; _rawByte4 = _rawBytesScratch[4]; _rawByte5 = _rawBytesScratch[5]
				_rawByte6 = _rawBytesScratch[6]; _rawByte7 = _rawBytesScratch[7]; _rawByte8 = _rawBytesScratch[8]; _rawByte9 = _rawBytesScratch[9]; _rawByte10 = _rawBytesScratch[10]
				local _rawC
				if layoutMode == 1 then _rawC = _rawBytesScratch[2]
				elseif layoutMode == 2 then _rawC = _rawBytesScratch[3]
				elseif layoutMode == 3 then _rawC = _rawBytesScratch[9]
				elseif layoutMode == 4 then _rawC = _rawBytesScratch[4]
				elseif layoutMode == 5 then _rawC = _rawBytesScratch[7]
				elseif layoutMode == 6 then _rawC = _rawBytesScratch[7]
				elseif layoutMode == 7 then _rawC = _rawBytesScratch[2]
				else _rawC = _rawBytesScratch[1] end
				local c = ((_rawC - _mB + 160) * _invA) % 16
				if c == 0 then c = 16 end
				]=] .. traceRecording .. [=[
				local _curNi = nodeIdx
				nodeIdx = nodeIdx + 1
				if currentRegion then currentRegion[25] = _curNi end

				]=] .. auditOperands .. [=[
				]=] .. stateSnippet .. [=[
				]=] .. traceSnippet .. [=[
				]=] .. profileSnippet .. [=[
				]=] .. leakagePreSnippet .. [=[
				]=] .. layoutFragments.dispatch2 .. [=[
				]=] .. leakagePostSnippet .. [=[
				if currentRegion then currentRegion[25] = 0 end
			else
				break
			end
		end
		if currentRegion then currentRegion[25] = nil end
		@WIRE_FINISH@
		]=] .. checkCommitment .. [=[
		]=] .. traceStore .. [=[
		if frameScratch then for _k = 1, _scratchHigh do frameScratch[_k] = nil end; _scratchHigh = 0 end
		return retState, _calcComm, runtimeVmState
	end
end)()]=]
	generated = generated:gsub("@WIRE_INIT@", function() return GraphIntegrity.generateWireInitializer() end)
	generated = generated:gsub("@WIRE_STEP@", function() return GraphIntegrity.generateWireByteStep("enc", "bVal") end)
	generated = generated:gsub("@WIRE_FINISH@", function() return GraphIntegrity.generateWireFinish() end)
	return generated
end

function RegionDecoder.decodeRegionStreamVNext(stream, baseSalt, regionIdx, codecMode, contextKey, regionState, regDomain, protoKey, chainToken, predCommitment, opMap, grammarFamily, chainWord)
	grammarFamily = grammarFamily or 1
	local tagMove = (opMap and opMap["MOVE"]) or 1
	local tagReturn = (opMap and opMap["RETURN"]) or 2
	local tagLoadK = (opMap and opMap["LOADK"]) or 3
	local tagLoadBool = (opMap and opMap["LOADBOOL"]) or 4
	local tagLoadNil = (opMap and opMap["LOADNIL"]) or 5
	local tagGetGlobal = (opMap and opMap["GETGLOBAL"]) or 6
	local tagSetGlobal = (opMap and opMap["SETGLOBAL"]) or 7
	local tagGetUpval = (opMap and opMap["GETUPVAL"]) or 8
	local tagSetUpval = (opMap and opMap["SETUPVAL"]) or 9
	local tagGetTable = (opMap and opMap["GETTABLE"]) or 10
	local tagSetTable = (opMap and opMap["SETTABLE"]) or 11
	local tagNewTable = (opMap and opMap["NEWTABLE"]) or 12
	local tagAluBin = (opMap and opMap["ALU_BIN"]) or 13
	local tagAluUn = (opMap and opMap["ALU_UN"]) or 14
	local tagCall = (opMap and opMap["CALL"]) or 15
	local tagJmp = (opMap and opMap["JMP"]) or 16
	local tagCmpBranch = (opMap and opMap["CMP_BRANCH"]) or 17
	local tagForLoop = (opMap and opMap["FORLOOP"]) or 18
	local tagForPrep = (opMap and opMap["FORPREP"]) or 19
	local tagFusedAdd = (opMap and opMap["FUSED_ADD_IMM"]) or 20
	local tagClosure = (opMap and opMap["CLOSURE"]) or 22
	codecMode = codecMode or 1
	contextKey = contextKey or 13
	regionState = regionState or 0
	regDomain = regDomain or 1
	protoKey = protoKey or { 17, 31, 53, 97 }
	local _pkLen = #protoKey; if _pkLen == 0 then protoKey = { 17, 31, 53, 97 }; _pkLen = 4 end
	chainToken = chainToken or ((regionIdx * 1337 + baseSalt * 31 + (protoKey[1] or 17) * 53 + (protoKey[2] or 31) * 17 + 101) % 65536)

	local instructions = {}
	local _regSeal = (regionIdx * 1013 + baseSalt * 37 + (protoKey[1] or 17) * 53 + (protoKey[2] or 31) * 29 + 101) % 65536
	local Schema = require("zerolua.compiler.instruction_schema_vnext")
	local encM1, encM2, encM3, rolling = Schema.getRegionKeystreamParameters(baseSalt, regionIdx, contextKey, codecMode, regionState, chainToken, _regSeal, grammarFamily)
	local streamLen = (stream and #stream) or 0
	local _wire = GraphIntegrity.beginWireCommitment(baseSalt, regionIdx, codecMode, contextKey, regionState, regDomain, protoKey, chainToken, predCommitment, streamLen, chainWord)
	_wire = (_wire * 65599 + (_regSeal % 4294967291) + 1) % 4294967291
	_wire = (_wire * 65599 + ((grammarFamily or 1) * 257) + 1) % 4294967291

	local i = 1
	local Schema = require("zerolua.compiler.instruction_schema_vnext")
	local _lM1, _lM2, _lOff = Schema.getLaneCoeffs(contextKey, grammarFamily, baseSalt, regionIdx)
	local function readByte(tagVal, pIdx)
		local enc = stream[i]
		if enc == nil then error("[ZeroLua vNext] Truncated instruction stream", 0) end
		local pk = protoKey[((i + regionIdx - 1) % _pkLen) + 1] or 17
		local tweak = (tagVal and pIdx) and ((tagVal * _lM1 + pIdx * _lM2 + _lOff) % 256) or 0
		local raw = (enc - rolling * encM1 - baseSalt * 13 - contextKey * 7 - i * encM2 - codecMode * 11 - pk * encM3 - tweak) % 256
		_wire = (_wire * 65599 + enc * 257 + i * 19 + pk * 17 + 1) % 4294967291
		rolling = (rolling * 53 + enc * 17 + raw * 7 + i * 11 + regionState * 3 + pk * 13 + tweak) % 256
		i = i + 1
		return raw
	end

	while i <= streamLen do
		local tag = readByte()
		if tag == tagMove then -- TAG_MOVE
			local dst, src
			if grammarFamily == 2 then
				src = readByte(tagMove, 1)
				dst = readByte(tagMove, 2)
			else
				dst = readByte(tagMove, 1)
				src = readByte(tagMove, 2)
			end
			table.insert(instructions, { op = "MOVE", dst = dst, src = src })
		elseif tag == tagReturn then -- TAG_RETURN
			local mode = readByte(tagReturn, 1)
			if mode == 0 then
				table.insert(instructions, { op = "RETURN", mode = 0 })
			elseif mode == 1 then
				local reg = readByte(tagReturn, 2)
				table.insert(instructions, { op = "RETURN", mode = 1, reg = reg })
			elseif mode == 2 then
				local reg = readByte(tagReturn, 2)
				local count = readByte(tagReturn, 3)
				table.insert(instructions, { op = "RETURN", mode = 2, reg = reg, count = count })
			elseif mode == 3 then
				table.insert(instructions, { op = "RETURN", mode = 3 })
			else
				error("[ZeroLua vNext] Invalid RETURN mode tag: " .. tostring(mode), 0)
			end
		elseif tag == tagLoadK then -- TAG_LOADK
			local dst, kIdx
			if grammarFamily == 2 then
				dst = readByte(tagLoadK, 1)
				local Schema = require("zerolua.compiler.instruction_schema_vnext")
				kIdx = Schema.decodeVarintU16(readByte, tagLoadK, 2)
			else
				dst = readByte(tagLoadK, 1)
				local kLo = readByte(tagLoadK, 2)
				local kHi = readByte(tagLoadK, 3)
				kIdx = kLo + kHi * 256
			end
			table.insert(instructions, { op = "LOADK", dst = dst, kIdx = kIdx })
		elseif tag == tagLoadBool then -- TAG_LOADBOOL
			local dst = readByte(tagLoadBool, 1)
			local bVal = readByte(tagLoadBool, 2)
			table.insert(instructions, { op = "LOADBOOL", dst = dst, val = (bVal == 1) })
		elseif tag == tagLoadNil then -- TAG_LOADNIL
			local dst = readByte(tagLoadNil, 1)
			local count = readByte(tagLoadNil, 2)
			table.insert(instructions, { op = "LOADNIL", dst = dst, count = count })
		elseif tag == tagGetGlobal then -- TAG_GETGLOBAL
			local dst, kIdx
			if grammarFamily == 2 then
				dst = readByte(tagGetGlobal, 1)
				local Schema = require("zerolua.compiler.instruction_schema_vnext")
				kIdx = Schema.decodeVarintU16(readByte, tagGetGlobal, 2)
			else
				dst = readByte(tagGetGlobal, 1)
				local kLo = readByte(tagGetGlobal, 2)
				local kHi = readByte(tagGetGlobal, 3)
				kIdx = kLo + kHi * 256
			end
			table.insert(instructions, { op = "GETGLOBAL", dst = dst, kIdx = kIdx })
		elseif tag == tagSetGlobal then -- TAG_SETGLOBAL
			local src, kIdx
			if grammarFamily == 2 then
				src = readByte(tagSetGlobal, 1)
				local Schema = require("zerolua.compiler.instruction_schema_vnext")
				kIdx = Schema.decodeVarintU16(readByte, tagSetGlobal, 2)
			else
				src = readByte(tagSetGlobal, 1)
				local kLo = readByte(tagSetGlobal, 2)
				local kHi = readByte(tagSetGlobal, 3)
				kIdx = kLo + kHi * 256
			end
			table.insert(instructions, { op = "SETGLOBAL", src = src, kIdx = kIdx })
		elseif tag == tagGetUpval then -- TAG_GETUPVAL
			local dst = readByte(tagGetUpval, 1)
			local uv = readByte(tagGetUpval, 2)
			table.insert(instructions, { op = "GETUPVAL", dst = dst, uv = uv })
		elseif tag == tagSetUpval then -- TAG_SETUPVAL
			local src = readByte(tagSetUpval, 1)
			local uv = readByte(tagSetUpval, 2)
			table.insert(instructions, { op = "SETUPVAL", src = src, uv = uv })
		elseif tag == tagGetTable then -- TAG_GETTABLE
			local dst = readByte(tagGetTable, 1)
			local tbl = readByte(tagGetTable, 2)
			local key = readByte(tagGetTable, 3)
			table.insert(instructions, { op = "GETTABLE", dst = dst, tbl = tbl, key = key })
		elseif tag == tagSetTable then -- TAG_SETTABLE
			local tbl = readByte(tagSetTable, 1)
			local key = readByte(tagSetTable, 2)
			local val = readByte(tagSetTable, 3)
			table.insert(instructions, { op = "SETTABLE", tbl = tbl, key = key, val = val })
		elseif tag == tagNewTable then -- TAG_NEWTABLE
			local dst = readByte(tagNewTable, 1)
			local arr = readByte(tagNewTable, 2)
			local hash = readByte(tagNewTable, 3)
			table.insert(instructions, { op = "NEWTABLE", dst = dst, arrSize = arr, hashSize = hash })
		elseif tag == tagAluBin then -- TAG_ALU_BIN
			local aluSub = readByte(tagAluBin, 1)
			local dst, s1, s2
			if grammarFamily == 2 then
				s1 = readByte(tagAluBin, 2)
				s2 = readByte(tagAluBin, 3)
				dst = readByte(tagAluBin, 4)
			else
				dst = readByte(tagAluBin, 2)
				s1 = readByte(tagAluBin, 3)
				s2 = readByte(tagAluBin, 4)
			end
			local names = { [1]="ADD", [2]="SUB", [3]="MUL", [4]="DIV", [5]="MOD", [6]="POW", [7]="CONCAT" }
			table.insert(instructions, { op = names[aluSub] or "ALU_BIN", dst = dst, src1 = s1, src2 = s2, aluSub = aluSub })
		elseif tag == tagAluUn then -- TAG_ALU_UN
			local unSub = readByte(tagAluUn, 1)
			local dst = readByte(tagAluUn, 2)
			local src = readByte(tagAluUn, 3)
			local names = { [1]="UNM", [2]="NOT", [3]="LEN" }
			table.insert(instructions, { op = names[unSub] or "ALU_UN", dst = dst, src = src, unSub = unSub })
		elseif tag == tagCall then -- TAG_CALL
			local func = readByte(tagCall, 1)
			local numArgs = readByte(tagCall, 2)
			local numResults = readByte(tagCall, 3)
			table.insert(instructions, { op = "CALL", func = func, numArgs = numArgs, numResults = numResults })
		elseif tag == tagJmp then -- TAG_JMP
			local oLo = readByte(tagJmp, 1)
			local oHi = readByte(tagJmp, 2)
			local off = oLo + oHi * 256; if off >= 32768 then off = off - 65536 end
			table.insert(instructions, { op = "JMP", offset = off })
		elseif tag == tagCmpBranch then -- TAG_CMP_BRANCH
			local cmpOp = readByte(tagCmpBranch, 1)
			local left = readByte(tagCmpBranch, 2)
			local right = readByte(tagCmpBranch, 3)
			local sense = readByte(tagCmpBranch, 4)
			local oLo = readByte(tagCmpBranch, 5)
			local oHi = readByte(tagCmpBranch, 6)
			local off = oLo + oHi * 256; if off >= 32768 then off = off - 65536 end
			local names = { [1]="EQ", [2]="LT", [3]="LE" }
			table.insert(instructions, { op = names[cmpOp] or "CMP", left = left, right = right, sense = sense, offset = off })
		elseif tag == tagForLoop then -- TAG_FORLOOP
			local base = readByte(tagForLoop, 1)
			local oLo = readByte(tagForLoop, 2)
			local oHi = readByte(tagForLoop, 3)
			local off = oLo + oHi * 256; if off >= 32768 then off = off - 65536 end
			table.insert(instructions, { op = "FORLOOP", base = base, offset = off })
		elseif tag == tagForPrep then -- TAG_FORPREP
			local base = readByte(tagForPrep, 1)
			local oLo = readByte(tagForPrep, 2)
			local oHi = readByte(tagForPrep, 3)
			local off = oLo + oHi * 256; if off >= 32768 then off = off - 65536 end
			table.insert(instructions, { op = "FORPREP", base = base, offset = off })
		elseif tag == tagFusedAdd then -- TAG_FUSED_ADD_IMM
			local dst = readByte(tagFusedAdd, 1)
			local src = readByte(tagFusedAdd, 2)
			local iLo = readByte(tagFusedAdd, 3)
			local iHi = readByte(tagFusedAdd, 4)
			local imm = iLo + iHi * 256; if imm >= 32768 then imm = imm - 65536 end
			table.insert(instructions, { op = "FUSED_ADD_IMM", dst = dst, src = src, imm = imm })
		elseif tag == tagClosure then -- TAG_CLOSURE
			local dst = readByte(tagClosure, 1)
			local sLo = readByte(tagClosure, 2)
			local sHi = readByte(tagClosure, 3)
			local siteId = sLo + sHi * 256
			local cLo = readByte(tagClosure, 4)
			local cHi = readByte(tagClosure, 5)
			local childIdx = cLo + cHi * 256
			local numUpvals = readByte(tagClosure, 6)
			local upvals = {}
			for _u = 1, numUpvals do
				local isP = readByte(tagClosure, 6 + (_u - 1) * 2 + 1)
				local idx = readByte(tagClosure, 6 + (_u - 1) * 2 + 2)
				table.insert(upvals, { isParentUpval = (isP == 1), index = idx })
			end
			table.insert(instructions, { op = "CLOSURE", dst = dst, siteId = siteId, childIdx = childIdx, upvals = upvals })
		else
			error("[ZeroLua vNext] Invalid instruction tag: " .. tostring(tag), 0)
		end
	end

	local _calcComm = GraphIntegrity.finishWireCommitment(_wire)
	return instructions, _calcComm
end

function RegionDecoder.generateRuntimeVNextExecutor(isProduction, readBankName, writeBankName, layoutSeed, opMap, attestDeltaStr, grammarFamily, canonicalProviderName, canonicalByteDecoderName, frameScratchBeginHookName, frameScratchEndHookName)
	grammarFamily = grammarFamily or 1
	local tagMove = (opMap and opMap["MOVE"]) or 1
	local tagReturn = (opMap and opMap["RETURN"]) or 2
	local tagLoadK = (opMap and opMap["LOADK"]) or 3
	local tagLoadBool = (opMap and opMap["LOADBOOL"]) or 4
	local tagLoadNil = (opMap and opMap["LOADNIL"]) or 5
	local tagGetGlobal = (opMap and opMap["GETGLOBAL"]) or 6
	local tagSetGlobal = (opMap and opMap["SETGLOBAL"]) or 7
	local tagGetUpval = (opMap and opMap["GETUPVAL"]) or 8
	local tagSetUpval = (opMap and opMap["SETUPVAL"]) or 9
	local tagGetTable = (opMap and opMap["GETTABLE"]) or 10
	local tagSetTable = (opMap and opMap["SETTABLE"]) or 11
	local tagNewTable = (opMap and opMap["NEWTABLE"]) or 12
	local tagAluBin = (opMap and opMap["ALU_BIN"]) or 13
	local tagAluUn = (opMap and opMap["ALU_UN"]) or 14
	local tagCall = (opMap and opMap["CALL"]) or 15
	local tagJmp = (opMap and opMap["JMP"]) or 16
	local tagCmpBranch = (opMap and opMap["CMP_BRANCH"]) or 17
	local tagForLoop = (opMap and opMap["FORLOOP"]) or 18
	local tagForPrep = (opMap and opMap["FORPREP"]) or 19
	local tagFusedAdd = (opMap and opMap["FUSED_ADD_IMM"]) or 20
	local tagClosure = (opMap and opMap["CLOSURE"]) or 22
	local tagVararg = (opMap and opMap["VARARG"]) or 23
	local rBank = readBankName or "_readBank"
	local wBank = writeBankName or "_writeBank"

	local function genRb(var, tagVal, pIdx)
		local twIdx = tostring(pIdx)
		return "				local _tweak_" .. var .. " = (" .. tostring(tagVal) .. " * _lM1 + " .. twIdx .. " * _lM2 + _lOff) % 256; " ..
			"local _enc_" .. var .. " = stream[i]; if _enc_" .. var .. " == nil then error('[ZeroLua vNext] Truncated operand in instruction stream', 0) end; " ..
			"local _pk_" .. var .. " = protoKey[((i + regionIdx - 1) % _pkLen) + 1] or 17; " ..
			"local " .. var .. " = (_enc_" .. var .. " - rolling * _encM1 - _baseDec - i * _encM2 - _pk_" .. var .. " * _encM3 - _tweak_" .. var .. ") % 256; " ..
			"_wire = (_wire * 65599 + _enc_" .. var .. " * 257 + i * 19 + _pk_" .. var .. " * 17 + 1) % 4294967291; " ..
			"rolling = (rolling * 53 + _enc_" .. var .. " * 17 + " .. var .. " * 7 + i * 11 + _regSt3 + _pk_" .. var .. " * 13 + _tweak_" .. var .. ") % 256; " ..
			"i = i + 1\n"
	end

	local genTagRb = "			local _enc_tag = stream[i]; if _enc_tag == nil then error('[ZeroLua vNext] Truncated operand in instruction stream', 0) end; " ..
		"local _pk_tag = protoKey[((i + regionIdx - 1) % _pkLen) + 1] or 17; " ..
		"local tag = (_enc_tag - rolling * _encM1 - _baseDec - i * _encM2 - _pk_tag * _encM3) % 256; " ..
		"_wire = (_wire * 65599 + _enc_tag * 257 + i * 19 + _pk_tag * 17 + 1) % 4294967291; " ..
		"rolling = (rolling * 53 + _enc_tag * 17 + tag * 7 + i * 11 + _regSt3 + _pk_tag * 13) % 256; " ..
		"i = i + 1\n"

	local genDrain = "				while i <= streamLen do " ..
		"local _encD = stream[i]; local _pkD = protoKey[((i + regionIdx - 1) % _pkLen) + 1] or 17; " ..
		"local _rawD = (_encD - rolling * _encM1 - _baseDec - i * _encM2 - _pkD * _encM3) % 256; " ..
		"_wire = (_wire * 65599 + _encD * 257 + i * 19 + _pkD * 17 + 1) % 4294967291; " ..
		"rolling = (rolling * 53 + _encD * 17 + _rawD * 7 + i * 11 + _regSt3 + _pkD * 13) % 256; " ..
		"i = i + 1 end\n"

	local out = {}
	local function emit(str)
		out[#out + 1] = str
	end

	emit([=[(function(_canonicalProvider, _canonicalByteDecoder)
 local _canonicalRegions = setmetatable({}, { __mode = "k" })
 local _freezeStream = table and table.freeze
 local _isFrozenStream = table and table.isfrozen
 local _consumerTickets = setmetatable({}, { __mode = "k" })
 local _frameTickets = setmetatable({}, { __mode = "k" })
 local _synthGrant = { 0 }
 local _rawget = rawget
 local _rawset = rawset
 local function _consumeTicket(ticket, pool, regionId, site, index, kind)
  local record = ticket and _consumerTickets[ticket]
  if not record or record[1] ~= 1 then return false end
  record[1] = false
  if record[2] == pool and record[3] == regionId and record[4] == site and record[5] == index and record[6] == kind then
   _synthGrant[1] = pool
   _synthGrant[2] = regionId
   _synthGrant[3] = site
   _synthGrant[4] = index
   _synthGrant[5] = kind
   _synthGrant[6] = 1
   _synthGrant[7] = pool and pool[index] -- entry identity (P1: same-index swap guard)
   return true
  end
  return false
 end
 local function _consumeSynthGrant(pool, regionId, site, index, kind)
  if _synthGrant[6] ~= 1 then return false end
  _synthGrant[6] = 0
  return _synthGrant[1] == pool and _synthGrant[2] == regionId and _synthGrant[3] == site and _synthGrant[4] == index and _synthGrant[5] == kind and _synthGrant[7] == (pool and pool[index])
 end
	return function(stream, baseSalt, regionIdx, codecMode, contextKey, regionState, regDomain, protoKey, chainToken, predCommitment, bank, regMap, uvTag, K, env, uvs, va, hostBridge, aluMap, capMap, synthStr, currentRegion, frameScratch, execSecret, runtimeVmState, edgeSeal, _bLa, _eLa, _bc, _invokeFn, _frameTicket)
		if edgeSeal ~= nil and edgeSeal == 0 and regionIdx > 1 then
			error("[ZeroLua Debug] fail-closed Invariant Violation: Tampered or unauthenticated branch transition", 0)
		end
		codecMode = codecMode or 1
		contextKey = contextKey or 13
		regionState = regionState or 0
		regDomain = regDomain or 1
		protoKey = protoKey or { 17, 31, 53, 97 }
		local _pkLen = #protoKey
		if _pkLen == 0 then protoKey = { 17, 31, 53, 97 }; _pkLen = 4 end
		chainToken = chainToken or ((regionIdx * 1337 + baseSalt * 31 + (protoKey[1] or 17) * 53 + (protoKey[2] or 31) * 17 + 101) % 65536)
		local _regSeal = (regionIdx * 1013 + baseSalt * 37 + (protoKey[1] or 17) * 53 + (protoKey[2] or 31) * 29 + 101) % 65536

		local streamLen = (stream and #stream) or 0
		local rolling = (baseSalt * 17 + regionIdx * 31 + contextKey * 19 + regionState * 13 + codecMode * 29 + (chainToken % 256) * 7 + (_regSeal % 256) * 11) % 256

		-- Pre-activation raw wire integrity verification (M5: fail-closed before any side-effect)
		local _wire = 62423
		_wire = (_wire * 65599 + (baseSalt % 4294967291) + 1) % 4294967291
		_wire = (_wire * 65599 + (regionIdx % 4294967291) + 1) % 4294967291
		_wire = (_wire * 65599 + (codecMode % 4294967291) + 1) % 4294967291
		_wire = (_wire * 65599 + (contextKey % 4294967291) + 1) % 4294967291
		_wire = (_wire * 65599 + (regionState % 4294967291) + 1) % 4294967291
		_wire = (_wire * 65599 + (regDomain % 4294967291) + 1) % 4294967291
		_wire = (_wire * 65599 + (chainToken % 4294967291) + 1) % 4294967291
		_wire = (_wire * 65599 + ((predCommitment or 1337) % 4294967291) + 1) % 4294967291
		-- P11: guard word of this region's built record (slot 28), read from the record itself.
		_wire = (_wire * 65599 + (((currentRegion and currentRegion[28]) or 0) % 4294967291) + 1) % 4294967291
		_wire = (_wire * 65599 + (streamLen % 4294967291) + 1) % 4294967291
		_wire = (_wire * 65599 + (_pkLen % 4294967291) + 1) % 4294967291
		for _wk = 1, _pkLen do
			_wire = (_wire * 65599 + (protoKey[_wk] % 4294967291) + 1) % 4294967291
		end
		_wire = (_wire * 65599 + (_regSeal % 4294967291) + 1) % 4294967291
		_wire = (_wire * 65599 + (]=] .. tostring((grammarFamily or 1) * 257) .. [=[ + 1)) % 4294967291

		-- Fast pre-activation verification: verify encoded storage & metadata without reconstructing plaintext
  local _canonicalVerified = false
  local _canonicalBytes, _canonicalSnapshot
  if _canonicalProvider and currentRegion then
   local _snapshot = _canonicalRegions[currentRegion]
   if not _snapshot or _snapshot[1] ~= _bc or _snapshot[2] ~= K or _snapshot[3] ~= regionIdx or _snapshot[6] ~= stream then
    local _provider = _canonicalProvider(_bc, K, _invokeFn, _frameTicket)
    if type(_provider) ~= "function" then error("[ZeroLua:P03]", 0) end
    local _pack = _provider(execSecret, _frameTicket, regionIdx)
    if not _pack then error("[ZeroLua:P04]", 0) end
    local _seed = (baseSalt * 31 + regionIdx * 1013) % 2147483646 + 1
    local _slots = {1,2,3,4,5,6,7,8,9,10,11,12,13}
    for _n=13,2,-1 do
     _seed = (_seed * 16807) % 2147483647
     local _j = (_seed % _n) + 1
     _slots[_n], _slots[_j] = _slots[_j], _slots[_n]
    end
    local _raw = _pack[_slots[3]]
    local _bytes = type(_raw)=="string" and _canonicalByteDecoder(_raw) or _raw
    local _copy = {};for _j=1,#_bytes do _copy[_j]=_bytes[_j] end
    _snapshot = {_bc,K,regionIdx,_pack[_slots[11]],_copy,stream,#_copy}
    _canonicalRegions[currentRegion] = _snapshot
   end
   _canonicalBytes = _snapshot[5]; _canonicalSnapshot = _snapshot
   if currentRegion[6] ~= _snapshot[4] or streamLen ~= _snapshot[7] then error("[ZeroLua:P04]", 0) end
   _canonicalVerified = true
  end
  -- Reuse a successful preflight only for the exact frozen byte table and
  -- unchanged wire seed. Mutable/non-Luau streams always take the full path.
  local _reusePreflight = _canonicalSnapshot and not _canonicalBytes and _canonicalSnapshot[8] == _wire
		if currentRegion and currentRegion[6] ~= nil and not _reusePreflight then
			local _preWire = _wire
   if _canonicalBytes then
    for _pi=1,streamLen do
     local _pEnc=stream[_pi]
     if _pEnc ~= _canonicalBytes[_pi] then error("[ZeroLua:P04]",0) end
     local _pPk=protoKey[((_pi+regionIdx-1)%_pkLen)+1]or 17
     _preWire=(_preWire*65599+_pEnc*257+_pi*19+_pPk*17+1)%4294967291
    end
   else
    for _pi=1,streamLen do
     local _pEnc=stream[_pi]
     local _pPk=protoKey[((_pi+regionIdx-1)%_pkLen)+1]or 17
     _preWire=(_preWire*65599+_pEnc*257+_pi*19+_pPk*17+1)%4294967291
    end
   end
			local _preComm = (_preWire % 65536 + math.floor(_preWire / 65536) * 40503) % 65536
			if _preComm ~= currentRegion[6] then
				error("[ZeroLua Debug] fail-closed Invariant Violation: Pre-activation wire integrity mismatch", 0)
				return nil, _preComm, runtimeVmState
			end
		end

  if _canonicalSnapshot and _canonicalBytes and _freezeStream and _isFrozenStream then
   if not _isFrozenStream(stream) then _freezeStream(stream) end
   _canonicalSnapshot[5] = nil
   _canonicalSnapshot[8] = _wire
  end
		local i = 1
		local retState = nil
		]=] .. (grammarFamily == 2 and [=[
		local _rollingSeed = (baseSalt * 29 + regionIdx * 43 + contextKey * 37 + regionState * 17 + codecMode * 19 + (chainToken % 256) * 13 + (_regSeal % 256) * 23) % 256
		]=] or [=[
		local _rollingSeed = rolling
		]=]) .. [=[
		rolling = _rollingSeed

		local constCap      = (capMap and capMap[5]) or 5
		local invokeCap     = (capMap and capMap[1]) or 1
		local closureCap    = (capMap and capMap[2]) or 2
		local resolveEnvCap = (capMap and capMap[3]) or 3
		local varargCap     = (capMap and capMap[4]) or 4
		local setEnvCap     = (capMap and capMap[6]) or 6
		local newTableCap   = (capMap and capMap[7]) or 7

		local function _cs()
			return execSecret
		end

  local _consumerTicket, _consumerRecord
		local _bL = _bLa or (frameScratch and frameScratch.]=] .. frameScratchBeginHookName .. [=[)
		local _eL = _eLa or (frameScratch and frameScratch.]=] .. frameScratchEndHookName .. [=[)

		local _attestD = ]=] .. (attestDeltaStr or "0") .. [=[;
		local _baseDec = (baseSalt * 13 + contextKey * 7 + codecMode * 11 + _attestD * 17) % 256
		local _regSt3 = regionState * 3
		]=] .. (grammarFamily == 2 and [=[
		local _encM1 = ((regionIdx * 17 + baseSalt * 31 + contextKey * 7) % 120) * 2 + 1
		local _encM2 = ((regionIdx * 23 + baseSalt * 19 + codecMode * 13) % 120) * 2 + 1
		local _encM3 = ((regionIdx * 29 + baseSalt * 41 + regionState * 11) % 120) * 2 + 1
		local _s1 = (baseSalt * 17 + regionIdx * 31 + contextKey * 11) % 256
		local _lM1 = ((_s1 * 19 + 43) % 64) * 2 + 1
		local _lM2 = ((_s1 * 31 + 67) % 64) * 2 + 1
		local _lOff = (_s1 * 53 + 109) % 256
		]=] or [=[
		local _encM1 = 37
		local _encM2 = 19
		local _encM3 = 17
		local _lM1 = ((contextKey * 13 + 37) % 64) * 2 + 1
		local _lM2 = ((contextKey * 29 + 59) % 64) * 2 + 1
		local _lOff = (contextKey * 43 + 71) % 256
		]=]) .. [=[
		local _dispatched = 0

		while i <= streamLen do
			local _instrPos = i
			if currentRegion then currentRegion[25] = _instrPos end
]=])
	emit(genTagRb)
	emit("			if tag == " .. tostring(tagMove) .. " then -- TAG_MOVE\n")
	emit("				_dispatched = _dispatched + 1; runtimeVmState = ((runtimeVmState or 0) * 33 + tag * 17 + 1) % 65521\n")
	if grammarFamily == 2 then
		emit(genRb("src", tagMove, 1))
		emit(genRb("dst", tagMove, 2))
	else
		emit(genRb("dst", tagMove, 1))
		emit(genRb("src", tagMove, 2))
	end
	emit("				" .. wBank .. "(bank, regMap, uvTag, dst, " .. rBank .. "(bank, regMap, uvTag, src))\n")

	emit("\t\t\telseif tag == " .. tostring(tagReturn) .. " then -- TAG_RETURN\n")
	emit("\t\t\t\t_dispatched = _dispatched + 1; runtimeVmState = ((runtimeVmState or 0) * 33 + tag * 17 + 1) % 65521\n")
	emit(genRb("mode", tagReturn, 1))
	emit([=[
				if mode == 0 then
					retState = { true, false, 0, -1, 0 }
				elseif mode == 1 then
]=])
	emit(genRb("retReg", tagReturn, 2))
	emit([=[
					retState = { true, false, retReg, retReg, 0 }
				elseif mode == 2 then
]=])
	emit(genRb("startReg", tagReturn, 2))
	emit(genRb("count", tagReturn, 3))
	emit([=[
					retState = { true, false, startReg, startReg + count - 1, 0 }
				elseif mode == 3 then
					retState = { true, false, 0, -2, 0 }
				elseif mode == 4 then
]=])
	emit(genRb("fvStartReg", tagReturn, 2))
	emit(genRb("fvCount", tagReturn, 3))
	emit([=[
					retState = { true, false, fvStartReg, -100 - fvCount, 0 }
				else
					error("[ZeroLua vNext] Invalid RETURN mode tag: " .. tostring(mode), 0)
				end
]=])
	emit(genDrain)
	emit("\t\t\t\tbreak\n")

	emit("			elseif tag == " .. tostring(tagLoadK) .. " then -- TAG_LOADK\n")
	emit("				_dispatched = _dispatched + 1; runtimeVmState = ((runtimeVmState or 0) * 33 + tag * 17 + 1) % 65521\n")
	if grammarFamily == 2 then
		emit(genRb("dst", tagLoadK, 1))
		emit([=[
				local _b1 = stream[i]; if _b1 == nil then error('[ZeroLua vNext] Truncated varint stream', 0) end
				local _pk1 = protoKey[((i + regionIdx - 1) % _pkLen) + 1] or 17
				local _tw1 = (]=] .. tostring(tagLoadK) .. [=[ * _lM1 + 2 * _lM2 + _lOff) % 256
				local _v1 = (_b1 - rolling * _encM1 - _baseDec - i * _encM2 - _pk1 * _encM3 - _tw1) % 256
				_wire = (_wire * 65599 + _b1 * 257 + i * 19 + _pk1 * 17 + 1) % 4294967291
				rolling = (rolling * 53 + _b1 * 17 + _v1 * 7 + i * 11 + _regSt3 + _pk1 * 13 + _tw1) % 256
				i = i + 1
				local kIdx0
				if _v1 < 128 then
					kIdx0 = _v1
				else
					local _b2 = stream[i]; if _b2 == nil then error('[ZeroLua vNext] Truncated varint stream', 0) end
					local _pk2 = protoKey[((i + regionIdx - 1) % _pkLen) + 1] or 17
					local _tw2 = (]=] .. tostring(tagLoadK) .. [=[ * _lM1 + 3 * _lM2 + _lOff) % 256
					local _v2 = (_b2 - rolling * _encM1 - _baseDec - i * _encM2 - _pk2 * _encM3 - _tw2) % 256
					_wire = (_wire * 65599 + _b2 * 257 + i * 19 + _pk2 * 17 + 1) % 4294967291
					rolling = (rolling * 53 + _b2 * 17 + _v2 * 7 + i * 11 + _regSt3 + _pk2 * 13 + _tw2) % 256
					i = i + 1
					if _v2 < 128 then
						if _v2 == 0 then error('[ZeroLua vNext] Noncanonical overlong varint sequence', 0) end
						kIdx0 = (_v1 - 128) + _v2 * 128
						if kIdx0 > 65535 then error('[ZeroLua vNext] Varint overflow [0, 65535]', 0) end
					else
						local _b3 = stream[i]; if _b3 == nil then error('[ZeroLua vNext] Truncated varint stream', 0) end
						local _pk3 = protoKey[((i + regionIdx - 1) % _pkLen) + 1] or 17
						local _tw3 = (]=] .. tostring(tagLoadK) .. [=[ * _lM1 + 4 * _lM2 + _lOff) % 256
						local _v3 = (_b3 - rolling * _encM1 - _baseDec - i * _encM2 - _pk3 * _encM3 - _tw3) % 256
						_wire = (_wire * 65599 + _b3 * 257 + i * 19 + _pk3 * 17 + 1) % 4294967291
						rolling = (rolling * 53 + _b3 * 17 + _v3 * 7 + i * 11 + _regSt3 + _pk3 * 13 + _tw3) % 256
						i = i + 1
						if _v3 >= 128 or _v3 > 3 then error('[ZeroLua vNext] Varint overflow [0, 65535]', 0) end
						if _v3 == 0 and _v2 == 128 then error('[ZeroLua vNext] Noncanonical overlong varint sequence', 0) end
						kIdx0 = (_v1 - 128) + (_v2 - 128) * 128 + _v3 * 16384
						if kIdx0 > 65535 then error('[ZeroLua vNext] Varint overflow [0, 65535]', 0) end
					end
				end
				local kIdx = kIdx0 + 1
]=])
	else
		emit(genRb("dst", tagLoadK, 1))
		emit(genRb("kLo", tagLoadK, 2))
		emit(genRb("kHi", tagLoadK, 3))
		emit("				local kIdx = (kLo + kHi * 256) + 1\n")
	end
	emit([=[
				local _cNonce = (regionIdx * 1013 + _instrPos * 31 + kIdx * 997 + contextKey * 17 + 5381) % 65536
				if _bL then
     if not _canonicalVerified then error("[ZeroLua:P03]", 0) end
     if not _consumerTicket then
      local grant = frameScratch and _frameTickets[frameScratch]
      if not grant then
       grant = {{}, {}}
       if frameScratch then _frameTickets[frameScratch] = grant end
      end
      _consumerTicket = grant[1]; _consumerRecord = grant[2]
      _consumerTickets[_consumerTicket] = _consumerRecord
     end
     _consumerRecord[1] = 1; _consumerRecord[2] = K; _consumerRecord[3] = regionIdx
     _consumerRecord[4] = _instrPos; _consumerRecord[5] = kIdx; _consumerRecord[6] = 1
     _bL(regionIdx, _instrPos, 1, _cs(), _consumerTicket)
    end
				local val = hostBridge(constCap, K, kIdx, regionIdx, _instrPos, _cNonce, _cs())
				if _eL then _eL() end
]=])
	emit("				" .. wBank .. "(bank, regMap, uvTag, dst, val)\n")

	emit("			elseif tag == " .. tostring(tagLoadBool) .. " then -- TAG_LOADBOOL\n")
	emit("				_dispatched = _dispatched + 1; runtimeVmState = ((runtimeVmState or 0) * 33 + tag * 17 + 1) % 65521\n")
	emit(genRb("dst", tagLoadBool, 1))
	emit(genRb("bVal", tagLoadBool, 2))
	emit("				" .. wBank .. "(bank, regMap, uvTag, dst, bVal == 1)\n")

	emit("			elseif tag == " .. tostring(tagLoadNil) .. " then -- TAG_LOADNIL\n")
	emit("				_dispatched = _dispatched + 1; runtimeVmState = ((runtimeVmState or 0) * 33 + tag * 17 + 1) % 65521\n")
	emit(genRb("dst", tagLoadNil, 1))
	emit(genRb("count", tagLoadNil, 2))
	emit([=[
				if count == 0 then
					local _p = (type(regMap) == "table" and regMap[dst]) or (type(regMap) == "function" and regMap(dst)) or (regMap and regMap(dst)) or (dst + 1)
					if _p and bank[_p] then
						local _cell = bank[_p]
						if type(_cell) == "table" and _cell[uvTag] then
							bank[_p] = nil
						end
					end
				else
					for _r = dst, dst + count - 1 do
]=])
	emit("						" .. wBank .. "(bank, regMap, uvTag, _r, nil)\n")
	emit("					end\n")
	emit("				end\n")

	emit("			elseif tag == " .. tostring(tagGetGlobal) .. " then -- TAG_GETGLOBAL\n")
	emit("				_dispatched = _dispatched + 1; runtimeVmState = ((runtimeVmState or 0) * 33 + tag * 17 + 1) % 65521\n")
	if grammarFamily == 2 then
		emit(genRb("dst", tagGetGlobal, 1))
		emit([=[
				local _b1 = stream[i]; if _b1 == nil then error('[ZeroLua vNext] Truncated varint stream', 0) end
				local _pk1 = protoKey[((i + regionIdx - 1) % _pkLen) + 1] or 17
				local _tw1 = (]=] .. tostring(tagGetGlobal) .. [=[ * _lM1 + 2 * _lM2 + _lOff) % 256
				local _v1 = (_b1 - rolling * _encM1 - _baseDec - i * _encM2 - _pk1 * _encM3 - _tw1) % 256
				_wire = (_wire * 65599 + _b1 * 257 + i * 19 + _pk1 * 17 + 1) % 4294967291
				rolling = (rolling * 53 + _b1 * 17 + _v1 * 7 + i * 11 + _regSt3 + _pk1 * 13 + _tw1) % 256
				i = i + 1
				local kIdx0
				if _v1 < 128 then
					kIdx0 = _v1
				else
					local _b2 = stream[i]; if _b2 == nil then error('[ZeroLua vNext] Truncated varint stream', 0) end
					local _pk2 = protoKey[((i + regionIdx - 1) % _pkLen) + 1] or 17
					local _tw2 = (]=] .. tostring(tagGetGlobal) .. [=[ * _lM1 + 3 * _lM2 + _lOff) % 256
					local _v2 = (_b2 - rolling * _encM1 - _baseDec - i * _encM2 - _pk2 * _encM3 - _tw2) % 256
					_wire = (_wire * 65599 + _b2 * 257 + i * 19 + _pk2 * 17 + 1) % 4294967291
					rolling = (rolling * 53 + _b2 * 17 + _v2 * 7 + i * 11 + _regSt3 + _pk2 * 13 + _tw2) % 256
					i = i + 1
					if _v2 < 128 then
						if _v2 == 0 then error('[ZeroLua vNext] Noncanonical overlong varint sequence', 0) end
						kIdx0 = (_v1 - 128) + _v2 * 128
						if kIdx0 > 65535 then error('[ZeroLua vNext] Varint overflow [0, 65535]', 0) end
					else
						local _b3 = stream[i]; if _b3 == nil then error('[ZeroLua vNext] Truncated varint stream', 0) end
						local _pk3 = protoKey[((i + regionIdx - 1) % _pkLen) + 1] or 17
						local _tw3 = (]=] .. tostring(tagGetGlobal) .. [=[ * _lM1 + 4 * _lM2 + _lOff) % 256
						local _v3 = (_b3 - rolling * _encM1 - _baseDec - i * _encM2 - _pk3 * _encM3 - _tw3) % 256
						_wire = (_wire * 65599 + _b3 * 257 + i * 19 + _pk3 * 17 + 1) % 4294967291
						rolling = (rolling * 53 + _b3 * 17 + _v3 * 7 + i * 11 + _regSt3 + _pk3 * 13 + _tw3) % 256
						i = i + 1
						if _v3 >= 128 or _v3 > 3 then error('[ZeroLua vNext] Varint overflow [0, 65535]', 0) end
						if _v3 == 0 and _v2 == 128 then error('[ZeroLua vNext] Noncanonical overlong varint sequence', 0) end
						kIdx0 = (_v1 - 128) + (_v2 - 128) * 128 + _v3 * 16384
						if kIdx0 > 65535 then error('[ZeroLua vNext] Varint overflow [0, 65535]', 0) end
					end
				end
				local kIdx = kIdx0 + 1
]=])
	else
		emit(genRb("dst", tagGetGlobal, 1))
		emit(genRb("kLo", tagGetGlobal, 2))
		emit(genRb("kHi", tagGetGlobal, 3))
		emit("				local kIdx = (kLo + kHi * 256) + 1\n")
	end
	emit([=[
				local _cNonce = (regionIdx * 1013 + _instrPos * 31 + kIdx * 997 + contextKey * 17 + 5381) % 65536
				if _bL then
     if not _canonicalVerified then error("[ZeroLua:P03]", 0) end
     if not _consumerTicket then
      local grant = frameScratch and _frameTickets[frameScratch]
      if not grant then
       grant = {{}, {}}
       if frameScratch then _frameTickets[frameScratch] = grant end
      end
      _consumerTicket = grant[1]; _consumerRecord = grant[2]
      _consumerTickets[_consumerTicket] = _consumerRecord
     end
     _consumerRecord[1] = 1; _consumerRecord[2] = K; _consumerRecord[3] = regionIdx
     _consumerRecord[4] = _instrPos; _consumerRecord[5] = kIdx; _consumerRecord[6] = 2
     _bL(regionIdx, _instrPos, 1, _cs(), _consumerTicket)
    end
				hostBridge(resolveEnvCap, dst, kIdx, _cNonce, bank, regMap, uvTag, _instrPos, _cs())
				if _eL then _eL() end
]=])

	emit("			elseif tag == " .. tostring(tagSetGlobal) .. " then -- TAG_SETGLOBAL\n")
	emit("				_dispatched = _dispatched + 1; runtimeVmState = ((runtimeVmState or 0) * 33 + tag * 17 + 1) % 65521\n")
	if grammarFamily == 2 then
		emit(genRb("src", tagSetGlobal, 1))
		emit([=[
				local _b1 = stream[i]; if _b1 == nil then error('[ZeroLua vNext] Truncated varint stream', 0) end
				local _pk1 = protoKey[((i + regionIdx - 1) % _pkLen) + 1] or 17
				local _tw1 = (]=] .. tostring(tagSetGlobal) .. [=[ * _lM1 + 2 * _lM2 + _lOff) % 256
				local _v1 = (_b1 - rolling * _encM1 - _baseDec - i * _encM2 - _pk1 * _encM3 - _tw1) % 256
				_wire = (_wire * 65599 + _b1 * 257 + i * 19 + _pk1 * 17 + 1) % 4294967291
				rolling = (rolling * 53 + _b1 * 17 + _v1 * 7 + i * 11 + _regSt3 + _pk1 * 13 + _tw1) % 256
				i = i + 1
				local kIdx0
				if _v1 < 128 then
					kIdx0 = _v1
				else
					local _b2 = stream[i]; if _b2 == nil then error('[ZeroLua vNext] Truncated varint stream', 0) end
					local _pk2 = protoKey[((i + regionIdx - 1) % _pkLen) + 1] or 17
					local _tw2 = (]=] .. tostring(tagSetGlobal) .. [=[ * _lM1 + 3 * _lM2 + _lOff) % 256
					local _v2 = (_b2 - rolling * _encM1 - _baseDec - i * _encM2 - _pk2 * _encM3 - _tw2) % 256
					_wire = (_wire * 65599 + _b2 * 257 + i * 19 + _pk2 * 17 + 1) % 4294967291
					rolling = (rolling * 53 + _b2 * 17 + _v2 * 7 + i * 11 + _regSt3 + _pk2 * 13 + _tw2) % 256
					i = i + 1
					if _v2 < 128 then
						if _v2 == 0 then error('[ZeroLua vNext] Noncanonical overlong varint sequence', 0) end
						kIdx0 = (_v1 - 128) + _v2 * 128
						if kIdx0 > 65535 then error('[ZeroLua vNext] Varint overflow [0, 65535]', 0) end
					else
						local _b3 = stream[i]; if _b3 == nil then error('[ZeroLua vNext] Truncated varint stream', 0) end
						local _pk3 = protoKey[((i + regionIdx - 1) % _pkLen) + 1] or 17
						local _tw3 = (]=] .. tostring(tagSetGlobal) .. [=[ * _lM1 + 4 * _lM2 + _lOff) % 256
						local _v3 = (_b3 - rolling * _encM1 - _baseDec - i * _encM2 - _pk3 * _encM3 - _tw3) % 256
						_wire = (_wire * 65599 + _b3 * 257 + i * 19 + _pk3 * 17 + 1) % 4294967291
						rolling = (rolling * 53 + _b3 * 17 + _v3 * 7 + i * 11 + _regSt3 + _pk3 * 13 + _tw3) % 256
						i = i + 1
						if _v3 >= 128 or _v3 > 3 then error('[ZeroLua vNext] Varint overflow [0, 65535]', 0) end
						if _v3 == 0 and _v2 == 128 then error('[ZeroLua vNext] Noncanonical overlong varint sequence', 0) end
						kIdx0 = (_v1 - 128) + (_v2 - 128) * 128 + _v3 * 16384
						if kIdx0 > 65535 then error('[ZeroLua vNext] Varint overflow [0, 65535]', 0) end
					end
				end
				local kIdx = kIdx0 + 1
]=])
	else
		emit(genRb("src", tagSetGlobal, 1))
		emit(genRb("kLo", tagSetGlobal, 2))
		emit(genRb("kHi", tagSetGlobal, 3))
		emit("				local kIdx = (kLo + kHi * 256) + 1\n")
	end
	emit([=[
				local _cNonce = (regionIdx * 1013 + _instrPos * 31 + kIdx * 997 + contextKey * 17 + 5381) % 65536
]=])
	emit("				local val = " .. rBank .. "(bank, regMap, uvTag, src)\n")
	emit([=[
				if _bL then
     if not _canonicalVerified then error("[ZeroLua:P03]", 0) end
     if not _consumerTicket then
      local grant = frameScratch and _frameTickets[frameScratch]
      if not grant then
       grant = {{}, {}}
       if frameScratch then _frameTickets[frameScratch] = grant end
      end
      _consumerTicket = grant[1]; _consumerRecord = grant[2]
      _consumerTickets[_consumerTicket] = _consumerRecord
     end
     _consumerRecord[1] = 1; _consumerRecord[2] = K; _consumerRecord[3] = regionIdx
     _consumerRecord[4] = _instrPos; _consumerRecord[5] = kIdx; _consumerRecord[6] = 3
     _bL(regionIdx, _instrPos, 1, _cs(), _consumerTicket)
    end
				hostBridge(setEnvCap, val, kIdx, _cNonce, _instrPos, _cs())
				if _eL then _eL() end
]=])

	emit("\t\t\telseif tag == " .. tostring(tagGetUpval) .. " then -- TAG_GETUPVAL\n")
	emit("\t\t\t\t_dispatched = _dispatched + 1; runtimeVmState = ((runtimeVmState or 0) * 33 + tag * 17 + 1) % 65521\n")
	emit(genRb("dst", tagGetUpval, 1))
	emit(genRb("uv", tagGetUpval, 2))
	emit([=[
				local _uc = uvs and uvs[uv + 1]
				local val
				if _uc == nil or _uc == false then
					val = env and env[uv + 1]
				elseif type(_uc) == "table" and _rawget(_uc, uvTag) then
					val = _rawget(_uc, 1)
				else
					val = _uc
				end
]=])
	emit("\t\t\t\t" .. wBank .. "(bank, regMap, uvTag, dst, val)\n")

	emit("\t\t\telseif tag == " .. tostring(tagSetUpval) .. " then -- TAG_SETUPVAL\n")
	emit("\t\t\t\t_dispatched = _dispatched + 1; runtimeVmState = ((runtimeVmState or 0) * 33 + tag * 17 + 1) % 65521\n")
	emit(genRb("src", tagSetUpval, 1))
	emit(genRb("uv", tagSetUpval, 2))
	emit("\t\t\t\tlocal val = " .. rBank .. "(bank, regMap, uvTag, src)\n")
	emit("\t\t\t\tlocal _uc = uvs and uvs[uv + 1]\n")
	emit("\t\t\t\tif type(_uc) == \"table\" and _rawget(_uc, uvTag) then _rawset(_uc, 1, val) elseif uvs then uvs[uv + 1] = val end\n")

	emit("\t\t\telseif tag == " .. tostring(tagGetTable) .. " then -- TAG_GETTABLE\n")
	emit("\t\t\t\t_dispatched = _dispatched + 1; runtimeVmState = ((runtimeVmState or 0) * 33 + tag * 17 + 1) % 65521\n")
	emit(genRb("dst", tagGetTable, 1))
	emit(genRb("tbl", tagGetTable, 2))
	emit(genRb("key", tagGetTable, 3))
	emit("\t\t\t\tlocal tVal = " .. rBank .. "(bank, regMap, uvTag, tbl)\n")
	emit("\t\t\t\tlocal kVal = " .. rBank .. "(bank, regMap, uvTag, key)\n")
	emit([=[
				if tVal == nil then error("[ZeroLua Index Fault] Attempt to index nil table", 0) end
]=])
	emit("				" .. wBank .. "(bank, regMap, uvTag, dst, tVal[kVal])\n")

	emit("			elseif tag == " .. tostring(tagSetTable) .. " then -- TAG_SETTABLE\n")
	emit("				_dispatched = _dispatched + 1; runtimeVmState = ((runtimeVmState or 0) * 33 + tag * 17 + 1) % 65521\n")
	emit(genRb("tbl", tagSetTable, 1))
	emit(genRb("key", tagSetTable, 2))
	emit(genRb("val", tagSetTable, 3))
	emit("				local tVal = " .. rBank .. "(bank, regMap, uvTag, tbl)\n")
	emit("				local kVal = " .. rBank .. "(bank, regMap, uvTag, key)\n")
	emit("				local vVal = " .. rBank .. "(bank, regMap, uvTag, val)\n")
	emit([=[
				if tVal == nil then
					local _kStr = tostring(kVal)
					error("[ZeroLua Mutate Fault] Attempt to set field on nil table with key '" .. _kStr .. "'", 0)
				end
				if kVal ~= nil then tVal[kVal] = vVal end
]=])

	emit("\t\t\telseif tag == " .. tostring(tagNewTable) .. " then -- TAG_NEWTABLE\n")
	emit("\t\t\t\t_dispatched = _dispatched + 1; runtimeVmState = ((runtimeVmState or 0) * 33 + tag * 17 + 1) % 65521\n")
	emit(genRb("dst", tagNewTable, 1))
	emit(genRb("arr", tagNewTable, 2))
	emit(genRb("hash", tagNewTable, 3))
	emit("\t\t\t\t" .. wBank .. "(bank, regMap, uvTag, dst, {})\n")

	emit("			elseif tag == " .. tostring(tagAluBin) .. " then -- TAG_ALU_BIN\n")
	emit("				_dispatched = _dispatched + 1; runtimeVmState = ((runtimeVmState or 0) * 33 + tag * 17 + 1) % 65521\n")
	emit(genRb("subOp", tagAluBin, 1))
	if grammarFamily == 2 then
		emit(genRb("s1", tagAluBin, 2))
		emit(genRb("s2", tagAluBin, 3))
		emit(genRb("dst", tagAluBin, 4))
	else
		emit(genRb("dst", tagAluBin, 2))
		emit(genRb("s1", tagAluBin, 3))
		emit(genRb("s2", tagAluBin, 4))
	end
	emit("\t\t\t\tlocal v1 = " .. rBank .. "(bank, regMap, uvTag, s1)\n")
	emit("\t\t\t\tlocal v2 = " .. rBank .. "(bank, regMap, uvTag, s2)\n")
	emit([=[
				local res
				if subOp == 1 then res = v1 + v2
				elseif subOp == 2 then res = v1 - v2
				elseif subOp == 3 then res = v1 * v2
				elseif subOp == 4 then res = v1 / v2
				elseif subOp == 5 then res = v1 % v2
				elseif subOp == 6 then res = v1 ^ v2
				elseif subOp == 7 then res = v1 .. v2 end
]=])
	emit("\t\t\t\t" .. wBank .. "(bank, regMap, uvTag, dst, res)\n")

	emit("\t\t\telseif tag == " .. tostring(tagAluUn) .. " then -- TAG_ALU_UN\n")
	emit("\t\t\t\t_dispatched = _dispatched + 1; runtimeVmState = ((runtimeVmState or 0) * 33 + tag * 17 + 1) % 65521\n")
	emit(genRb("subOp", tagAluUn, 1))
	emit(genRb("dst", tagAluUn, 2))
	emit(genRb("src", tagAluUn, 3))
	emit("\t\t\t\tlocal v = " .. rBank .. "(bank, regMap, uvTag, src)\n")
	emit([=[
				local res
				if subOp == 1 then res = -v
				elseif subOp == 2 then res = not v
				elseif subOp == 3 then res = #v end
]=])
	emit("\t\t\t\t" .. wBank .. "(bank, regMap, uvTag, dst, res)\n")

	emit("\t\t\telseif tag == " .. tostring(tagCall) .. " then -- TAG_CALL\n")
	emit("\t\t\t\t_dispatched = _dispatched + 1; runtimeVmState = ((runtimeVmState or 0) * 33 + tag * 17 + 1) % 65521\n")
	emit(genRb("func", tagCall, 1))
	emit(genRb("numArgs", tagCall, 2))
	emit(genRb("numResults", tagCall, 3))
	emit(genRb("callVariant", tagCall, 4))
	emit("\t\t\t\tlocal res = hostBridge(invokeCap, func, numArgs, numResults, bank, regMap, uvTag, va, callVariant, _cs())\n")
	emit("\t\t\t\tif res and res[1] then\n")
	emit(genDrain)
	emit("\t\t\t\t\tretState = res; break\n")
	emit("\t\t\t\tend\n")

	emit("\t\t\telseif tag == " .. tostring(tagVararg) .. " then -- TAG_VARARG\n")
	emit("\t\t\t\t_dispatched = _dispatched + 1; runtimeVmState = ((runtimeVmState or 0) * 33 + tag * 17 + 1) % 65521\n")
	emit(genRb("vDst", tagVararg, 1))
	emit(genRb("vCount", tagVararg, 2))
	emit(genRb("vArrIdx", tagVararg, 3))
	emit([=[
				hostBridge(varargCap, vDst, vCount, vArrIdx, bank, regMap, uvTag, va, 0, _cs())
]=])

	emit("\t\t\telseif tag == " .. tostring(tagJmp) .. " then -- TAG_JMP\n")
	emit("\t\t\t\t_dispatched = _dispatched + 1; runtimeVmState = ((runtimeVmState or 0) * 33 + tag * 17 + 1) % 65521\n")
	emit(genRb("oLo", tagJmp, 1))
	emit(genRb("oHi", tagJmp, 2))
	emit([=[
				local off = oLo + oHi * 256; if off >= 32768 then off = off - 65536 end
				retState = { false, true, off }
]=])
	emit(genDrain)
	emit("\t\t\t\tbreak\n")

	emit("\t\t\telseif tag == " .. tostring(tagCmpBranch) .. " then -- TAG_CMP_BRANCH\n")
	emit("\t\t\t\t_dispatched = _dispatched + 1; runtimeVmState = ((runtimeVmState or 0) * 33 + tag * 17 + 1) % 65521\n")
	emit(genRb("cmpOp", tagCmpBranch, 1))
	emit(genRb("left", tagCmpBranch, 2))
	emit(genRb("right", tagCmpBranch, 3))
	emit(genRb("sense", tagCmpBranch, 4))
	emit(genRb("oLo", tagCmpBranch, 5))
	emit(genRb("oHi", tagCmpBranch, 6))
	emit([=[
				local off = oLo + oHi * 256; if off >= 32768 then off = off - 65536 end
]=])
	emit("\t\t\t\tlocal v1 = " .. rBank .. "(bank, regMap, uvTag, left)\n")
	emit("\t\t\t\tlocal v2 = " .. rBank .. "(bank, regMap, uvTag, right)\n")
	emit([=[
				local matched = false
				if cmpOp == 1 then matched = (v1 == v2)
				elseif cmpOp == 2 then matched = (v1 < v2)
				elseif cmpOp == 3 then matched = (v1 <= v2) end
				if matched == (sense == 1) then
					retState = { false, true, off }
				end
]=])
	emit(genDrain)
	emit("\t\t\t\tbreak\n")

	emit("\t\t\telseif tag == " .. tostring(tagForLoop) .. " then -- TAG_FORLOOP\n")
	emit("\t\t\t\t_dispatched = _dispatched + 1; runtimeVmState = ((runtimeVmState or 0) * 33 + tag * 17 + 1) % 65521\n")
	emit(genRb("base", tagForLoop, 1))
	emit(genRb("oLo", tagForLoop, 2))
	emit(genRb("oHi", tagForLoop, 3))
	emit([=[
				local off = oLo + oHi * 256; if off >= 32768 then off = off - 65536 end
]=])
	emit("\t\t\t\tlocal step = " .. rBank .. "(bank, regMap, uvTag, base + 2)\n")
	emit("\t\t\t\tlocal idx = " .. rBank .. "(bank, regMap, uvTag, base) + step\n")
	emit("\t\t\t\t" .. wBank .. "(bank, regMap, uvTag, base, idx)\n")
	emit("\t\t\t\tlocal limit = " .. rBank .. "(bank, regMap, uvTag, base + 1)\n")
	emit([=[
				local cond = (step > 0 and idx <= limit) or (step <= 0 and idx >= limit)
				if cond then
]=])
	emit("\t\t\t\t\t" .. wBank .. "(bank, regMap, uvTag, base + 3, idx)\n")
	emit("\t\t\t\t\tretState = { false, true, off }\n")
	emit(genDrain)
	emit("\t\t\t\t\tbreak\n")
	emit("\t\t\t\tend\n")

	emit("\t\t\telseif tag == " .. tostring(tagForPrep) .. " then -- TAG_FORPREP\n")
	emit("\t\t\t\t_dispatched = _dispatched + 1; runtimeVmState = ((runtimeVmState or 0) * 33 + tag * 17 + 1) % 65521\n")
	emit(genRb("base", tagForPrep, 1))
	emit(genRb("oLo", tagForPrep, 2))
	emit(genRb("oHi", tagForPrep, 3))
	emit([=[
				local off = oLo + oHi * 256; if off >= 32768 then off = off - 65536 end
]=])
	emit("\t\t\t\tlocal init = " .. rBank .. "(bank, regMap, uvTag, base)\n")
	emit("\t\t\t\tlocal step = " .. rBank .. "(bank, regMap, uvTag, base + 2)\n")
	emit("\t\t\t\t" .. wBank .. "(bank, regMap, uvTag, base, init - step)\n")
	emit("\t\t\t\tretState = { false, true, off }\n")
	emit(genDrain)
	emit("\t\t\t\tbreak\n")

	emit("\t\t\telseif tag == " .. tostring(tagFusedAdd) .. " then -- TAG_FUSED_ADD_IMM\n")
	emit("\t\t\t\t_dispatched = _dispatched + 1; runtimeVmState = ((runtimeVmState or 0) * 33 + tag * 17 + 1) % 65521\n")
	emit(genRb("dst", tagFusedAdd, 1))
	emit(genRb("src", tagFusedAdd, 2))
	emit(genRb("iLo", tagFusedAdd, 3))
	emit(genRb("iHi", tagFusedAdd, 4))
	emit([=[
				local imm = iLo + iHi * 256; if imm >= 32768 then imm = imm - 65536 end
]=])
	emit("\t\t\t\tlocal val = " .. rBank .. "(bank, regMap, uvTag, src)\n")
	emit("\t\t\t\t" .. wBank .. "(bank, regMap, uvTag, dst, val + imm)\n")

	emit("\t\t\telseif tag == " .. tostring(tagClosure) .. " then -- TAG_CLOSURE (M3 Site Constructor)\n")
	emit("\t\t\t\t_dispatched = _dispatched + 1; runtimeVmState = ((runtimeVmState or 0) * 33 + tag * 17 + 1) % 65521\n")
	emit(genRb("dst", tagClosure, 1))
	emit(genRb("sLo", tagClosure, 2))
	emit(genRb("sHi", tagClosure, 3))
	emit(genRb("cLo", tagClosure, 4))
	emit(genRb("cHi", tagClosure, 5))
	emit(genRb("numUpvals", tagClosure, 6))
	emit([=[
				local siteId = sLo + sHi * 256
				local childIdx = cLo + cHi * 256
				local childUvs = {}
				for _u = 1, numUpvals do
					local _uOff = 6 + (_u - 1) * 2
					local _enc_isP = stream[i]; if _enc_isP == nil then error('[ZeroLua vNext] Truncated operand in instruction stream', 0) end
					local _pk_isP = protoKey[((i + regionIdx - 1) % _pkLen) + 1] or 17
					local _tweak_isP = (]=] .. tostring(tagClosure) .. [=[ * _lM1 + (_uOff + 1) * _lM2 + _lOff) % 256
					local isP = (_enc_isP - rolling * _encM1 - _baseDec - i * _encM2 - _pk_isP * _encM3 - _tweak_isP) % 256
					_wire = (_wire * 65599 + _enc_isP * 257 + i * 19 + _pk_isP * 17 + 1) % 4294967291
					rolling = (rolling * 53 + _enc_isP * 17 + isP * 7 + i * 11 + _regSt3 + _pk_isP * 13 + _tweak_isP) % 256
					i = i + 1
					local _enc_idx = stream[i]; if _enc_idx == nil then error('[ZeroLua vNext] Truncated operand in instruction stream', 0) end
					local _pk_idx = protoKey[((i + regionIdx - 1) % _pkLen) + 1] or 17
					local _tweak_idx = (]=] .. tostring(tagClosure) .. [=[ * _lM1 + (_uOff + 2) * _lM2 + _lOff) % 256
					local idx = (_enc_idx - rolling * _encM1 - _baseDec - i * _encM2 - _pk_idx * _encM3 - _tweak_idx) % 256
					_wire = (_wire * 65599 + _enc_idx * 257 + i * 19 + _pk_idx * 17 + 1) % 4294967291
					rolling = (rolling * 53 + _enc_idx * 17 + idx * 7 + i * 11 + _regSt3 + _pk_idx * 13 + _tweak_idx) % 256
					i = i + 1
					if isP == 1 then
						childUvs[_u] = (uvs and uvs[idx + 1])
					else
]=])
	emit("\t\t\t\t\t\tchildUvs[_u] = " .. rBank .. "(bank, regMap, uvTag, idx)\n")
	emit([=[
					end
				end
				local childFn
				if _bL then
     if not _canonicalVerified then error("[ZeroLua:P03]", 0) end
     if not _consumerTicket then
      local grant = frameScratch and _frameTickets[frameScratch]
      if not grant then
       grant = {{}, {}}
       if frameScratch then _frameTickets[frameScratch] = grant end
      end
      _consumerTicket = grant[1]; _consumerRecord = grant[2]
      _consumerTickets[_consumerTicket] = _consumerRecord
     end
     _consumerRecord[1] = 1; _consumerRecord[2] = K; _consumerRecord[3] = regionIdx
     _consumerRecord[4] = _instrPos; _consumerRecord[5] = childIdx; _consumerRecord[6] = 4
     _bL(regionIdx, _instrPos, 1, _cs(), _consumerTicket)
    end
				if type(hostBridge) == "function" and closureCap then
					childFn = hostBridge(closureCap, dst, childIdx - 1, 0, bank, regMap, uvTag, va, 0, _instrPos, _cs(), siteId)
				end
				if _eL then _eL() end
    if type(childFn) ~= "function" then error("[ZeroLua:C01]", 0) end
]=])
	emit("\t\t\t\t" .. wBank .. "(bank, regMap, uvTag, dst, childFn)\n")

	emit([=[
			else
				error("[ZeroLua vNext] Invalid instruction tag: " .. tostring(tag), 0)
			end
		end

		if _dispatched == 0 and streamLen > 0 then
			error("[ZeroLua Security] Empty dispatch execution", 0)
		end

  if _consumerTicket then _consumerTickets[_consumerTicket] = nil end
		local _calcComm = (_wire % 65536 + math.floor(_wire / 65536) * 40503) % 65536
		if currentRegion then currentRegion[25] = nil end
		if currentRegion and currentRegion[6] ~= nil and _calcComm ~= currentRegion[6] then
			error("[ZeroLua Debug] fail-closed Invariant Violation: Region wire integrity mismatch", 0)
			return nil, _calcComm, runtimeVmState
		end

		return retState, _calcComm, runtimeVmState
	end, _consumeTicket, _consumeSynthGrant
end)(]=] .. (canonicalProviderName or "nil") .. [=[, ]=] .. (canonicalByteDecoderName or "nil") .. [=[)]=])

	return table.concat(out)
end


return RegionDecoder
