-- This Script is Part of the Zero Impact Obfuscator
--
-- ir_verifier.lua
--
-- Strict IR Graph Verifier.
-- Validates instruction semantics, graph connectivity, domain boundaries, and region terminators.

local IRVerifier = {}
local EffectModel = require("zerolua.compiler.effect_model")

function IRVerifier.verifyRegions(regions, protoId, stageName)
	if type(regions) ~= "table" then
		error(string.format("[Verifier] [%s] Proto %s: regions is not a table", stageName, tostring(protoId)))
	end

	local validRegionIds = {}
	for i, reg in ipairs(regions) do
		if validRegionIds[reg.id] then
			error(string.format("[Verifier] [%s] Proto %s: Duplicate Region ID %d", stageName, tostring(protoId), reg.id))
		end
		validRegionIds[reg.id] = true
	end
	
	-- A valid terminator must end the region
	-- Valid terminators in regions usually set jumpId / nextId correctly
	for i, reg in ipairs(regions) do
		if not reg.id then
			error(string.format("[Verifier] [%s] Proto %s: Region at index %d has no id", stageName, tostring(protoId), i))
		end
		
		local numOps = #(reg.opNames or {})
		local lastOp = (numOps > 0) and reg.opNames[numOps] or nil
		
		if reg.jumpId and reg.jumpId > 0 then
			if not validRegionIds[reg.jumpId] then
				error(string.format("[Verifier] [%s] Proto %s Region %d: Invalid jumpId %d", stageName, tostring(protoId), reg.id, reg.jumpId))
			end
			if lastOp ~= "JMP" and lastOp ~= "JMP_COND" and lastOp ~= "FORLOOP" and lastOp ~= "TFORLOOP" and lastOp ~= "FORPREP" and lastOp ~= "FORIN_PREP" then
				error(string.format("[Verifier] [%s] Proto %s Region %d: Has jumpId but last op is %s", stageName, tostring(protoId), reg.id, tostring(lastOp)))
			end
		end
		
		if reg.nextId and reg.nextId > 0 and not validRegionIds[reg.nextId] then
			error(string.format("[Verifier] [%s] Proto %s Region %d: Invalid nextId %d", stageName, tostring(protoId), reg.id, reg.nextId))
		end
		
		for j, op in ipairs(reg.opNames or {}) do
			if type(op) ~= "string" and type(op) ~= "number" then
				error(string.format("[Verifier] [%s] Proto %s Region %d: Invalid opcode at index %d", stageName, tostring(protoId), reg.id, j))
			end
			-- Check effect model to ensure it is registered
			local isKnown = EffectModel.isKnownOpcode(tostring(op))
			if not isKnown then
				error(string.format("[Verifier] [%s] Proto %s Region %d: Opcode %s is not recognized", stageName, tostring(protoId), reg.id, tostring(op)))
			end
			local eff = EffectModel.getEffects(tostring(op))
		end
	end
end

return IRVerifier
