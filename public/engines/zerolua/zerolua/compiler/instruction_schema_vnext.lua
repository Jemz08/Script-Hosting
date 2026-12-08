-- This Script is Part of the Zero Lua Obfuscator v10 (Stage 7)
--
-- instruction_schema_vnext.lua
--
-- Schema and serializer for format-vNext variable-length instructions.
-- Eliminates universal 10-byte physical frames and raw A/B/C/H/D node tuples.
-- Enforces compile-time boundary validation without silent truncation.

local InstructionSchemaVNext = {}

InstructionSchemaVNext.FORMAT_VERSION = 1
InstructionSchemaVNext.FORMAT_NAME = "vNext-0.2"

-- Opcodes
InstructionSchemaVNext.TAG_MOVE       = 1
InstructionSchemaVNext.TAG_RETURN     = 2
InstructionSchemaVNext.TAG_LOADK      = 3
InstructionSchemaVNext.TAG_LOADBOOL   = 4
InstructionSchemaVNext.TAG_LOADNIL    = 5
InstructionSchemaVNext.TAG_GETGLOBAL  = 6
InstructionSchemaVNext.TAG_SETGLOBAL  = 7
InstructionSchemaVNext.TAG_GETUPVAL   = 8
InstructionSchemaVNext.TAG_SETUPVAL   = 9
InstructionSchemaVNext.TAG_GETTABLE   = 10
InstructionSchemaVNext.TAG_SETTABLE   = 11
InstructionSchemaVNext.TAG_NEWTABLE   = 12
InstructionSchemaVNext.TAG_ALU_BIN    = 13
InstructionSchemaVNext.TAG_ALU_UN     = 14
InstructionSchemaVNext.TAG_CALL       = 15
InstructionSchemaVNext.TAG_JMP        = 16
InstructionSchemaVNext.TAG_CMP_BRANCH = 17
InstructionSchemaVNext.TAG_FORLOOP    = 18
InstructionSchemaVNext.TAG_FORPREP    = 19

-- Return modes
InstructionSchemaVNext.RET_MODE_NONE   = 0
InstructionSchemaVNext.RET_MODE_ONE    = 1
InstructionSchemaVNext.RET_MODE_MULTI  = 2
InstructionSchemaVNext.RET_MODE_VARARG = 3
InstructionSchemaVNext.RET_MODE_FIXED_VARARG = 4

-- ALU Binary sub-operations
InstructionSchemaVNext.ALU_ADD    = 1
InstructionSchemaVNext.ALU_SUB    = 2
InstructionSchemaVNext.ALU_MUL    = 3
InstructionSchemaVNext.ALU_DIV    = 4
InstructionSchemaVNext.ALU_MOD    = 5
InstructionSchemaVNext.ALU_POW    = 6
InstructionSchemaVNext.ALU_CONCAT = 7

-- ALU Unary sub-operations
InstructionSchemaVNext.ALU_UNM = 1
InstructionSchemaVNext.ALU_NOT = 2
InstructionSchemaVNext.ALU_LEN = 3

-- Comparison operations
InstructionSchemaVNext.CMP_EQ = 1
InstructionSchemaVNext.CMP_LT = 2
InstructionSchemaVNext.CMP_LE = 3

-- Luau extended register frames support up to 512 registers (0..511)
InstructionSchemaVNext.MAX_REGISTER = 511
InstructionSchemaVNext.MIN_REGISTER = 0

function InstructionSchemaVNext.validateRegister(reg, roleName)
	roleName = roleName or "register"
	if type(reg) ~= "number" or math.floor(reg) ~= reg then
		error(string.format("[vNext Schema] %s must be an integer, got %s", roleName, tostring(reg)), 0)
	end
	if reg < InstructionSchemaVNext.MIN_REGISTER or reg > InstructionSchemaVNext.MAX_REGISTER then
		error(string.format("[vNext Schema] %s out of bounds [%d, %d]: %d",
			roleName, InstructionSchemaVNext.MIN_REGISTER, InstructionSchemaVNext.MAX_REGISTER, reg), 0)
	end
	return reg % 256
end

function InstructionSchemaVNext.validateU16(val, roleName)
	roleName = roleName or "index"
	if type(val) ~= "number" or math.floor(val) ~= val then
		error(string.format("[vNext Schema] %s must be an integer, got %s", roleName, tostring(val)), 0)
	end
	if val < 0 or val > 65535 then
		error(string.format("[vNext Schema] %s out of u16 bounds [0, 65535]: %d", roleName, val), 0)
	end
	return val
end

function InstructionSchemaVNext.validateI16(val, roleName)
	roleName = roleName or "offset"
	if type(val) ~= "number" or math.floor(val) ~= val then
		error(string.format("[vNext Schema] %s must be an integer, got %s", roleName, tostring(val)), 0)
	end
	if val < -32768 or val > 32767 then
		error(string.format("[vNext Schema] %s out of i16 bounds [-32768, 32767]: %d", roleName, val), 0)
	end
	return val
end

function InstructionSchemaVNext.encodeVarintU16(val, roleName)
	roleName = roleName or "varint"
	if type(val) ~= "number" or math.floor(val) ~= val then
		error(string.format("[vNext Schema] %s must be an integer, got %s", roleName, tostring(val)), 0)
	end
	if val < 0 or val > 65535 then
		error(string.format("[vNext Schema] %s out of bounds [0, 65535]: %d", roleName, val), 0)
	end
	if val < 128 then
		return { val }
	elseif val < 16384 then
		return { (val % 128) + 128, math.floor(val / 128) }
	else
		return { (val % 128) + 128, (math.floor(val / 128) % 128) + 128, math.floor(val / 16384) }
	end
end

function InstructionSchemaVNext.decodeVarintU16(byteReader, tagVal, startOrdinal)
	local b1 = byteReader(tagVal, startOrdinal)
	if b1 < 128 then
		return b1, 1
	end
	local b2 = byteReader(tagVal, startOrdinal + 1)
	if b2 < 128 then
		if b2 == 0 then error("[ZeroLua vNext] Noncanonical overlong varint sequence", 0) end
		local val = (b1 - 128) + b2 * 128
		if val > 65535 then error("[ZeroLua vNext] Varint overflow [0, 65535]", 0) end
		return val, 2
	end
	local b3 = byteReader(tagVal, startOrdinal + 2)
	if b3 >= 128 or b3 > 3 then
		error("[ZeroLua vNext] Varint overflow [0, 65535]", 0)
	end
	if b3 == 0 and b2 == 128 then error("[ZeroLua vNext] Noncanonical overlong varint sequence", 0) end
	local val = (b1 - 128) + (b2 - 128) * 128 + b3 * 16384
	if val > 65535 then error("[ZeroLua vNext] Varint overflow [0, 65535]", 0) end
	return val, 3
end

function InstructionSchemaVNext.getSemanticAccess(instr)
	if type(instr) ~= "table" then return nil end
	local op = instr.op
	if op == "LOADK" then
		local kIdx = instr.kIdx or instr.k or 0
		return {
			accessKind = "CONST_READ",
			allowedPoolIndex1 = kIdx + 1,
			maxResolutions = 1
		}
	elseif op == "GETGLOBAL" then
		local kIdx = instr.kIdx or instr.k or 0
		return {
			accessKind = "ENV_READ_NAME",
			allowedPoolIndex1 = kIdx + 1,
			maxResolutions = 1
		}
	elseif op == "SETGLOBAL" then
		local kIdx = instr.kIdx or instr.k or 0
		return {
			accessKind = "ENV_WRITE_NAME",
			allowedPoolIndex1 = kIdx + 1,
			maxResolutions = 1
		}
	elseif op == "CLOSURE" then
		local childIdx = instr.childIdx or ((instr.B or 0) + 1)
		return {
			accessKind = "CHILD_CREATE",
			allowedPoolIndex1 = childIdx,
			maxResolutions = 1,
			childDescriptorId = childIdx
		}
	end
	return nil
end

function InstructionSchemaVNext.encodeInstruction(instr, opMap, grammarFamily)
	grammarFamily = (grammarFamily == 2) and 2 or 1
	local function getTag(opName, defaultTag)
		return (opMap and opMap[opName]) or defaultTag
	end
	if type(instr) ~= "table" then
		error("[vNext Schema] Instruction must be a table", 0)
	end

	local op = instr.op
	local bytes = {}

	if op == "MOVE" then
		local dst = InstructionSchemaVNext.validateRegister(instr.dst, "MOVE dst")
		local src = InstructionSchemaVNext.validateRegister(instr.src, "MOVE src")
		bytes[1] = getTag("MOVE", InstructionSchemaVNext.TAG_MOVE)
		if grammarFamily == 2 then
			-- Grammar Family 2: Inverted register layout [TAG, SRC, DST]
			bytes[2] = src
			bytes[3] = dst
		else
			-- Grammar Family 1: Canonical register layout [TAG, DST, SRC]
			bytes[2] = dst
			bytes[3] = src
		end

	elseif op == "RETURN" then
		bytes[1] = getTag("RETURN", InstructionSchemaVNext.TAG_RETURN)
		local mode = instr.mode
		if mode == InstructionSchemaVNext.RET_MODE_NONE or mode == "NONE" or (mode == nil and instr.reg == nil and instr.count == nil) then
			bytes[2] = InstructionSchemaVNext.RET_MODE_NONE
		elseif mode == InstructionSchemaVNext.RET_MODE_ONE or mode == "ONE" or (mode == nil and instr.reg ~= nil and (instr.count == nil or instr.count == 1)) then
			local reg = InstructionSchemaVNext.validateRegister(instr.reg, "RETURN reg")
			bytes[2] = InstructionSchemaVNext.RET_MODE_ONE
			bytes[3] = reg
		elseif mode == InstructionSchemaVNext.RET_MODE_MULTI or mode == "MULTI" then
			local reg = InstructionSchemaVNext.validateRegister(instr.reg or instr.startReg, "RETURN startReg")
			local count = InstructionSchemaVNext.validateRegister(instr.count, "RETURN count")
			bytes[2] = InstructionSchemaVNext.RET_MODE_MULTI
			bytes[3] = reg
			bytes[4] = count
		elseif mode == InstructionSchemaVNext.RET_MODE_VARARG or mode == "VARARG" then
			bytes[2] = InstructionSchemaVNext.RET_MODE_VARARG
		elseif mode == InstructionSchemaVNext.RET_MODE_FIXED_VARARG or mode == "FIXED_VARARG" then
			local reg = InstructionSchemaVNext.validateRegister(instr.reg or instr.startReg, "RETURN startReg")
			local count = InstructionSchemaVNext.validateRegister(instr.count, "RETURN fixed count")
			bytes[2] = InstructionSchemaVNext.RET_MODE_FIXED_VARARG
			bytes[3] = reg
			bytes[4] = count
		else
			error(string.format("[vNext Schema] Unsupported RETURN mode: %s", tostring(mode)), 0)
		end

	elseif op == "LOADK" then
		local dst = InstructionSchemaVNext.validateRegister(instr.dst, "LOADK dst")
		local kIdx = InstructionSchemaVNext.validateU16(instr.kIdx or instr.k, "LOADK constant index")
		bytes[1] = getTag("LOADK", InstructionSchemaVNext.TAG_LOADK)
		if grammarFamily == 2 then
			bytes[2] = dst
			local vBytes = InstructionSchemaVNext.encodeVarintU16(kIdx, "LOADK constant index")
			for _, vb in ipairs(vBytes) do table.insert(bytes, vb) end
		else
			local kLo = kIdx % 256
			local kHi = math.floor(kIdx / 256) % 256
			bytes[2] = dst
			bytes[3] = kLo
			bytes[4] = kHi
		end

	elseif op == "LOADBOOL" then
		local dst = InstructionSchemaVNext.validateRegister(instr.dst, "LOADBOOL dst")
		local bVal = (instr.val == true or instr.val == 1) and 1 or 0
		bytes[1] = getTag("LOADBOOL", InstructionSchemaVNext.TAG_LOADBOOL)
		bytes[2] = dst
		bytes[3] = bVal

	elseif op == "LOADNIL" then
		local dst = InstructionSchemaVNext.validateRegister(instr.dst, "LOADNIL dst")
		local count = InstructionSchemaVNext.validateRegister(instr.count or 1, "LOADNIL count")
		bytes[1] = getTag("LOADNIL", InstructionSchemaVNext.TAG_LOADNIL)
		bytes[2] = dst
		bytes[3] = count

	elseif op == "GETGLOBAL" then
		local dst = InstructionSchemaVNext.validateRegister(instr.dst, "GETGLOBAL dst")
		local kIdx = InstructionSchemaVNext.validateU16(instr.kIdx or instr.k, "GETGLOBAL constant index")
		bytes[1] = getTag("GETGLOBAL", InstructionSchemaVNext.TAG_GETGLOBAL)
		if grammarFamily == 2 then
			bytes[2] = dst
			local vBytes = InstructionSchemaVNext.encodeVarintU16(kIdx, "GETGLOBAL constant index")
			for _, vb in ipairs(vBytes) do table.insert(bytes, vb) end
		else
			local kLo = kIdx % 256
			local kHi = math.floor(kIdx / 256) % 256
			bytes[2] = dst
			bytes[3] = kLo
			bytes[4] = kHi
		end

	elseif op == "SETGLOBAL" then
		local src = InstructionSchemaVNext.validateRegister(instr.src, "SETGLOBAL src")
		local kIdx = InstructionSchemaVNext.validateU16(instr.kIdx or instr.k, "SETGLOBAL constant index")
		bytes[1] = getTag("SETGLOBAL", InstructionSchemaVNext.TAG_SETGLOBAL)
		if grammarFamily == 2 then
			bytes[2] = src
			local vBytes = InstructionSchemaVNext.encodeVarintU16(kIdx, "SETGLOBAL constant index")
			for _, vb in ipairs(vBytes) do table.insert(bytes, vb) end
		else
			local kLo = kIdx % 256
			local kHi = math.floor(kIdx / 256) % 256
			bytes[2] = src
			bytes[3] = kLo
			bytes[4] = kHi
		end

	elseif op == "GETUPVAL" then
		local dst = InstructionSchemaVNext.validateRegister(instr.dst, "GETUPVAL dst")
		local uv = InstructionSchemaVNext.validateRegister(instr.uv, "GETUPVAL upvalue index")
		bytes[1] = getTag("GETUPVAL", InstructionSchemaVNext.TAG_GETUPVAL)
		bytes[2] = dst
		bytes[3] = uv

	elseif op == "SETUPVAL" then
		local src = InstructionSchemaVNext.validateRegister(instr.src, "SETUPVAL src")
		local uv = InstructionSchemaVNext.validateRegister(instr.uv, "SETUPVAL upvalue index")
		bytes[1] = getTag("SETUPVAL", InstructionSchemaVNext.TAG_SETUPVAL)
		bytes[2] = src
		bytes[3] = uv

	elseif op == "GETTABLE" then
		local dst = InstructionSchemaVNext.validateRegister(instr.dst, "GETTABLE dst")
		local tbl = InstructionSchemaVNext.validateRegister(instr.tbl, "GETTABLE table register")
		local key = InstructionSchemaVNext.validateRegister(instr.key, "GETTABLE key register")
		bytes[1] = getTag("GETTABLE", InstructionSchemaVNext.TAG_GETTABLE)
		bytes[2] = dst
		bytes[3] = tbl
		bytes[4] = key

	elseif op == "SETTABLE" then
		local tbl = InstructionSchemaVNext.validateRegister(instr.tbl, "SETTABLE table register")
		local key = InstructionSchemaVNext.validateRegister(instr.key, "SETTABLE key register")
		local val = InstructionSchemaVNext.validateRegister(instr.val, "SETTABLE value register")
		bytes[1] = getTag("SETTABLE", InstructionSchemaVNext.TAG_SETTABLE)
		bytes[2] = tbl
		bytes[3] = key
		bytes[4] = val

	elseif op == "NEWTABLE" then
		local dst = InstructionSchemaVNext.validateRegister(instr.dst, "NEWTABLE dst")
		local arrSize = InstructionSchemaVNext.validateRegister(instr.arrSize or 0, "NEWTABLE arrSize")
		local hashSize = InstructionSchemaVNext.validateRegister(instr.hashSize or 0, "NEWTABLE hashSize")
		bytes[1] = getTag("NEWTABLE", InstructionSchemaVNext.TAG_NEWTABLE)
		bytes[2] = dst
		bytes[3] = arrSize
		bytes[4] = hashSize

	elseif op == "ADD" or op == "SUB" or op == "MUL" or op == "DIV" or op == "MOD" or op == "POW" or op == "CONCAT" then
		local aluMap = {
			ADD = InstructionSchemaVNext.ALU_ADD,
			SUB = InstructionSchemaVNext.ALU_SUB,
			MUL = InstructionSchemaVNext.ALU_MUL,
			DIV = InstructionSchemaVNext.ALU_DIV,
			MOD = InstructionSchemaVNext.ALU_MOD,
			POW = InstructionSchemaVNext.ALU_POW,
			CONCAT = InstructionSchemaVNext.ALU_CONCAT,
		}
		local aluSubOp = aluMap[op]
		local dst = InstructionSchemaVNext.validateRegister(instr.dst, op .. " dst")
		local s1  = InstructionSchemaVNext.validateRegister(instr.src1 or instr.s1, op .. " src1")
		local s2  = InstructionSchemaVNext.validateRegister(instr.src2 or instr.s2, op .. " src2")
		bytes[1] = getTag("ALU_BIN", InstructionSchemaVNext.TAG_ALU_BIN)
		bytes[2] = aluSubOp
		if grammarFamily == 2 then
			-- Grammar Family 2: [TAG, SUBOP, S1, S2, DST]
			bytes[3] = s1
			bytes[4] = s2
			bytes[5] = dst
		else
			-- Grammar Family 1: [TAG, SUBOP, DST, S1, S2]
			bytes[3] = dst
			bytes[4] = s1
			bytes[5] = s2
		end

	elseif op == "UNM" or op == "NOT" or op == "LEN" then
		local unMap = {
			UNM = InstructionSchemaVNext.ALU_UNM,
			NOT = InstructionSchemaVNext.ALU_NOT,
			LEN = InstructionSchemaVNext.ALU_LEN,
		}
		local unSubOp = unMap[op]
		local dst = InstructionSchemaVNext.validateRegister(instr.dst, op .. " dst")
		local src = InstructionSchemaVNext.validateRegister(instr.src, op .. " src")
		bytes[1] = getTag("ALU_UN", InstructionSchemaVNext.TAG_ALU_UN)
		bytes[2] = unSubOp
		bytes[3] = dst
		bytes[4] = src

	elseif op == "CALL" then
		local func = InstructionSchemaVNext.validateRegister(instr.func, "CALL func")
		local numArgs = InstructionSchemaVNext.validateRegister((instr.numArgs or 0) % 256, "CALL numArgs")
		local numResults = InstructionSchemaVNext.validateRegister((instr.numResults or 0) % 256, "CALL numResults")
		bytes[1] = getTag("CALL", InstructionSchemaVNext.TAG_CALL)
		bytes[2] = func
		bytes[3] = numArgs
		bytes[4] = numResults
		bytes[5] = InstructionSchemaVNext.CALL_PB_PLAIN

	elseif op == "JMP" then
		local off = InstructionSchemaVNext.validateI16(instr.offset or 0, "JMP offset")
		local offU = (off + 65536) % 65536
		bytes[1] = getTag("JMP", InstructionSchemaVNext.TAG_JMP)
		bytes[2] = offU % 256
		bytes[3] = math.floor(offU / 256) % 256

	elseif op == "EQ" or op == "LT" or op == "LE" then
		local cmpMap = {
			EQ = InstructionSchemaVNext.CMP_EQ,
			LT = InstructionSchemaVNext.CMP_LT,
			LE = InstructionSchemaVNext.CMP_LE,
		}
		local cmpOp = cmpMap[op]
		local left = InstructionSchemaVNext.validateRegister(instr.left or instr.s1, op .. " left")
		local right = InstructionSchemaVNext.validateRegister(instr.right or instr.s2, op .. " right")
		local sense = (instr.sense == true or instr.sense == 1) and 1 or 0
		local off = InstructionSchemaVNext.validateI16(instr.offset or 1, op .. " offset")
		local offU = (off + 65536) % 65536
		bytes[1] = getTag("CMP_BRANCH", InstructionSchemaVNext.TAG_CMP_BRANCH)
		bytes[2] = cmpOp
		bytes[3] = left
		bytes[4] = right
		bytes[5] = sense
		bytes[6] = offU % 256
		bytes[7] = math.floor(offU / 256) % 256

	elseif op == "FORLOOP" then
		local base = InstructionSchemaVNext.validateRegister(instr.base, "FORLOOP base")
		local off = InstructionSchemaVNext.validateI16(instr.offset or 0, "FORLOOP offset")
		local offU = (off + 65536) % 65536
		bytes[1] = getTag("FORLOOP", InstructionSchemaVNext.TAG_FORLOOP)
		bytes[2] = base
		bytes[3] = offU % 256
		bytes[4] = math.floor(offU / 256) % 256

	elseif op == "FORPREP" then
		local base = InstructionSchemaVNext.validateRegister(instr.base, "FORPREP base")
		local off = InstructionSchemaVNext.validateI16(instr.offset or 0, "FORPREP offset")
		local offU = (off + 65536) % 65536
		bytes[1] = getTag("FORPREP", InstructionSchemaVNext.TAG_FORPREP)
		bytes[2] = base
		bytes[3] = offU % 256
		bytes[4] = math.floor(offU / 256) % 256

	elseif op == "FUSED_ADD_IMM" then
		local dst = InstructionSchemaVNext.validateRegister(instr.dst, "FUSED_ADD_IMM dst")
		local src = InstructionSchemaVNext.validateRegister(instr.src, "FUSED_ADD_IMM src")
		local immVal = InstructionSchemaVNext.validateI16(instr.imm or 0, "FUSED_ADD_IMM imm")
		local immU = (immVal + 65536) % 65536
		bytes[1] = getTag("FUSED_ADD_IMM", InstructionSchemaVNext.TAG_FUSED_ADD_IMM)
		bytes[2] = dst
		bytes[3] = src
		bytes[4] = immU % 256
		bytes[5] = math.floor(immU / 256) % 256

	elseif op == "CLOSURE" then
		local dst = InstructionSchemaVNext.validateRegister(instr.dst, "CLOSURE dst")
		local siteId = InstructionSchemaVNext.validateU16(instr.siteId or 1, "CLOSURE siteId")
		local childIdx = InstructionSchemaVNext.validateU16(instr.childIdx or instr.kIdx or 1, "CLOSURE childIdx")
		local upvals = instr.upvals or {}
		bytes[1] = getTag("CLOSURE", InstructionSchemaVNext.TAG_CLOSURE)
		bytes[2] = dst
		bytes[3] = siteId % 256
		bytes[4] = math.floor(siteId / 256) % 256
		bytes[5] = childIdx % 256
		bytes[6] = math.floor(childIdx / 256) % 256
		bytes[7] = #upvals % 256
		for _, uv in ipairs(upvals) do
			local isParent = (uv.isParentUpval or uv[1] == 1 or uv[1] == true) and 1 or 0
			local idx = InstructionSchemaVNext.validateRegister(uv.index or uv[2] or 0, "CLOSURE upval index")
			table.insert(bytes, isParent)
			table.insert(bytes, idx)
		end

	elseif op == "CALL_EXPAND_RET" or op == "CALL_EXPAND" or op == "CALL_RET" then
		local func = InstructionSchemaVNext.validateRegister(instr.func, op .. " func")
		local numArgs = InstructionSchemaVNext.validateRegister(instr.numArgs % 256, op .. " numArgs")
		local numResults = InstructionSchemaVNext.validateRegister(instr.numResults % 256, op .. " numResults")
		local variant = InstructionSchemaVNext.CALL_PB_RET
		if op == "CALL_EXPAND" then
			variant = InstructionSchemaVNext.CALL_PB_EXPAND
		elseif op == "CALL_EXPAND_RET" then
			variant = InstructionSchemaVNext.CALL_PB_EXPAND_RET
		end
		bytes[1] = getTag("CALL", InstructionSchemaVNext.TAG_CALL)
		bytes[2] = func
		bytes[3] = numArgs
		bytes[4] = numResults
		bytes[5] = variant

	elseif op == "CALL_TABLE_APPEND" then
		local target = InstructionSchemaVNext.validateRegister(instr.target, "CALL_TABLE_APPEND target")
		local func = InstructionSchemaVNext.validateRegister(instr.func, "CALL_TABLE_APPEND func")
		local opC = InstructionSchemaVNext.validateRegister(instr.opC % 256, "CALL_TABLE_APPEND opC")
		bytes[1] = getTag("CALL", InstructionSchemaVNext.TAG_CALL)
		bytes[2] = target
		bytes[3] = func
		bytes[4] = opC
		bytes[5] = InstructionSchemaVNext.CALL_PB_TABLE_APPEND

	elseif op == "FORIN_PREP" then
		local iter = InstructionSchemaVNext.validateRegister(instr.base, "FORIN_PREP base")
		local state = InstructionSchemaVNext.validateRegister((instr.state or 0) % 256, "FORIN_PREP state")
		local ctrl = InstructionSchemaVNext.validateRegister((instr.ctrl or 0) % 256, "FORIN_PREP ctrl")
		bytes[1] = getTag("CALL", InstructionSchemaVNext.TAG_CALL)
		bytes[2] = iter
		bytes[3] = state
		bytes[4] = ctrl
		bytes[5] = InstructionSchemaVNext.CALL_PB_FORIN_PREP

	elseif op == "VARARG" then
		local dst = InstructionSchemaVNext.validateRegister(instr.dst, "VARARG dst")
		local count = (instr.count == -1 or instr.count == 255) and 255 or InstructionSchemaVNext.validateRegister((instr.count or 0) % 256, "VARARG count")
		local arrIdx = InstructionSchemaVNext.validateRegister((instr.arrIdx or instr.opC or 0) % 256, "VARARG array index")
		bytes[1] = getTag("VARARG", InstructionSchemaVNext.TAG_VARARG)
		bytes[2] = dst
		bytes[3] = count
		bytes[4] = arrIdx

	elseif op == "ROBLOX_GETSERVICE" then
		local dst = InstructionSchemaVNext.validateRegister(instr.dst, "ROBLOX_GETSERVICE dst")
		local src = InstructionSchemaVNext.validateRegister(instr.src, "ROBLOX_GETSERVICE src")
		local kIdx = InstructionSchemaVNext.validateU16(instr.kIdx or 0, "ROBLOX_GETSERVICE kIdx")
		bytes[1] = getTag("GETTABLE", InstructionSchemaVNext.TAG_GETTABLE)
		bytes[2] = dst
		bytes[3] = src
		bytes[4] = kIdx % 256

	elseif op == "TABLE_SET_CHAIN" then
		local tbl = InstructionSchemaVNext.validateRegister(instr.tbl, "TABLE_SET_CHAIN tbl")
		local key = InstructionSchemaVNext.validateRegister(instr.key, "TABLE_SET_CHAIN key")
		local val = InstructionSchemaVNext.validateRegister(instr.val, "TABLE_SET_CHAIN val")
		bytes[1] = getTag("SETTABLE", InstructionSchemaVNext.TAG_SETTABLE)
		bytes[2] = tbl
		bytes[3] = key
		bytes[4] = val

	elseif op == "GETTABLE_K" then
		local dst = InstructionSchemaVNext.validateRegister(instr.dst, "GETTABLE_K dst")
		local tbl = InstructionSchemaVNext.validateRegister(instr.tbl, "GETTABLE_K tbl")
		local kIdx = InstructionSchemaVNext.validateU16(instr.kIdx or 0, "GETTABLE_K kIdx")
		bytes[1] = getTag("GETTABLE", InstructionSchemaVNext.TAG_GETTABLE)
		bytes[2] = dst
		bytes[3] = tbl
		bytes[4] = kIdx % 256

	elseif op == "SETTABLE_K" then
		local tbl = InstructionSchemaVNext.validateRegister(instr.tbl, "SETTABLE_K tbl")
		local keyK = InstructionSchemaVNext.validateU16(instr.keyK or 0, "SETTABLE_K keyK")
		local val = InstructionSchemaVNext.validateRegister(instr.val, "SETTABLE_K val")
		bytes[1] = getTag("SETTABLE", InstructionSchemaVNext.TAG_SETTABLE)
		bytes[2] = tbl
		bytes[3] = keyK % 256
		bytes[4] = val

	elseif op == "ADD_K" then
		local dst = InstructionSchemaVNext.validateRegister(instr.dst, "ADD_K dst")
		local s1 = InstructionSchemaVNext.validateRegister(instr.src1, "ADD_K src1")
		local kIdx = InstructionSchemaVNext.validateU16(instr.kIdx or 0, "ADD_K kIdx")
		bytes[1] = getTag("ALU_BIN", InstructionSchemaVNext.TAG_ALU_BIN)
		bytes[2] = InstructionSchemaVNext.ALU_ADD
		bytes[3] = dst
		bytes[4] = s1
		bytes[5] = kIdx % 256

	elseif op == "LOADK_SETTABLE" or op == "ADD_SETTABLE" or op == "GETTABLE_SETTABLE" then
		local tbl = InstructionSchemaVNext.validateRegister(instr.tbl, op .. " tbl")
		local key = InstructionSchemaVNext.validateRegister((instr.kKey or instr.key or 0) % 256, op .. " key")
		local val = InstructionSchemaVNext.validateRegister((instr.kVal or instr.val or 0) % 256, op .. " val")
		bytes[1] = getTag("SETTABLE", InstructionSchemaVNext.TAG_SETTABLE)
		bytes[2] = tbl
		bytes[3] = key
		bytes[4] = val

	elseif op == "LOADK_MOVE" or op == "ADD_MOVE" or op == "CONCAT_MOVE" then
		local dst = InstructionSchemaVNext.validateRegister(instr.dst, op .. " dst")
		local src = InstructionSchemaVNext.validateRegister((instr.src or instr.src1 or 0) % 256, op .. " src")
		bytes[1] = getTag("MOVE", InstructionSchemaVNext.TAG_MOVE)
		bytes[2] = dst
		bytes[3] = src

	elseif op == "LOADK_CALL" or op == "GETTABLE_CALL" or op == "GETUPVAL_CALL" or op == "GETGLOBAL_CALL" or op == "MOVE_CALL" then
		local dst = InstructionSchemaVNext.validateRegister(instr.dst, op .. " dst")
		local numArgs = InstructionSchemaVNext.validateRegister((instr.numArgs or 0) % 256, op .. " numArgs")
		bytes[1] = getTag("CALL", InstructionSchemaVNext.TAG_CALL)
		bytes[2] = dst
		bytes[3] = numArgs
		bytes[4] = 0
		bytes[5] = InstructionSchemaVNext.CALL_PB_PLAIN

	else
		error(string.format("[vNext Schema] Unsupported experimental operation: %s", tostring(op)), 0)
	end

	return bytes
end

function InstructionSchemaVNext.encodeRegion(instructions, opMap)
	local stream = {}
	for idx, instr in ipairs(instructions or {}) do
		local enc = InstructionSchemaVNext.encodeInstruction(instr, opMap)
		for _, b in ipairs(enc) do
			table.insert(stream, b)
		end
	end
	return stream
end


-- ============================================================================
-- M2 Fused Operation Extensions
-- ============================================================================
InstructionSchemaVNext.TAG_FUSED_ADD_IMM  = 20
InstructionSchemaVNext.TAG_FUSED_GET_CALL = 21

function InstructionSchemaVNext.encodeFusedAddImm(dst, src, imm)
	dst = InstructionSchemaVNext.validateRegister(dst, "FUSED_ADD_IMM dst")
	src = InstructionSchemaVNext.validateRegister(src, "FUSED_ADD_IMM src")
	local immVal = InstructionSchemaVNext.validateI16(imm, "FUSED_ADD_IMM imm")
	local immU = (immVal + 65536) % 65536
	return {
		InstructionSchemaVNext.TAG_FUSED_ADD_IMM,
		dst,
		src,
		immU % 256,
		math.floor(immU / 256) % 256
	}
end



-- ============================================================================
-- M3 Per-Site Closure Constructor
-- ============================================================================
InstructionSchemaVNext.TAG_CLOSURE = 22
InstructionSchemaVNext.TAG_VARARG = 23

-- CALL-family variant selector (mirrors the fused micro-op 'pb' slot so the
-- runtime capability handler can dispatch CALL / CALL_RET / CALL_EXPAND /
-- CALL_EXPAND_RET / CALL_TABLE_APPEND / FORIN_PREP correctly).
InstructionSchemaVNext.CALL_PB_PLAIN       = 0
InstructionSchemaVNext.CALL_PB_RET         = 1
InstructionSchemaVNext.CALL_PB_EXPAND      = 3
InstructionSchemaVNext.CALL_PB_EXPAND_RET  = 4
InstructionSchemaVNext.CALL_PB_TABLE_APPEND = 5
InstructionSchemaVNext.CALL_PB_FORIN_PREP  = 6

function InstructionSchemaVNext.encodeClosureSite(dst, siteId, childIdx, upvals)
	dst = InstructionSchemaVNext.validateRegister(dst, "CLOSURE dst")
	siteId = InstructionSchemaVNext.validateU16(siteId or 1, "CLOSURE siteId")
	childIdx = InstructionSchemaVNext.validateU16(childIdx or 1, "CLOSURE childIdx")
	upvals = upvals or {}

	local bytes = {
		InstructionSchemaVNext.TAG_CLOSURE,
		dst,
		siteId % 256,
		math.floor(siteId / 256) % 256,
		childIdx % 256,
		math.floor(childIdx / 256) % 256,
		#upvals % 256
	}

	for _, uv in ipairs(upvals) do
		-- uv: { isParentUpval = bool, index = number }
		local isParent = (uv.isParentUpval or uv[1] == 1 or uv[1] == true) and 1 or 0
		local idx = InstructionSchemaVNext.validateRegister(uv.index or uv[2] or 0, "CLOSURE upval index")
		table.insert(bytes, isParent)
		table.insert(bytes, idx)
	end

	return bytes
end



function InstructionSchemaVNext.getLaneCoeffs(contextKey, grammarFamily, baseSalt, regId)
	contextKey = contextKey or 13
	grammarFamily = grammarFamily or 1
	if grammarFamily == 2 then
		baseSalt = baseSalt or 1337
		regId = regId or 1
		local s1 = (baseSalt * 17 + regId * 31 + contextKey * 11) % 256
		local m1 = ((s1 * 19 + 43) % 64) * 2 + 1
		local m2 = ((s1 * 31 + 67) % 64) * 2 + 1
		local off = (s1 * 53 + 109) % 256
		return m1, m2, off
	else
		local m1 = ((contextKey * 13 + 37) % 64) * 2 + 1
		local m2 = ((contextKey * 29 + 59) % 64) * 2 + 1
		local off = (contextKey * 43 + 71) % 256
		return m1, m2, off
	end
end

function InstructionSchemaVNext.getRegionKeystreamParameters(baseSalt, regId, contextKey, codecMode, regionState, chainToken, regSeal, grammarFamily)
	baseSalt = baseSalt or 1337
	regId = regId or 1
	contextKey = contextKey or 13
	codecMode = codecMode or 1
	regionState = regionState or 0
	chainToken = chainToken or 0
	regSeal = regSeal or 0
	grammarFamily = grammarFamily or 1

	if grammarFamily == 2 then
		local encM1 = ((regId * 17 + baseSalt * 31 + contextKey * 7) % 120) * 2 + 1
		local encM2 = ((regId * 23 + baseSalt * 19 + codecMode * 13) % 120) * 2 + 1
		local encM3 = ((regId * 29 + baseSalt * 41 + regionState * 11) % 120) * 2 + 1
		local rollingSeed = (baseSalt * 29 + regId * 43 + contextKey * 37 + regionState * 17 + codecMode * 19 + (chainToken % 256) * 13 + (regSeal % 256) * 23) % 256
		return encM1, encM2, encM3, rollingSeed
	else
		return 37, 19, 17, (baseSalt * 17 + regId * 31 + contextKey * 19 + regionState * 13 + codecMode * 29 + (chainToken % 256) * 7 + (regSeal % 256) * 11) % 256
	end
end

-- ============================================================================
-- M6 Opcode Diversity Permutation Engine
-- ============================================================================
function InstructionSchemaVNext.getOpcodeMapping(seed, salt)
	seed = seed or 1337
	salt = salt or 17
	local state = ((seed % 65536) * 31 + (salt % 65536) * 17 + 101) % 2147483647
	local function nextRnd()
		state = (state * 16807 + 11) % 2147483647
		return state
	end

	local baseOps = {
		"MOVE", "RETURN", "LOADK", "LOADBOOL", "LOADNIL",
		"GETGLOBAL", "SETGLOBAL", "GETUPVAL", "SETUPVAL",
		"GETTABLE", "SETTABLE", "NEWTABLE", "ALU_BIN", "ALU_UN",
		"CALL", "JMP", "CMP_BRANCH", "FORLOOP", "FORPREP", "FUSED_ADD_IMM",
		"CLOSURE", "VARARG"
	}

	-- Fisher-Yates shuffle
	local tags = {}
	for i = 1, #baseOps do tags[i] = i end
	for i = #tags, 2, -1 do
		local j = (nextRnd() % i) + 1
		tags[i], tags[j] = tags[j], tags[i]
	end

	local opMap = {}
	local tagMap = {}
	for i, opName in ipairs(baseOps) do
		local tag = tags[i]
		opMap[opName] = tag
		tagMap[tag] = opName
	end
	return opMap, tagMap
end

return InstructionSchemaVNext
