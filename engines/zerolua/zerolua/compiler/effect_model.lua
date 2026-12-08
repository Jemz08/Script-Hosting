-- This Script is Part of the Zero Impact Obfuscator
--
-- effect_model.lua
--
-- Semantic Oracle & Effect Annotations for Lua 5.1 Instructions.
-- Defines conservative bounds on instruction behavior to prevent illegal optimizations.
--
-- Effects tracked:
--   mayRead   : Reads from memory/upvalues/globals/tables
--   mayWrite  : Writes to memory/upvalues/globals/tables
--   mayThrow  : Can cause an error (e.g. arithmetic on strings, indexing nil)
--   mayYield  : Can yield the coroutine (e.g. CALL)
--   pure      : Guaranteed to have no side effects (if inputs are pure)

local EffectModel = {}

local BASE_EFFECTS = {
	MOVE     = { mayRead = false, mayWrite = false, mayThrow = false, mayYield = false, pure = true },
	LOADK    = { mayRead = false, mayWrite = false, mayThrow = false, mayYield = false, pure = true },
	LOADBOOL = { mayRead = false, mayWrite = false, mayThrow = false, mayYield = false, pure = true },
	LOADNIL  = { mayRead = false, mayWrite = false, mayThrow = false, mayYield = false, pure = true },
	
	GETUPVAL = { mayRead = true,  mayWrite = false, mayThrow = false, mayYield = false, pure = false },
	SETUPVAL = { mayRead = false, mayWrite = true,  mayThrow = false, mayYield = false, pure = false },
	GETGLOBAL= { mayRead = true,  mayWrite = false, mayThrow = true,  mayYield = true,  pure = false },
	SETGLOBAL= { mayRead = false, mayWrite = true,  mayThrow = true,  mayYield = true,  pure = false },
	
	GETTABLE = { mayRead = true,  mayWrite = false, mayThrow = true,  mayYield = true,  pure = false },
	SETTABLE = { mayRead = true,  mayWrite = true,  mayThrow = true,  mayYield = true,  pure = false },
	
	NEWTABLE = { mayRead = false, mayWrite = false, mayThrow = false, mayYield = false, pure = true },
	
	SELF     = { mayRead = true,  mayWrite = false, mayThrow = true,  mayYield = true,  pure = false },
	
	ADD      = { mayRead = true,  mayWrite = false, mayThrow = true,  mayYield = true,  pure = false },
	SUB      = { mayRead = true,  mayWrite = false, mayThrow = true,  mayYield = true,  pure = false },
	MUL      = { mayRead = true,  mayWrite = false, mayThrow = true,  mayYield = true,  pure = false },
	DIV      = { mayRead = true,  mayWrite = false, mayThrow = true,  mayYield = true,  pure = false },
	MOD      = { mayRead = true,  mayWrite = false, mayThrow = true,  mayYield = true,  pure = false },
	POW      = { mayRead = true,  mayWrite = false, mayThrow = true,  mayYield = true,  pure = false },
	UNM      = { mayRead = true,  mayWrite = false, mayThrow = true,  mayYield = true,  pure = false },
	NOT      = { mayRead = false, mayWrite = false, mayThrow = false, mayYield = false, pure = true },
	LEN      = { mayRead = true,  mayWrite = false, mayThrow = true,  mayYield = true,  pure = false },
	
	CONCAT   = { mayRead = true,  mayWrite = false, mayThrow = true,  mayYield = true,  pure = false },
	
	JMP      = { mayRead = false, mayWrite = false, mayThrow = false, mayYield = false, pure = true },
	EQ       = { mayRead = true,  mayWrite = false, mayThrow = true,  mayYield = true,  pure = false },
	LT       = { mayRead = true,  mayWrite = false, mayThrow = true,  mayYield = true,  pure = false },
	LE       = { mayRead = true,  mayWrite = false, mayThrow = true,  mayYield = true,  pure = false },
	
	TEST     = { mayRead = false, mayWrite = false, mayThrow = false, mayYield = false, pure = true },
	TESTSET  = { mayRead = false, mayWrite = false, mayThrow = false, mayYield = false, pure = true },
	
	CALL     = { mayRead = true,  mayWrite = true,  mayThrow = true,  mayYield = true,  pure = false },
	TAILCALL = { mayRead = true,  mayWrite = true,  mayThrow = true,  mayYield = true,  pure = false },
	RETURN   = { mayRead = false, mayWrite = false, mayThrow = false, mayYield = false, pure = true },
	
	FORLOOP  = { mayRead = false, mayWrite = false, mayThrow = true,  mayYield = false, pure = false },
	FORPREP  = { mayRead = false, mayWrite = false, mayThrow = true,  mayYield = false, pure = false },
	
	TFORLOOP = { mayRead = true,  mayWrite = true,  mayThrow = true,  mayYield = true,  pure = false },
	
	SETLIST  = { mayRead = false, mayWrite = true,  mayThrow = true,  mayYield = false, pure = false },
	
	CLOSURE  = { mayRead = false, mayWrite = false, mayThrow = false, mayYield = false, pure = true },
	CLOSE    = { mayRead = false, mayWrite = false, mayThrow = false, mayYield = false, pure = true },
	
	VARARG   = { mayRead = false, mayWrite = false, mayThrow = false, mayYield = false, pure = true },
	ADD_ALT = { mayRead = true, mayWrite = true, mayThrow = true, mayYield = true, pure = false },
	SUB_ALT = { mayRead = true, mayWrite = true, mayThrow = true, mayYield = true, pure = false },
	MOVE_ALT = { mayRead = true, mayWrite = true, mayThrow = true, mayYield = true, pure = false },
	GETTABLE_ALT = { mayRead = true, mayWrite = true, mayThrow = true, mayYield = true, pure = false },
	CALL_ALT = { mayRead = true, mayWrite = true, mayThrow = true, mayYield = true, pure = false },
	GETGLOBAL_ALT = { mayRead = true, mayWrite = true, mayThrow = true, mayYield = true, pure = false },
	CALL_TABLE_APPEND = { mayRead = true, mayWrite = true, mayThrow = true, mayYield = true, pure = false },
	CALL_EXPAND = { mayRead = true, mayWrite = true, mayThrow = true, mayYield = true, pure = false },
	CALL_RET = { mayRead = true, mayWrite = true, mayThrow = true, mayYield = true, pure = false },
	CALL_EXPAND_RET = { mayRead = true, mayWrite = true, mayThrow = true, mayYield = true, pure = false },
	FORIN_PREP = { mayRead = true, mayWrite = true, mayThrow = true, mayYield = true, pure = false },
	LOADK_MOVE = { mayRead = true, mayWrite = true, mayThrow = true, mayYield = true, pure = false },
	LOADK_CALL = { mayRead = true, mayWrite = true, mayThrow = true, mayYield = true, pure = false },
	GETTABLE_CALL = { mayRead = true, mayWrite = true, mayThrow = true, mayYield = true, pure = false },
	MOVE_RET = { mayRead = true, mayWrite = true, mayThrow = true, mayYield = true, pure = false },
	GETGLOBAL_CALL = { mayRead = true, mayWrite = true, mayThrow = true, mayYield = true, pure = false },
	GETTABLE_SETTABLE = { mayRead = true, mayWrite = true, mayThrow = true, mayYield = true, pure = false },
	ADD_MOVE = { mayRead = true, mayWrite = true, mayThrow = true, mayYield = true, pure = false },
	LOADK_SETTABLE = { mayRead = true, mayWrite = true, mayThrow = true, mayYield = true, pure = false },
	ADD_SETTABLE = { mayRead = true, mayWrite = true, mayThrow = true, mayYield = true, pure = false },
	MOVE_CALL = { mayRead = true, mayWrite = true, mayThrow = true, mayYield = true, pure = false },
	GETUPVAL_CALL = { mayRead = true, mayWrite = true, mayThrow = true, mayYield = true, pure = false },
	LOADNIL_RET = { mayRead = true, mayWrite = true, mayThrow = true, mayYield = true, pure = false },
	CONCAT_MOVE = { mayRead = true, mayWrite = true, mayThrow = true, mayYield = true, pure = false },
	ROBLOX_GETSERVICE = { mayRead = true, mayWrite = true, mayThrow = true, mayYield = true, pure = false },
	ROBLOX_GET_LOCAL_CHAR = { mayRead = true, mayWrite = true, mayThrow = true, mayYield = true, pure = false },
	TABLE_SET_CHAIN = { mayRead = true, mayWrite = true, mayThrow = true, mayYield = true, pure = false },
}

local UNKNOWN_EFFECT = { mayRead = true, mayWrite = true, mayThrow = true, mayYield = true, pure = false }

function EffectModel.isKnownOpcode(op)
	local baseOp = op
	baseOp = baseOp:gsub("_ALT$", "")
	baseOp = baseOp:gsub("_K$", "")
	baseOp = baseOp:gsub("_RET$", "")
	return BASE_EFFECTS[baseOp] ~= nil or baseOp == "JMP_COND"
end

function EffectModel.getEffects(op)
	return BASE_EFFECTS[op] or UNKNOWN_EFFECT
end

return EffectModel
