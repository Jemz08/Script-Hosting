local ZeroLuaPreset = {
	LuaVersion = "LuaU",
	VarNamePrefix = "",
	NameGenerator = "MangledShuffled",
	PrettyPrint = false,
	Seed = 0,
	Steps = {
		{ Name = "MacroProcessor", Settings = {} },
		{ Name = "HookCompatibility", Settings = {} },
		{ Name = "AntiProxyProbe", Settings = { Mode = "COMPAT" } },
		{ Name = "Anti25msTrace", Settings = {} },
		{ Name = "AntiTamper", Settings = { Mode = "COMPAT" } },
		{ Name = "AntiHook", Settings = { Mode = "COMPAT" } },
		{ Name = "AntiTiming", Settings = {} },
		{ Name = "ClosureIntegrity", Settings = { Mode = "COMPAT" } },
		{ Name = "ApiHashing", Settings = {} },
		{ Name = "Vmify", Settings = {
			profileLevel = "EXTREME",
			adaptive = true,
			useStringFragmentation = true,
			formatVersion = "vNext",
			instructionFormat = "vNext",
			constantSiteBinding = true,
			instructionLeaseBinding = true,
			lazyChildMaterialization = true,
		} },
	},
}

return { ["Zero Lua"] = ZeroLuaPreset }
