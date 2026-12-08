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
		{ Name = "AntiTamper", Settings = { Mode = "STRICT" } },
		{ Name = "AntiHook", Settings = { Mode = "STRICT" } },
		{ Name = "AntiTiming", Settings = {} },
		{ Name = "AntiOfflineSimulation", Settings = {} },
		{ Name = "ClosureIntegrity", Settings = {} },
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
