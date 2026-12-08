local ProtectionPolicy = {}

-- Evaluates the minimum security requirements and performance bounds
function ProtectionPolicy.resolvePolicy(options, workload, targetCapabilities)
	options = options or {}
	workload = workload or {}
	targetCapabilities = targetCapabilities or {}

	-- The absolute minimum protection that cannot be bypassed.
	-- Discovered via P00 call paths.
	local floor = {
		regionEncoding = true,
		prototypeIsolation = true,
		leakageAudit = false,
		boundedCache = true,
		containerValidation = true
	}

	local policy = {}
	
	-- Mandatory properties (Compliance with floor)
	policy.regionEncoding = floor.regionEncoding
	policy.prototypeIsolation = floor.prototypeIsolation
	policy.boundedCache = floor.boundedCache
	policy.containerValidation = floor.containerValidation
	
	-- Audit can only be active if explicitly requested and NOT overridden by floor
	policy.leakageAudit = options.leakageAudit == true
	if not floor.leakageAudit and (options.production or options.release) then
		policy.leakageAudit = false
	end

	-- Tuning performance without breaking semantics
	policy.adaptive = options.adaptive ~= false
	
	local isLarge = workload.largeWorkload or false
	if workload.stats then
		local n = workload.stats.nodes or 0
		local f = workload.stats.functions or 0
		local l = workload.stats.loops or 0
		local c = workload.stats.calls or 0
		isLarge = isLarge or (n >= 1800 or f >= 70 or l >= 24 or c >= 180)
	end
	
	if isLarge then
		policy.stateCoupling = "amortized_bb"
		policy.constantCacheCapacity = math.min(tonumber(options.constantCacheCapacity) or 512, 512)
		policy.cacheCapacity = math.min(tonumber(options.cacheCapacity) or 512, 512)
		policy.operandMaterialization = false
	else
		policy.stateCoupling = options.stateCoupling or "per_instruction"
		policy.constantCacheCapacity = math.min(tonumber(options.constantCacheCapacity) or 512, 512)
		policy.cacheCapacity = math.min(tonumber(options.cacheCapacity) or 512, 512)
		policy.operandMaterialization = options.operandMaterialization ~= false
	end

	-- Decide profile level ensuring we don't accidentally downgrade
	local n = (workload.stats and workload.stats.nodes) or 0
	local l = (workload.stats and workload.stats.loops) or 0
	
	local hasLoops = (l > 0)
	
	-- Zero Lua preset expects robust protection.
	-- We preserve "Zero Lua" level as the default, unless forced otherwise safely.
	policy.profileLevel = options.profileLevel or "Zero Lua"
	
	-- Hot paths should use amortized coupling but must remain protected
	policy.hotPrototype = hasLoops or (n >= 180)

	return policy, floor
end

-- P2: output hygiene mode. This is the single source of truth used by the
-- pipeline and the VM profile. Default mirrors the VM runtime production
-- heuristics (profileBuild / adversaryTrace / leakageAudit / testSabotage turn
-- production off unless explicitly forced); callers can pin either mode with
-- options.opaqueErrors so the harness can run audit builds label-visible.
function ProtectionPolicy.resolveOpaqueErrors(options)
	if type(options) ~= "table" then
		return true
	end
	if options.opaqueErrors ~= nil then
		return options.opaqueErrors == true
	end
	if options.production == true or options.release == true or options.profile == "PRODUCTION" or options.profileLevel == "PRODUCTION" then
		return true
	end
	if options.profileBuild == true or options.adversaryTrace == true or options.testSabotage == true then
		return false
	end
	if options.leakageAudit == true or options.LeakageAudit == true then
		return false
	end
	return true
end

return ProtectionPolicy
