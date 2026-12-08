-- This Script is Part of the Zero Lua Obfuscator v1.5
--
-- random_domains.lua
--
-- Independent Deterministic Random Streams per Security Domain for Zero Lua V1.5
-- (AST, VM, SEMANTIC, DISPATCH, STREAM, KEYS, CONSTANTS, STRINGS, CFF, JUNK, RUNTIME, DECOY, OBFUSCATION).

local RandomDomains = {}

local function createPRNG(seed)
	local state = math.floor(tonumber(seed) or 123456789)
	if state <= 0 then state = 1 end
	state = state % 2147483647

	local prng = {}

	function prng:getState()
		return state
	end

	function prng:setState(saved)
		if type(saved) ~= "number" or saved < 1 or saved >= 2147483647 or saved % 1 ~= 0 then
			error("invalid PRNG state", 2)
		end
		state = saved
	end

	function prng:next()
		-- Lehmer / Park-Miller PRNG with 31-bit modulus
		state = (state * 16807) % 2147483647
		return state
	end

	function prng:random(min, max)
		local val = self:next()
		if not min then
			return val / 2147483647
		elseif not max then
			return (val % math.floor(min)) + 1
		else
			min = math.floor(min)
			max = math.floor(max)
			if min > max then min, max = max, min end
			local span = (max - min) + 1
			return min + (val % span)
		end
	end

	function prng:shuffle(tbl)
		for i = #tbl, 2, -1 do
			local j = self:random(1, i)
			tbl[i], tbl[j] = tbl[j], tbl[i]
		end
		return tbl
	end

	return prng
end

local function createCryptoPRNG(domainKeyRaw)
	local Crypto = require("zerolua.compiler.sha256")
	local prng = {}

	local counter = 0
	local buffer = ""
	local bufferPos = 1

	function prng:getState()
		local st = { counter = counter, buffer = buffer, bufferPos = bufferPos }
		return setmetatable(st, {
			__eq = function(a, b)
				return type(b) == "table" and a.counter == b.counter and a.buffer == b.buffer and a.bufferPos == b.bufferPos
			end
		})
	end

	function prng:setState(saved)
		if type(saved) ~= "table" then error("invalid CryptoPRNG state", 2) end
		counter = saved.counter
		buffer = saved.buffer
		bufferPos = saved.bufferPos
	end

	function prng:nextByte()
		if bufferPos > #buffer then
			counter = counter + 1
			local dataToHash = domainKeyRaw .. ":" .. tostring(counter)
			buffer = Crypto.sha256(dataToHash)
			bufferPos = 1
		end
		local b = string.byte(buffer, bufferPos)
		bufferPos = bufferPos + 1
		return b
	end

	function prng:next()
		-- Return a 31-bit integer for compatibility
		local b1 = self:nextByte()
		local b2 = self:nextByte()
		local b3 = self:nextByte()
		local b4 = self:nextByte()
		local val = (b1 * 16777216) + (b2 * 65536) + (b3 * 256) + b4
		return val % 2147483647
	end

	function prng:random(min, max)
		if not min then
			return self:next() / 2147483647
		elseif not max then
			max = math.floor(min)
			min = 1
		else
			min = math.floor(min)
			max = math.floor(max)
		end
		
		if min > max then min, max = max, min end
		local span = (max - min) + 1
		if span == 1 then return min end
		
		-- Rejection sampling
		local limit = 2147483647 - (2147483647 % span)
		local val
		repeat
			val = self:next()
		until val < limit
		
		return min + (val % span)
	end

	function prng:shuffle(tbl)
		for i = #tbl, 2, -1 do
			local j = self:random(1, i)
			tbl[i], tbl[j] = tbl[j], tbl[i]
		end
		return tbl
	end

	return prng
end


-- Identifier registry ------------------------------------------------------
-- Randomly generated identifiers must never collide: two locals with the same
-- name inside one generated chunk silently shadow each other and corrupt the
-- generated program (e.g. a kind/pool pair read from a packed policy record).
-- Every generator reserves its names here so a build is collision free.
local reservedNames = {}

function RandomDomains.resetNameRegistry()
	reservedNames = {}
end

function RandomDomains.reserveName(name)
	if type(name) ~= "string" or #name == 0 then return false end
	if reservedNames[name] then return false end
	reservedNames[name] = true
	return true
end

function RandomDomains.isNameReserved(name)
	return reservedNames[name] == true
end

function RandomDomains.init(masterSeed)
	local seedStr = type(masterSeed) == "string" and masterSeed or tostring(masterSeed or 1)
	if #seedStr == 0 then seedStr = "1" end

	RandomDomains.resetNameRegistry()

	local domainSalts = {
		BUILD = 10007,
		AST = 20011,
		VM = 30013,
		SEMANTIC = 40009,
		GRAPH = 50021,
		REGISTER = 60013,
		OPERAND = 70001,
		CONSTANT = 80021,
		DISPATCH = 90023,
		STREAM = 100003,
		KEYS = 110017,
		CONTROL = 120007,
		CONSTANTS = 130003,
		STRINGS = 140009,
		STRING = 140053,
		CFF = 150001,
		JUNK = 160001,
		RUNTIME = 170003,
		DECOY = 180001,
		OBFUSCATION = 190027,
		REGION = 200003,
		CAPABILITY = 210011,
		INTEGRITY = 220009,
		RECIPE = 230011,
		ERROR = 240043,
		LAYOUT = 250073,
	}

	local seenSalts = {}
	local domains = {}
	local Crypto = require("zerolua.compiler.sha256")
	
	for name, salt in pairs(domainSalts) do
		if seenSalts[salt] then
			error("Duplicate salt in RandomDomains for: " .. tostring(name) .. " (collides with " .. tostring(seenSalts[salt]) .. ")", 2)
		end
		seenSalts[salt] = name

		-- P0: Hilangkan bottleneck state 31-bit pada domain security
		local isSecurityDomain = (name == "KEYS" or name == "STRINGS" or name == "CONSTANT" or name == "INTEGRITY" or name == "CONSTANTS" or name == "STRING" or name == "CFF" or name == "RECIPE")
		
		if isSecurityDomain then
			-- HKDF-SHA-256 derivation with 32-byte key for crypto PRNG
			local domainKeyRaw = Crypto.hkdf_sha256(nil, seedStr, name .. tostring(salt), 32)
			domains[name] = createCryptoPRNG(domainKeyRaw)
		else
			local derivedRaw = Crypto.hkdf_sha256(nil, seedStr, name .. tostring(salt), 4)
			local domainSeed = 0
			for i = 1, 4 do
				domainSeed = domainSeed * 256 + string.byte(derivedRaw, i)
			end
			domainSeed = domainSeed % 2147483647
			if domainSeed <= 0 then domainSeed = 1 end
			domains[name] = createPRNG(domainSeed)
		end
	end

	RandomDomains.current = domains
	return domains
end

function RandomDomains.get(domainName)
	if not RandomDomains.current then
		-- P3: no implicit init(1337). A build without an explicit master seed used to
		-- silently produce a globally identical artifact; that is now fail-closed.
		error("[ZeroLua:LAYOUT] random domain '" .. tostring(domainName)
			.. "' requested before RandomDomains.init(seed)", 2)
	end
	local prng = RandomDomains.current[domainName]
	if not prng then
		error("Unknown random domain: " .. tostring(domainName), 2)
	end
	return prng
end

function RandomDomains.withPreservedState(fn)
	if type(fn) ~= "function" then error("expected function", 2) end
	local domains = RandomDomains.current or RandomDomains.init(1337)
	local saved = {}
	for name, prng in pairs(domains) do saved[name] = prng:getState() end
	local ok, err = pcall(fn)
	for name, value in pairs(saved) do domains[name]:setState(value) end
	if not ok then error(err, 0) end
end

return RandomDomains
