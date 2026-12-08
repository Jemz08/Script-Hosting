-- This Script is Part of the ZeroLua Obfuscator Zero Impact
--
-- namegenerators/mangled_shuffled.lua
--
-- This Script provides a function for generation of mangled names with shuffled character order


local util = require("zerolua.util");
local chararray = util.chararray;

local BASE_VAR_DIGITS = chararray("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_");
local BASE_VAR_START_DIGITS = chararray("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ");

local VarDigits = {};
local VarStartDigits = {};

local function generateName(id, _)
	local name = ''
	local d = id % #VarStartDigits
	id = (id - d) / #VarStartDigits
	name = name..VarStartDigits[d+1]
	while id > 0 do
		local e = id % #VarDigits
		id = (id - e) / #VarDigits
		name = name..VarDigits[e+1]
	end
	if #name < 2 then name = "_" .. name .. VarDigits[(d * 7 + 11) % #VarDigits + 1] end
	if name == "_rw" then name = "_rx" end
	if name == "_GM" then name = "_GX" end
	if name == "_k0" or name == "_k1" or name == "_k2" or name == "_a" or name == "_ps" then name = name .. "x" end
	return name
end

local function prepare(_, pipeline)
	VarDigits = {}
	for i = 1, #BASE_VAR_DIGITS do VarDigits[i] = BASE_VAR_DIGITS[i] end
	VarStartDigits = {}
	for i = 1, #BASE_VAR_START_DIGITS do VarStartDigits[i] = BASE_VAR_START_DIGITS[i] end

	-- P3: the name ordering used to be seeded from os.clock()/os.time(), so two builds
	-- of the same input with the same seed produced different identifiers. Names are now
	-- derived from the build seed, which makes builds reproducible (byte-identical).
	local seed
	local seedSource = pipeline and (pipeline.SeedString or pipeline.Seed)
	if seedSource ~= nil and tostring(seedSource) ~= "" then
		local Crypto = require("zerolua.compiler.sha256")
		local digest = Crypto.sha256("name-shuffle|" .. tostring(seedSource))
		seed = (tonumber(string.sub(digest, 1, 8), 16) or 1) % 2147483647
	else
		-- No pipeline seed available (direct API use): keep the historical behaviour.
		local clockVal = math.floor(((os.clock and os.clock()) or 0) * 1000000) % 2147483647
		seed = (math.random(1, 2147483647) + clockVal + ((os.time and os.time()) or 0)) % 2147483647
	end
	if seed <= 0 then seed = 123456789 end

	for i = #VarDigits, 2, -1 do
		seed = (seed * 1664525 + 1013904223) % 2147483647
		local j = (seed % i) + 1
		VarDigits[i], VarDigits[j] = VarDigits[j], VarDigits[i]
	end
	for i = #VarStartDigits, 2, -1 do
		seed = (seed * 1664525 + 1013904223) % 2147483647
		local j = (seed % i) + 1
		VarStartDigits[i], VarStartDigits[j] = VarStartDigits[j], VarStartDigits[i]
	end
end

return {
	generateName = generateName,
	prepare = prepare
};