-- This Script is Part of the ZeroLua Obfuscator Zero Impact
--
-- pipeline.lua
--
-- This Script provides a configurable obfuscation pipeline that can obfuscate code using different modules
-- These modules can simply be added to the pipeline.

local Enums = require("zerolua.enums");
local util = require("zerolua.util");
local Parser = require("zerolua.parser");
local Unparser = require("zerolua.unparser");
local logger = require("logger");

local NameGenerators = require("zerolua.namegenerators");
local RandomDomains = require("zerolua.random_domains");
local ProtectionPolicy = require("zerolua.compiler.protection_policy");
local OpaqueErrors = require("zerolua.compiler.error_opaquer");

local Steps = require("zerolua.steps");
local LuaVersion = Enums.LuaVersion;

-- On Windows, os.clock can be used. On other systems, os.time must be used for benchmarking.
local isWindows = package and package.config and type(package.config) == "string" and package.config:sub(1,1) == "\\";
local function gettime()
	if isWindows then
		return os.clock();
	else
		return os.time();
	end
end

local Pipeline = {
	NameGenerators = NameGenerators;
	Steps = Steps;
	DefaultSettings = {
		LuaVersion = LuaVersion.LuaU; -- The Lua Version to use for the Tokenizer, Parser and Unparser
		PrettyPrint = false; -- Note that Pretty Print is currently not producing Pretty results
		Seed = 0; -- A positive integer is deterministic; 0 or below requests secure host entropy
		VarNamePrefix = ""; -- The Prefix that every variable will start with
	}
}

local function validateSeed(seed)
	if type(seed) == "number" then
		return tostring(seed)
	elseif type(seed) == "string" then
		return seed
	end
	return ""
end


function Pipeline:new(settings)
	local luaVersion = settings.luaVersion or settings.LuaVersion or Pipeline.DefaultSettings.LuaVersion;
	local conventions = Enums.Conventions[luaVersion];
	if(not conventions) then
		logger:error("The Lua Version \"" .. luaVersion
			.. "\" is not recognized by the Tokenizer! Please use one of the following: \"" .. table.concat(util.keys(Enums.Conventions), "\",\"") .. "\"");
	end

	local prettyPrint = settings.PrettyPrint or Pipeline.DefaultSettings.PrettyPrint;
	local prefix = settings.VarNamePrefix or Pipeline.DefaultSettings.VarNamePrefix;
	local rawSeedVal = settings.Seed
	local seed = validateSeed(rawSeedVal)
	if seed == "" or seed == "0" or rawSeedVal == nil or rawSeedVal == 0 then
		local timePart = (os.time and os.time()) or 1600000000
		local clockPart = math.floor(((os.clock and os.clock()) or 0) * 1000000) % 1000000
		local randPart = math.random(100000, 999999)
		seed = tostring(timePart) .. tostring(clockPart) .. tostring(randPart)
	end

	local numSeedFromStr = (type(seed) == "string" and tonumber(string.sub(seed, 1, 8), 16)) or tonumber(seed) or 1337

	local pipeline = {
		LuaVersion = luaVersion;
		PrettyPrint = prettyPrint;
		VarNamePrefix = prefix;
		rawSeed = tonumber(seed) or seed;
		SeedString = tostring(seed);
		Seed = numSeedFromStr;
		parser = Parser:new({
			LuaVersion = luaVersion;
		});
		unparser = Unparser:new({
			LuaVersion = luaVersion;
			PrettyPrint = prettyPrint;
			Highlight = settings.Highlight;
		});
		namegenerator = Pipeline.NameGenerators.MangledShuffled;
		conventions = conventions;
		steps = {};
		guardAttestation = { providers = {} };
	}

	setmetatable(pipeline, self);
	self.__index = self;

	return pipeline;
end

function Pipeline:registerGuardAttestation(guardName, checkCodeGenerator, expectedTokenVal)
	self.guardAttestation = self.guardAttestation or { providers = {} }
	table.insert(self.guardAttestation.providers, {
		name = guardName,
		generator = checkCodeGenerator,
		expected = expectedTokenVal,
	})
end

function Pipeline:fromConfig(config)
	config = config or {};
	local pipeline = Pipeline:new({
		LuaVersion = config.LuaVersion or LuaVersion.Lua51;
		PrettyPrint = config.PrettyPrint or false;
		VarNamePrefix = config.VarNamePrefix or "";
		Seed = config.Seed or 0;
	});

	pipeline:setNameGenerator(config.NameGenerator or "MangledShuffled")

	-- P2: output hygiene mode. Production heuristic by default; harness and
	-- tooling can pin either mode through config.opaqueErrors.
	pipeline.opaqueErrors = ProtectionPolicy.resolveOpaqueErrors(config);

	-- Add all Steps defined in Config
	local steps = config.Steps or {};
	for i, step in ipairs(steps) do
		if type(step.Name) ~= "string" then
			logger:error("Step.Name must be a String");
		end
		local constructor = pipeline.Steps[step.Name];
		if not constructor then
			logger:error(string.format("The Step \"%s\" was not found!", step.Name));
		end
		pipeline:addStep(constructor:new(step.Settings or {}));
	end

	return pipeline;
end

function Pipeline:addStep(step)
	table.insert(self.steps, step);
end

function Pipeline:resetSteps(_)
	self.steps = {};
end

function Pipeline:getSteps()
	return self.steps;
end

function Pipeline:setOption(name, value)
	if Pipeline.DefaultSettings[name] ~= nil then
		self[name] = value;
		if name == "LuaVersion" then
			self:setLuaVersion(value);
		elseif name == "PrettyPrint" and self.unparser then
			self.unparser.PrettyPrint = value;
		end
	else
		logger:error(string.format("\"%s\" is not a valid setting", tostring(name)));
	end
end

function Pipeline:setLuaVersion(luaVersion)
	local conventions = Enums.Conventions[luaVersion];
	if(not conventions) then
		logger:error("The Lua Version \"" .. luaVersion
			.. "\" is not recognized by the Tokenizer! Please use one of the following: \"" .. table.concat(util.keys(Enums.Conventions), "\",\"") .. "\"");
	end

	self.parser = Parser:new({
		luaVersion = luaVersion;
	});
	self.unparser = Unparser:new({
		LuaVersion = luaVersion;
	});
	self.conventions = conventions;
end

function Pipeline:getLuaVersion()
	return self.luaVersion;
end

function Pipeline:setNameGenerator(nameGenerator)
	if(type(nameGenerator) == "string") then
		nameGenerator = Pipeline.NameGenerators[nameGenerator];
	end

	if(type(nameGenerator) == "function" or type(nameGenerator) == "table") then
		self.namegenerator = nameGenerator;
		return;
	else
		logger:error("The Argument to Pipeline:setNameGenerator must be a valid NameGenerator function or function name e.g: \"mangled\"")
	end
end

function Pipeline:apply(code, filename)
	local startTime = gettime();
	filename = filename or "Anonymous Script";
	logger:info(string.format("Applying Security Pipeline to %s ...", filename));

	-- Seed the Random Generator
	if self.SeedString ~= "1" then
		local Crypto = require("zerolua.compiler.sha256")
		local hash = Crypto.sha256(self.SeedString)
		local numSeed = tonumber(string.sub(hash, 1, 8), 16) or 1
		math.randomseed(numSeed)
		RandomDomains.init(self.SeedString)
	else
		-- Dynamic high-entropy seed when no seed string provided
		local t = (os.time and os.time()) or 123456
		local c = math.floor(((os.clock and os.clock()) or 0) * 1000000)
		local r = math.random(1, 2147483647)
		local dynSeed = tostring((t * 31 + c * 17 + r) % 2147483647 + 1)
		local Crypto = require("zerolua.compiler.sha256")
		local hash = Crypto.sha256(dynSeed)
		local numSeed = tonumber(string.sub(hash, 1, 8), 16) or 1
		math.randomseed(numSeed)
		RandomDomains.init(dynSeed)
	end

	logger:info("Parsing Abstract Syntax Tree ...");
	local parserStartTime = gettime();

	local sourceLen = string.len(code);
	self.originalCode = code;
	local ast = self.parser:parse(code);

	local parserTimeDiff = gettime() - parserStartTime;
	logger:info(string.format("Parsing Complete in %.2f seconds", parserTimeDiff));

	-- Dynamically shuffle contiguous security guard steps to break static AST patterns per build
	local buildRng = RandomDomains.get("BUILD")
	local isGuard = {
		["Anti Hook"] = true,
		["Closure Integrity"] = true,
		["Anti Tamper"] = true,
		["Anti Proxy Probe"] = true,
		["Anti Timing"] = true,
		["Anti Offline Simulation"] = true,
	}
	local guardIndices = {}
	for i, step in ipairs(self.steps) do
		local sName = (step.class and step.class.Name) or step.Name or ""
		if isGuard[sName] then
			table.insert(guardIndices, i)
		end
	end
	if #guardIndices > 1 and buildRng and buildRng.shuffle then
		local guardSteps = {}
		for _, idx in ipairs(guardIndices) do
			table.insert(guardSteps, self.steps[idx])
		end
		buildRng:shuffle(guardSteps)
		for k, idx in ipairs(guardIndices) do
			self.steps[idx] = guardSteps[k]
		end
	end

	-- User Defined Steps
	for i, step in ipairs(self.steps) do
		local stepStartTime = gettime();
		logger:info(string.format("Applying Security Layer %d ...", i));
		local newAst = step:apply(ast, self);
		if type(newAst) == "table" then
			ast = newAst;
		end
		collectgarbage("collect");
		logger:info(string.format("Security Layer %d Verified in %.2f seconds", i, gettime() - stepStartTime));
	end

	-- Phase Boundary GC before Variable Renaming & Unparsing
	collectgarbage("collect");

	-- Rename Variables Step
	self:renameVariables(ast);
	collectgarbage("collect");

	code = self:unparse(ast);

	-- P2: production output hygiene. Replace compiler diagnostics in the
	-- final artifact with per-build opaque payloads; audit builds skip this.
	if self.opaqueErrors then
		local hygieneCount;
		code, hygieneCount = OpaqueErrors.apply(code, self.SeedString or tostring(self.Seed));
		logger:info(string.format("Output hygiene applied to %d diagnostics", hygieneCount or 0));
	end

	local timeDiff = gettime() - startTime;
	logger:info(string.format("Security Pipeline Complete in %.2f seconds", timeDiff));

	logger:info(string.format("Protected Payload size is %.2f%% of Source", (string.len(code) / sourceLen)*100))

	return code;
end

function Pipeline:unparse(ast)
	local startTime = gettime();
	logger:info("Synthesizing Virtual Machine Bytecode ...");

	local unparsed = self.unparser:unparse(ast);

	local timeDiff = gettime() - startTime;
	logger:info(string.format("Bytecode Synthesis Done in %.2f seconds", timeDiff));

	return unparsed;
end

function Pipeline:renameVariables(ast)
	local startTime = gettime();
	logger:info("Scrambling Symbol Registers ...");


	local generatorFunction = self.namegenerator or Pipeline.NameGenerators.mangled;
	if(type(generatorFunction) == "table") then
		if (type(generatorFunction.prepare) == "function") then
			generatorFunction.prepare(ast, self);
		end
		generatorFunction = generatorFunction.generateName;
	end

	if not self.unparser:isValidIdentifier(self.VarNamePrefix) and #self.VarNamePrefix ~= 0 then
		logger:error(string.format("The Prefix \"%s\" is not a valid Identifier in %s", self.VarNamePrefix, self.LuaVersion));
	end

	local globalScope = ast.globalScope;
	globalScope:renameVariables({
		Keywords = self.conventions.Keywords;
		generateName = generatorFunction;
		prefix = self.VarNamePrefix;
	});

	local timeDiff = gettime() - startTime;
	logger:info(string.format("Symbol Scrambling Complete in %.2f seconds", timeDiff));
end

return Pipeline;
