-- This Script is Part of the Zero Lua Obfuscator v10
--
-- dispatch_layout.lua
--
-- Polymorphic Dispatch Architecture Generator for Zero Lua v10.
-- Connects RegionDecoder with DispatchGenerator's 14 distinct execution engines:
-- 1. Galois Polynomial Residue Bucket Partitioning (ARCH_GALOIS_BUCKET_4 & 8)
-- 2. State-Interleaved Residue Scatter Matrix (ARCH_STATE_SCATTER)
-- 3. Clustered Transmuted Equality Machine (ARCH_MULTI_EQUALITY_CLUSTER)
-- 4. Accelerated Galois Engine (ARCH_ACCELERATED_GALOIS)
-- 5. Indirect Jump Vector Array (ARCH_INDIRECT_JUMP_VECTOR)
-- 6. State-Bound Cascaded Fragments (ARCH_STATE_BOUND_CASCADED_FRAGMENTS)
-- 7. Scrambled Decision Trees with Randomized Pivots (ARCH_BINARY_SEARCH_RANGE)

local DispatchGenerator = require("zerolua.compiler.dispatch_generator")

local Layout = {}

function Layout.generate(seed, preferInline, usedMicroTokens, handlerSpecs, explicitMode, layoutModeOverride)
	seed = math.floor(seed or 0) % 2147483647

	local fragments = {
		subengines = "",
		dispatch1 = "",
		dispatch2 = ""
	}

	-- P3: an empty dispatch block is not a valid outcome. The previous seed % 3 short
	-- circuit silently returned no dispatcher at all; that is now a hard build error.
	if not handlerSpecs or #handlerSpecs == 0 then
		error("[ZeroLua:LAYOUT] dispatch layout requested without handler specs", 2)
	end

	-- P3: the architecture is supplied by the validated layout plan. A seed-derived
	-- default is refused so a build cannot silently drift off the qualified set.
	local arch = explicitMode
	if arch == nil then
		error("[ZeroLua:LAYOUT] dispatch architecture missing (explicitMode nil)", 2)
	end
	arch = tonumber(arch)
	if not arch or arch % 1 ~= 0 or arch < 1 or arch > 14 then
		error("[ZeroLua:LAYOUT] unsupported dispatch architecture: " .. tostring(explicitMode) .. " (allowed 1..14)", 2)
	end
	
	local handlers, declarations = {}, {}
	
	for _, spec in ipairs(handlerSpecs or {}) do
		local token = spec.id
		local name = "_dispatchLocal" .. token
		if spec.isCopyScratch then
			local copyBody = [=[
				local dst, src
				if layoutMode == 1 then dst = (_rawByte5 + _rawByte6 * 256) % 65536; src = (_rawByte3 + _rawByte4 * 256) % 65536
				elseif layoutMode == 2 then dst = (_rawByte1 + _rawByte2 * 256) % 65536; src = (_rawByte7 + _rawByte8 * 256) % 65536
				elseif layoutMode == 3 then dst = (_rawByte7 + _rawByte8 * 256) % 65536; src = (_rawByte1 + _rawByte2 * 256) % 65536
				elseif layoutMode == 4 then dst = (_rawByte5 + _rawByte6 * 256) % 65536; src = (_rawByte7 + _rawByte8 * 256) % 65536
				elseif layoutMode == 5 then dst = (_rawByte3 + _rawByte4 * 256) % 65536; src = (_rawByte5 + _rawByte6 * 256) % 65536
				elseif layoutMode == 6 then dst = (_rawByte1 + _rawByte2 * 256) % 65536; src = (_rawByte3 + _rawByte4 * 256) % 65536
				elseif layoutMode == 7 then dst = (_rawByte7 + _rawByte8 * 256) % 65536; src = (_rawByte9 + _rawByte10 * 256) % 65536
				else dst = (_rawByte3 + _rawByte4 * 256) % 65536; src = (_rawByte5 + _rawByte6 * 256) % 65536 end
				_scratchHigh = (dst > _scratchHigh and dst) or _scratchHigh; _S[dst] = _S[src]
]=]
			handlers[#handlers + 1] = {
				token = token, name = "_copyScratch",
				body = copyBody,
				entry = "			[" .. token .. "] = function(_ni)\n" .. copyBody .. "\nend,\n",
				declaration = "local _copyScratch = function(_ni)\n" .. copyBody .. "\nend\n"
			}
		else
			local argsStr = spec.args and ("(" .. spec.args .. ")") or "(_ni)"
			local codeBody = spec.body
			handlers[#handlers + 1] = {
				token = token, name = name, body = codeBody, terminator = spec.terminator,
				entry = "			[" .. token .. "] = function" .. argsStr .. "\n" .. codeBody .. "\n			end,\n",
				declaration = "local " .. name .. " = function" .. argsStr .. "\n" .. codeBody .. "\nend\n"
			}
		end
	end
	
	if usedMicroTokens then
		local active = {}
		for _, handler in ipairs(handlers) do
			if usedMicroTokens[handler.token] then active[#active + 1] = handler end
		end
		if #active > 0 then
			handlers = active
		end
	end
	
	table.sort(handlers, function(a, b) return a.token < b.token end)
	
	for _, handler in ipairs(handlers) do
		if handler.declaration then declarations[#declarations + 1] = handler.declaration end
	end
	
	local branches = {}
	for _, h in ipairs(handlers) do
		table.insert(branches, {
			tok = h.token,
			code = h.body,
			name = h.name
		})
	end

	-- Dispatch architecture comes from `arch` (validated above).

	-- If indirect vector is preferred (e.g. non-inline closure map)
	if preferInline == false and (seed % 4 == 0) then
		local entries = {}
		for _, handler in ipairs(handlers) do entries[#entries + 1] = handler.entry end
		fragments.subengines = "		local _subEngines = {\n" .. table.concat(entries) .. "		}\n"
		local rep = "local handler = _subEngines[c]\nif handler and not retState then handler(_curNi) end"
		fragments.dispatch1 = rep
		fragments.dispatch2 = rep
		return fragments
	end

	-- Build dynamic dispatch block via DispatchGenerator
	local dispatchBody = DispatchGenerator.buildDispatchBlock(
		branches,
		arch,
		"_vmState",
		31,
		101,
		"c",
		"_bkt",
		{ seed = seed, stateMod = 16777213 }
	)

	fragments.subengines = ""
	local rep = "if not retState then\n\tlocal _ni = _curNi\n" .. dispatchBody .. "\nend"
	fragments.dispatch1 = rep
	fragments.dispatch2 = rep

	return fragments
end

return Layout
