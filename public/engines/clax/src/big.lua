-- big.lua -- large-input assembly for the browser pipeline.
--
-- A multi-megabyte script cannot be held as one AST + one prototype table
-- inside a browser wasm heap, and one chunk of ~50x expansion cannot be
-- delivered as a single string. This module decides when a source is built in
-- pieces, and provides the wrapper snippets that turn N independent outputs
-- into one program.
--
-- Each piece is a complete chunk of its own (own runtime, own keys), so the
-- assembled file is:
--
--   return (function()
--   do local __p=function(...) <piece 1> end __p() end
--   ...
--   do local __p=function(...) <piece N> end return __p() end
--   end)()
--
-- Every piece is wrapped in a vararg function because the compiled artifact
-- reads the host varargs (`return setmetatable({...},{__call=...})(...)`); a
-- plain function body would reject `...` at parse time. Calling __p() with no
-- arguments matches how a loaded chunk is invoked, and the artifact already
-- runs the program and forwards its return values.
--
-- Piece-level `local` declarations were rewritten to environment assignments
-- by src.split, so values cross piece boundaries the same way the source
-- ordered them. The per-piece IIFE scopes the generated runtime's own locals,
-- which keeps the finished file under the 200-local function limit.
local Big = {}

-- Above this size the whole-file pipeline stops being memory-safe in a
-- browser wasm heap (2 MB source peaked near 500 MB natively, several times
-- that in an interpreter). Splitting starts well below the worst case.
Big.MIN_SPLIT = 327680

-- Flattening and opaque predicates multiply output by roughly 4x on top of
-- the VM's own ~11x. Below the cap that is affordable and gives the strongest
-- result; above it the VM, self-modifying blocks, anti-debug and integrity
-- layers stay on but the two source-level multipliers are dropped so the
-- artifact only grows ~12x instead of ~50x.
Big.HARD_MAX = 1310720

Big.CHUNK_STRONG = 131072
Big.CHUNK_LITE = 524288

-- Flattening and opaque predicates scale with the largest single body, not the
-- file size: a 200 KB one-line dump can take minutes while 100 KB of ordinary
-- functions builds in seconds. Past these limits the VM, self-modifying
-- bytecode, anti-debug and integrity layers still run; only the two
-- source-level multipliers are dropped so the build stays interactive.
Big.FLATTEN_MAX = 131072
Big.DENSE_BYTES = 32768
Big.DENSE_LINES = 64

function Big.choose(size)
  if size < Big.MIN_SPLIT then return nil end
  local hard = size <= Big.HARD_MAX
  return {
    chunkBytes = hard and Big.CHUNK_STRONG or Big.CHUNK_LITE,
    flatten = hard,
    opaque = hard,
    strong = hard,
  }
end

function Big.header()
  return "return (function()\n"
end

function Big.footer()
  return "end)()\n"
end

function Big.open()
  return "do local __p=function(...)\n"
end

function Big.close(last, returns)
  if last and returns then return "\nend return __p() end\n" end
  return "\nend __p() end\n"
end

function Big.seedFor(seed, index)
  return (seed + index * 2654435761 + 1013904223) % 4294967296
end

return Big
