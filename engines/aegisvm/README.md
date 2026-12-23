# AegisVM v1 — Custom Polymorphic Rolling-Key Lua/Luau VM

Proprietary server-side obfuscation engine designed specifically for this Script Hosting vault to resist static decompilers, VM unpackers, constant dumpers, and dynamic Roblox proxy EnvLoggers while maintaining 100% compatibility with Roblox mobile & PC executors (Luau) and Lua 5.1.

## Modules

| File | Responsibility |
| --- | --- |
| `index.js` | Entry point (`runAegisVM`) orchestrating Lua 5.1 WASM compilation with automatic Luau syntax fallback preprocessing. |
| `luau-prep.js` | Tokenizer-based Luau-to-Lua 5.1 fallback normalizer (`0b` binary literals, `1_000` numeric separators, compound assignments `+= -= *= /= %= ^= ..=`). Only invoked when native Lua 5.1 compilation errors. |
| `lua51-reader.js` | Disassembles `wasmoon-lua5.1` binary chunks, strips all debug info (source names, line numbers, locals, upvalue names), and preserves raw words for `CLOSURE`/`SETLIST` detachment. |
| `compiler.js` | Lowers Lua 5.1 chunks into AegisVM's custom fused ISA, injects live state-tied `STATE_MIX` ops and dead decoy blocks, computes per-instruction rolling dispatch keys (`dk`) with a static CFG reachability proof (`verifyRollingKeys`), fragments & encrypts strings into a shuffled shard pool, and wraps the binary container in a rolling CBC stream cipher + per-build shuffled Base91 armor. |
| `emitter.js` | Emits a polymorphic, self-contained Luau/Lua 5.1 register VM runtime (zero `loadstring` self-unpacker, zero `table.concat`) with a balanced Binary Search Tree (BST) opcode dispatcher, cloned operand-decoding formulas, decoy handlers, control-flow-flattened deserializer (`fortress` tier), and cryptographic Roblox DataModel invariant key binding. |

## Security Architecture

1. **Non-Lua-5.1 Fused ISA & Polymorphic Opcode Cloning:**
   - Detaches all `CLOSURE` and `SETLIST` pseudo-instructions from the code stream.
   - Fuses `EQ`/`LT`/`LE`/`TEST`/`TESTSET`/`TFORLOOP` + `JMP` and `LOADBOOL(C~=0)` into native branch ops.
   - Assigns sparse per-build random 16-bit opcode IDs across a balanced BST dispatcher (max nesting depth $\le 7$), with 2–3 cloned aliases per hot opcode (each using distinct algebraic/XOR operand decryption formulas) plus realistic decoy handlers.
2. **Control-Flow Rolling Dispatch Key (`dk`):**
   - Every instruction's opcode and operands are encrypted with a live rolling 16-bit key `dk` that advances per PC and transitions across branches (`JMP`, `FORPREP`, `FORLOOP`, `TFORLOOP`, `BR_*`, `REKEY`) and data-flow-tied `STATE_MIX` ops.
   - Static CFG verification proves every reachable edge arrives with the exact expected `dk`.
3. **Fragmented Just-In-Time (JIT) String Shard Pool:**
   - Every string constant is split into 2–4 individually encrypted fragments scattered across a noise-interleaved binary blob.
   - Strings are reconstructed on demand via chunked local `string.char` (never `table.concat`, never materialized into a single plaintext table at startup).
4. **CBC Rolling Stream Cipher & Custom Base91 Armor:**
   - No `\27Lua` header or fixed magic bytes; randomized section order; flipping 1 byte corrupts all subsequent ciphertext via CBC state feedback.
5. **Cryptographic Anti-EnvLogger & Anti-Dumper Key Binding (`antiDumper: true`):**
   - Folds 4 native Roblox `DataModel` C++ invariants (`game[randProp]` throws, `FindFirstChild(rand) == nil`, `IsA(rand) == false`, `IsA("DataModel") == true`) directly as XOR key shares into `dk0` (skipped cleanly when `game == nil` in pure Lua).
   - Wildcard proxy sandboxes (e.g., Luraph v15 / 25ms EnvLoggers) fail these invariants and silently receive a corrupted `dk0` before any user constant or `HttpGet` is decrypted.
   - Checks known dumper sentinels (`__25ms`, `HOOK_LOG`, `DEOB_TRACE`, `LURAPH_DUMP`) safely via `rawget` with zero false positives on real mobile/PC executors.

## Options

- `tier`: `'standard'` | `'maximum'` | `'fortress'` (default `'fortress'`)
- `antiDumper`: `boolean` (default `true`)
- `ephemeralStrings`: `boolean` (default `true`)
- `identifierStyle`: `'confusable'` | `'compact'` (default `'confusable'`)
