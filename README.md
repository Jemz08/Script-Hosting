# Script Manager

Personal Lua and Luau script vault and hosting studio backed by Vercel serverless functions and Upstash Redis, with multi-engine in-browser obfuscation and deobfuscation.

## Obfuscation Engines (Client-Side Web Workers)

- **Prometheus** (`src/worker/prometheus.worker.js`) — Wasmoon Lua 5.4 worker with Minify, Weak, Medium, and Strong presets (`Luau` / `Lua 5.1`).
- **LuaRN v3.2** (`src/worker/luarn.worker.js`) — Browser JS VM compiler with Light, Standard, and Maximum tiers plus per-build entropy rotation.
- **CLAX V2** (`src/worker/clax.worker.js`, `public/engines/clax/`) — Multi-layer Wasmoon Lua VM with control-flow flattening, opaque predicates, self-modifying bytecode, anti-debug, and integrity checks.
- **ZeroLua v10.1** (`src/worker/zerolua.worker.js`, `public/engines/zerolua/`) — Polymorphic vNext Wasmoon VM with Safe, Performance, Balanced, and Extreme profiles.
- **LuaObfuscatorV2** (`src/worker/luaobfv2.worker.js`) — Real Lua 5.1 WASM (`wasmoon-lua5.1`) bytecode compiler paired with randomized FiOne VM generation, LZW/Base36 packing, and `luamin` minification.

## Deobfuscation Engines

- **Prometheus Deobfuscator V2** (`src/worker/deobfuscator.worker.js`) — Client-side Wasmoon Lua 5.4 deobfuscator.
- **MoonVeil 1.4.5** (`api/deobfuscate/moonveil.js`, `services/moonveil/`, `src/worker/moonveil.worker.js`) — Uses the full `.NET 10` + `luau` C# decompiler when `MOONVEIL_API_URL` is configured on Vercel, with automatic fallback to an in-browser Luau WebAssembly (`luau-web`) VM layer & string extractor.

## UI Stack

- React 19, Vite 6, Zustand
- `@base-ui/react` (Dialog, AlertDialog, Popover, Select, Switch, Menu, Tooltip)
- `vaul` (mobile swipeable library drawer & bottom sheet), `cmdk` (`⌘K` command menu), `sonner` (toasts)
- `motion`, `@number-flow/react`, `shiki` (synchronous Lua highlighting), `lucide-react`, `clsx`, `class-variance-authority`

## Commands

```bash
npm install
npm run dev
npm run build
```

## Environment Variables (Vercel)

- `UPSTASH_REDIS_REST_URL` (or `KV_REST_API_URL`)
- `UPSTASH_REDIS_REST_TOKEN` (or `KV_REST_API_TOKEN`)
- `EDIT_PASSWORD` (optional; protects `/api/scripts` and `/api/deobfuscate/*` while `/api/s/:id` remains public)
- `MOONVEIL_API_URL` (optional; URL of deployed `services/moonveil/` Docker container for full C# MoonVeil 1.4.5 decompilation)
- `MOONVEIL_API_SECRET` (optional; shared Bearer token for `MOONVEIL_API_URL`)
