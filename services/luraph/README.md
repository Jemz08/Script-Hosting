# Luraph v15 / v14.x Full Devirtualizer Service

Optional Docker microservice for full Python SCCP/CFG/SSA devirtualization of Luraph v15 and v14.x scripts (uses official Linux `luau` and `luau-ast` binaries downloaded at build time from `luau-lang/luau`).

When not deployed, the Vercel API (`/api/engine/deobfuscate`) automatically uses the built-in server-side Luau WebAssembly sandbox (`engines/luraph/`).

## Deploy

Deploy this `services/luraph/` folder on Railway, Render, or Fly.io using the included `Dockerfile`, then add these server-only environment variables in Vercel:

- `LURAPH_API_URL` (e.g. `https://luraph-service.up.railway.app`)
- `LURAPH_API_SECRET` (optional shared Bearer secret)
