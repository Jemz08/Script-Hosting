# MoonVeil 1.4.5 Deobfuscator Service

Full `.NET 10` + `luau` Docker container for running the official MoonVeil 1.4.5 C# deobfuscator behind Script Manager's `/api/deobfuscate/moonveil` Vercel proxy.

## Deploy

1. Deploy `services/moonveil/` as a Docker web service on Railway, Render, or Fly.io (exposes port `8080`, health check at `GET /health`).
2. Optionally set `MOONVEIL_API_SECRET` on both the container and Vercel.
3. Add `MOONVEIL_API_URL=https://your-moonveil-service` to your Vercel project environment variables.

Without `MOONVEIL_API_URL`, Script Manager automatically falls back to its in-browser Luau WebAssembly (`luau-web`) VM layer & string extractor.
