# Script Manager

Multi-user Lua and Luau script vault and hosting studio backed by **Firebase Authentication**, **Vercel Serverless Functions**, and **Upstash Redis**.

## Security & Access Model

- **Firebase Authentication (`src/lib/firebase.js`, `api/_auth.js`):** Every visitor must sign in (Google Sign-In or Email/Password). Every API request sends a Firebase ID token whose `RS256` cryptographic signature, `aud`, `iss`, `exp`, `iat`, and `auth_time` are verified server-side against Google's rotating JWKS keys.
- **Isolated User Workspaces (`api/scripts/`):** Regular accounts start with an empty workspace (`scripts:user:<uid>`), cannot view or modify anyone else's scripts (anti-enumeration `404`), and are capped at 25 scripts / 256 KB each.
- **Owner-Only Vault & Engines (`api/engine/`):** The owner (`OWNER_UID` or verified `OWNER_EMAIL` with `email_verified === true`) keeps full access to all saved scripts (including legacy scripts in `scripts:index`) plus all 6 obfuscators and 3 deobfuscators.
- **Zero Client Engine Exposure:** All obfuscator and deobfuscator sources live exclusively in private server-only `engines/` packaged inside Vercel functions — never shipped to `public/` or the browser bundle. Non-owner calls to `/api/engine/*` or obfuscated saves return `403 Forbidden`.
- **Hardened Defense-in-Depth:** CSPRNG 72-bit script IDs, Redis rate limiting, strict CSP / HSTS / `X-Frame-Options: DENY` headers in `vercel.json`, and fail-closed `firestore.rules` (`5/5` audited).

## Obfuscators & Deobfuscators (Server-Side, Owner-Only)

- **Obfuscators (`POST /api/engine/obfuscate`):** **AegisVM v1** (custom proprietary rolling-key polymorphic BST VM with fragmented JIT strings, CBC stream cipher, custom Base91 armor, and cryptographic Roblox DataModel anti-EnvLogger binding — see `engines/aegisvm/README.md`), Prometheus, LuaRN v3.2, CLAX V2, ZeroLua v10.1, LuaObfuscatorV2 (real Lua 5.1 WASM + FiOne VM + `luamin`)
- **Deobfuscators (`POST /api/engine/deobfuscate`):** Prometheus Deobfuscator V2, MoonVeil 1.4.5 (remote `.NET 10` + `luau` service via `services/moonveil/`, with server-side Luau WASM layer extraction fallback), Luraph v15 / v14.x (built-in server-side Luau WASM Roblox sandbox via `engines/luraph/`, plus optional full Python SCCP/CFG/SSA devirtualizer via `services/luraph/`)

## Master Loaders & Linkvertise Key System

- **Dual Nucleus UI Loaders (`api/loader/[variant].js`):** Built on the official `hassanxzayn-lua/Nucleus-UI` v4.14.1 template with 14 themes, categorized script tabs, configurable **auto-unload on script launch** (ON by default — fades out and destroys Nucleus UI & scrubs session state as soon as a selected loadstring executes), and one-click server-side obfuscation (defaults to **AegisVM v1**):
  - **Free Loader (`GET /api/loader/free`):** Runs directly with zero key prompt for your selected free scripts.
  - **Key-Gated Loader (`GET /api/loader/keyed`):** Uses Nucleus UI's native `KeySystem` prompt and live `Membership` countdown panel. Every script click is verified server-side via `GET /api/loader/run?id=...&key=...&hwid=...`, and key-only scripts are blocked from direct `/api/s/<id>` dumping.
- **Linkvertise Key Portal (`/key`, `api/key/portal.js`, `api/keys/index.js`):** Public, login-free portal supporting 1–5 Linkvertise Target-Link checkpoints (`/key/checkpoint/1..N`), official server-side **Linkvertise Anti-Bypassing API** (`POST https://publisher.linkvertise.com/api/v1/anti_bypassing`), signed single-use sessions, HWID device locking, and an Owner-only Key Vault for minting/revoking/resetting keys.

## Required Vercel Environment Variables

### Public Firebase Web Config (Client)
- `VITE_FIREBASE_API_KEY`
- `VITE_FIREBASE_AUTH_DOMAIN`
- `VITE_FIREBASE_PROJECT_ID`
- `VITE_FIREBASE_APP_ID`
- `VITE_FIREBASE_STORAGE_BUCKET` (optional)
- `VITE_FIREBASE_MESSAGING_SENDER_ID` (optional)

### Server-Only Secrets & Owner Identity
- `FIREBASE_PROJECT_ID` (same Firebase project ID)
- `OWNER_EMAIL` (your verified Google or Email/Password email — comma-separated supported)
- `OWNER_UID` (optional — your Firebase UID for exact UID pinning)
- `UPSTASH_REDIS_REST_URL` (or `KV_REST_API_URL`)
- `UPSTASH_REDIS_REST_TOKEN` (or `KV_REST_API_TOKEN`)
- `MOONVEIL_API_URL` / `MOONVEIL_API_SECRET` (optional — for full C# MoonVeil 1.4.5 decompilation)
- `LURAPH_API_URL` / `LURAPH_API_SECRET` (optional — for full Python+Luau Luraph v15/v14.x CFG devirtualization)

## Firebase Console Checklist

1. Enable **Google** and **Email/Password** in Firebase Console -> Authentication -> Sign-in method.
2. Add your Vercel domain (e.g. `your-app.vercel.app`) and `localhost` to Authentication -> Settings -> **Authorized domains** (domain name only, no `https://` or port).
3. Deploy the hardened rules:
   ```bash
   npx -y firebase-tools@latest deploy --only firestore:rules
   ```
