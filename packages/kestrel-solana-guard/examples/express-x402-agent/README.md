# Express & Fetch `x402` Solana Agent Example

This example demonstrates how any Solana developer can wrap an HTTP `x402` endpoint with `@webinstudio/kestrel-solana-guard` in under 30 lines of code.

## Quick Run (Zero Extra Dependencies)

From `packages/kestrel-solana-guard` after `npm run build`:

```bash
node examples/express-x402-agent/demo-run.mjs
```

It automatically:
1. Mounts `createExpressX402Middleware` on a local ephemeral HTTP server.
2. Executes a benign autonomous agent request via `fetchWithKestrelX402` (`402 Payment Required -> 200 OK`).
3. Executes a prompt-injected agent request (`402 Payment Required -> 403 Policy Blocked`).
4. Runs standalone Ed25519 + SHA-256 receipt chain verification using only the auditor public key.

## Full Express 5 Server

```bash
npm install
npm run start:express
```
