# `@webinstudio/kestrel-solana-guard`

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.8-blue.svg)](https://www.typescriptlang.org/)
[![Solana](https://img.shields.io/badge/Solana-Anchor%200.30.1%20%7C%20web3.js-9945FF.svg)](https://solana.com/)
[![Module Format](https://img.shields.io/badge/Package-ESM%20%2B%20CJS-orange.svg)](./package.json)

**MIT-licensed Solana Public-Goods SDK + CLI for AI Agent & HTTP `x402` Payment Safety.**

- **Deterministic Spend-Policy Firewall (`firewall.ts`):** Per-tx USDC & SOL caps, rolling 24h epoch budgets, merchant & Solana program allowlists, 60s velocity circuit breaker, monotonic nonces, emergency kill switch, and EN/KR/Base64/zero-width Unicode/address-redirect prompt-injection defense.
- **Anchor 0.30.1 PDA & Instruction Encoders (`pda.ts`):** Deterministic `PolicyVault` & `ReceiptLedger` PDA derivation + Borsh encoders for all 5 instructions in `idl/kestrel_vault.json`.
- **Ed25519 + SHA-256 Verifiable Audit Chains (`receipt.ts`):** Append-only cryptographic receipts with standalone public-key-only verification.
- **Drop-In Express & Fetch `x402` Middleware (`x402.ts`):** HTTP `402 -> 200 / 403` gateway + `fetchWithKestrelX402` autonomous client helper (zero Express runtime dependency).
- **CLI (`kestrel-guard`):** `init`, `simulate`, `verify-chain`, and `benchmark`.

## Install

```bash
npm install @webinstudio/kestrel-solana-guard
```

## Quick Example

```ts
import {
  KestrelSpendFirewall,
  REFERENCE_KEYS,
  createExpressX402Middleware,
  verifyAuditReceiptChain
} from "@webinstudio/kestrel-solana-guard";

const firewall = new KestrelSpendFirewall();
const evaluation = firewall.evaluateSpendIntent({
  agentId: "solana-agent-01",
  protocol: "x402",
  merchantPubkey: REFERENCE_KEYS.heliusMerchant,
  endpoint: "/v1/solana/priority-fee",
  asset: "USDC",
  amountMicroUsdc: 1_500_000,
  memo: "Helius x402 fee lookup"
});

console.log(evaluation.decision, evaluation.solanaPreview.receiptPda);
console.log(verifyAuditReceiptChain(firewall.getReceipts(), firewall.getAuditorPublicKeyHex()));
```

## CLI Usage

```bash
npx kestrel-guard init --out kestrel.policy.json
npx kestrel-guard simulate --out-chain kestrel.chain.json
npx kestrel-guard verify-chain kestrel.chain.json --tamper-test
npx kestrel-guard benchmark --iterations 2000 --warmup 200
```

## Verified Benchmarks (`Node v24.22.1`, CPU-only, 2,000 iterations)

| Stage | Throughput | Mean | p50 | p99 |
|---|---:|---:|---:|---:|
| Full Guard Pipeline (Firewall + Anchor PDA/Ix + Ed25519 Sign) | `678 ops/s` | `1.4742 ms` | `1.4384 ms` | `3.7982 ms` |
| Prompt-Injection Scan Only | `926,784 ops/s` | `0.0011 ms` | `0.0008 ms` | `0.0024 ms` |
| Chain Verification (2,000 receipts) | `11,669 rec/s` | `171.39 ms` total | — | `VALID` |

## License

MIT © 2026 WebinStudio (Juhan Lee)
