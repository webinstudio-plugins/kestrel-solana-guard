# `@webinstudio/kestrel-solana-guard`

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.8-blue.svg)](https://www.typescriptlang.org/)
[![Solana](https://img.shields.io/badge/Solana-Anchor%200.30.1%20%7C%20web3.js-9945FF.svg)](https://solana.com/)
[![Module Format](https://img.shields.io/badge/Package-ESM%20%2B%20CJS-orange.svg)](./packages/kestrel-solana-guard/package.json)
[![Tests](https://img.shields.io/badge/Vitest-17%2F17%20Passed-brightgreen.svg)](./BUILD_REPORT.md)
[![Korea](https://img.shields.io/badge/Built%20in-South%20Korea%20%F0%9F%87%B0%F0%9F%87%B7-black.svg)](./README_KR.md)

**MIT-licensed Solana Public-Goods SDK + CLI for AI Agent & `x402` Payment Safety.**  
*Deterministic USDC/SOL spend-policy firewall, Anchor 0.30.1 `PolicyVault` PDA instruction encoders, prompt-injection defense (EN/KR/Base64/Unicode/address-redirect), Ed25519 verifiable receipt chains, and drop-in Express + Web Fetch `x402` middleware.*

[🇰🇷 한국어 문서 (README_KR.md)](./README_KR.md) · [📄 Grant Proposal EN ($10,000 USDG)](./GRANT_PROPOSAL_10K_USDG_EN.md) · [📄 그랜트 제안서 KR](./GRANT_PROPOSAL_10K_USDG_KR.md) · [🚀 Deploy & Submit Guide](./DEPLOY_AND_SUBMIT.md) · [✅ Verification Report](./BUILD_REPORT.md)

---

## Why Kestrel Solana Guard?

Autonomous AI agents paying for RPC calls, inference, and Solana APIs over HTTP `x402` cannot safely hold raw hot wallet keys. A single prompt injection hidden in a web page, API memo, Base64 payload, or zero-width Unicode string can trick an agent into draining USDC/SOL to an attacker wallet or entering an infinite billing loop.

**`@webinstudio/kestrel-solana-guard`** gives every Solana developer a **zero-bloat (`~64 kB` packed, single runtime dependency `@solana/web3.js`)**, **100% MIT open-source** safety layer you can drop into any Node/TypeScript agent or `x402` API in 30 seconds:

- **Deterministic Dual-Asset Spend Firewall (`firewall.ts`):** Enforces per-tx USDC & SOL caps, rolling 24-hour epoch budgets with automatic rollover, merchant allowlists, Solana program allowlists, 60-second velocity circuit breakers, monotonic nonces, and an instant emergency kill switch.
- **Multi-Vector Prompt-Injection Shield (`firewall.ts`):** Blocks direct EN & KR directive overrides, Base64-smuggled instructions, hidden zero-width/bidi Unicode steganography, and unauthorized embedded Solana Base58 recipient-redirect addresses — with **~2.4 µs p99 scan latency**.
- **Anchor 0.30.1 PDA & Instruction Encoders (`pda.ts`):** Deterministic `PolicyVault` (`["kestrel_vault", owner, agent]`) & `ReceiptLedger` (`["kestrel_receipt", vault, u64_le(nonce)]`) PDA derivation + Borsh instruction encoders for all 5 instructions in [`idl/kestrel_vault.json`](./packages/kestrel-solana-guard/idl/kestrel_vault.json).
- **Tamper-Evident Ed25519 + SHA-256 Receipt Chains (`receipt.ts`):** Signs every approved and blocked decision into an append-only hash chain verifiable offline with **only the auditor public key** (32-byte hex or SPKI PEM).
- **Drop-In Express & Web Fetch `x402` Middleware (`x402.ts`):** Implements `402 Payment Required -> 200 OK / 403 Policy Blocked` for Express 4/5 (zero Express runtime dependency), Next.js/Hono/Workers Web Fetch, and `fetchWithKestrelX402()` for autonomous agent clients.
- **Developer CLI (`kestrel-guard`):** `init`, `simulate` (12 benign + attack scenarios), `verify-chain` (with `--tamper-test`), and `benchmark` with readable ASCII tables and deterministic `--json` output.

---

## 30-Second Quickstart

```bash
npm install @webinstudio/kestrel-solana-guard
```

### 1. Guard an Autonomous Solana AI Agent (TypeScript / ESM or CJS)

```ts
import {
  KestrelSpendFirewall,
  KESTREL_PROGRAM_ID,
  REFERENCE_KEYS,
  verifyAuditReceiptChain
} from "@webinstudio/kestrel-solana-guard";

const firewall = new KestrelSpendFirewall({
  policy: {
    vaultName: "Seoul DeFi Agent Vault",
    perTxCapMicroUsdc: 5_000_000,   // 5.00 USDC max per tx
    dailyCapMicroUsdc: 25_000_000,  // 25.00 USDC rolling 24h cap
    perTxCapLamports: 250_000_000,  // 0.25 SOL max per tx
    dailyCapLamports: 1_500_000_000 // 1.50 SOL rolling 24h cap
  }
});

const result = firewall.evaluateSpendIntent({
  agentId: "agent-kr-01",
  protocol: "x402",
  merchantPubkey: REFERENCE_KEYS.heliusMerchant,
  targetProgramId: KESTREL_PROGRAM_ID.toBase58(),
  endpoint: "/v1/solana/priority-fee",
  asset: "USDC",
  amountMicroUsdc: 1_500_000, // 1.50 USDC
  memo: "Helius Solana priority fee lookup"
});

console.log(result.decision, result.solanaPreview.receiptPda);
// Standalone public-key-only cryptographic chain verification
const audit = verifyAuditReceiptChain(
  firewall.getReceipts(),
  firewall.getAuditorPublicKeyHex()
);
console.log("Audit chain valid:", audit.valid);
```

### 2. Protect Any Express or Fetch `x402` Route in 10 Lines

```ts
import express from "express";
import { createExpressX402Middleware, REFERENCE_KEYS } from "@webinstudio/kestrel-solana-guard";

const app = express();
app.get(
  "/api/x402/priority-fees",
  createExpressX402Middleware({
    firewall,
    merchantPubkey: REFERENCE_KEYS.heliusMerchant,
    merchantLabel: "Helius Solana RPC (x402)",
    priceAtomic: 1_500_000, // 1.50 USDC
    asset: "USDC",
    resourceName: "solana-priority-fee-oracle"
  }),
  (req, res) => {
    res.json({
      ok: true,
      receiptHash: req.kestrelEvaluation?.receipt.receiptHash,
      receiptPda: req.kestrelEvaluation?.solanaPreview.receiptPda
    });
  }
);
```

### 3. Run the CLI (`kestrel-guard`)

```bash
# Initialize policy config & derive deterministic PolicyVault PDA
npx kestrel-guard init --out kestrel.policy.json

# Simulate 12 benign & adversarial scenarios (USDC, SOL, injections, velocity, kill-switch)
npx kestrel-guard simulate --out-chain kestrel.chain.json

# Verify Ed25519 + SHA-256 chain offline (and optionally test tamper detection)
npx kestrel-guard verify-chain kestrel.chain.json
npx kestrel-guard verify-chain kestrel.chain.json --tamper-test

# Run reproducible local throughput & p99 latency benchmarks
npx kestrel-guard benchmark --iterations 2000 --warmup 200
```

---

## Verified Local Benchmarks

Measured directly on CPU-only hardware (`Node v24.22.1`, `win32-x64`, `2,000` iterations, `200` warmup, `CUDA_VISIBLE_DEVICES=""`) via `node dist/esm/cli.js benchmark --iterations 2000 --warmup 200`:

| Pipeline Stage | Throughput | Mean Latency | p50 Latency | p95 Latency | p99 Latency |
|---|---:|---:|---:|---:|---:|
| **Full Guard Pipeline** (Policy + Prompt Scan + Anchor PDA/ATA/Ix + Ed25519 Sign) | **678 ops/sec** | `1.4742 ms` | `1.4384 ms` | `2.5899 ms` | **`3.7982 ms`** |
| **Prompt-Injection & Smuggling Scan Only** (EN/KR + Base64 + Unicode + Addr) | **926,784 ops/sec** | `0.0011 ms` | `0.0008 ms` | `0.0017 ms` | **`0.0024 ms`** |
| **Standalone Ed25519 + SHA-256 Chain Verification** (2,000 receipts) | **11,669 rec/sec** | `171.39 ms` total | — | — | **`VALID` (2000/2000)** |

> Full JSON benchmark output (`570 ops/sec`, `p99 4.8481 ms` under consecutive run) and exact Vitest receipts (`5/5 files, 17/17 tests passed`) are recorded in [`BUILD_REPORT.md`](./BUILD_REPORT.md).

---

## Repository Layout

```text
solana-korea-grants-10k/
├── README.md                                  # English developer README
├── README_KR.md                               # Korean developer README (Superteam Korea)
├── COMPETITION_INTEL.md                       # Verified Solana Foundation Korea Grants rules
├── GRANT_PROPOSAL_10K_USDG_EN.md              # $10,000 USDG Superteam Earn proposal (EN)
├── GRANT_PROPOSAL_10K_USDG_KR.md              # $10,000 USDG Superteam Earn proposal (KR)
├── DEPLOY_AND_SUBMIT.md                       # GitHub, npm & Superteam Earn submission checklist
├── BUILD_REPORT.md                            # Exact build, test, CLI & firewall verification receipts
├── LICENSE                                    # MIT License (WebinStudio)
└── packages/kestrel-solana-guard/
    ├── idl/kestrel_vault.json                 # Anchor 0.30.1 IDL
    ├── src/
    │   ├── pda.ts                             # PolicyVault & ReceiptLedger PDAs + 5 Anchor encoders
    │   ├── firewall.ts                        # USDC/SOL spend firewall & prompt-injection engine
    │   ├── receipt.ts                         # Ed25519 + SHA-256 append-only audit chain & verifier
    │   ├── x402.ts                            # Drop-in Express, Web Fetch & Agent client x402 layer
    │   ├── cli.ts                             # kestrel-guard CLI (init, simulate, verify-chain, benchmark)
    │   └── __tests__/                         # 5 Vitest test suites (17 tests, 100% pass)
    └── examples/express-x402-agent/           # Runnable live x402 Express/HTTP agent handshake demo
```

---

## License & Maintainer

- **License:** [MIT](./LICENSE) — 100% open-source Solana public good, zero fees, zero token, zero lock-in.
- **Maintainer:** **WebinStudio (`웹인스튜디오`)**, South Korea — Juhan Lee (`이주한`).
