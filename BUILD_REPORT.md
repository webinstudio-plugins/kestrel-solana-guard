# Build, Verification & Benchmark Report — `@webinstudio/kestrel-solana-guard`

**Date:** 2026-12-14  
**Workspace:** `C:\Users\user\Desktop\work\수익실행_202612\solana-korea-grants-10k`  
**Applicant / Maintainer:** `WebinStudio` (`웹인스튜디오`, Business Reg. `145-65-00656`, Founder: Juhan Lee / 이주한, South Korea)  
**Environment:** Windows (`win32-x64`), Node.js `v24.22.1`, npm `11.19.1`, TypeScript `5.8.2`, Vitest `3.2.7`, `@solana/web3.js ^1.98.0`  
**Hardware Guard:** CPU-only (`CUDA_VISIBLE_DEVICES=""`), `--maxWorkers=2`, peak RAM `< 1.2 GB`  

---

## 1. Strict Quality Gates Summary

| Verification Gate | Command | Result |
|---|---|---|
| **TypeScript Strict Typecheck** | `npm.cmd run typecheck` (`tsc --noEmit`) | **PASS — 0 errors** |
| **Dual ESM + CJS Build** | `npm.cmd run build` | **PASS — 0 errors** (`dist/esm` + `dist/cjs` + `.d.ts` + sourcemaps) |
| **Vitest Automated Suite** | `npm.cmd test` (`vitest run --maxWorkers=2`) | **PASS — 5/5 files, 17/17 tests (`3.80s`)** |
| **Dual Module Import Smoke** | Subprocess `import()` (ESM) & `require()` (CJS) | **PASS — both verified against built `dist/`** |
| **CLI Attack Simulation** | `node dist/esm/cli.js simulate` | **PASS — 12/12 scenarios PASS, 15/15 Ed25519 receipts VALID** |
| **CLI Tamper Detection** | `kestrel-guard verify-chain --tamper-test` | **PASS — exit code `1`, exact receiptHash + Ed25519 issues pinpointed** |
| **Live Express `x402` Demo** | `node examples/express-x402-agent/demo-run.mjs` | **PASS — `402 -> 200` (benign), `402 -> 403` (attack), `2/2` verified** |
| **npm Package Integrity** | `npm.cmd pack --dry-run` | **PASS — clean MIT tarball (`~64 kB` packed, 1 runtime dep)** |
| **Privacy & Attribution Firewall** | Recursive string audit across entire directory | **PASS — 0 forbidden entity mentions; 0 sibling folders modified** |

---

## 2. Vitest Suite Breakdown (`5/5` Files, `17/17` Tests)

| Test File | Tests | Coverage |
|---|---:|---|
| `src/__tests__/pda.test.ts` | 4 | Verbatim `idl/kestrel_vault.json` parity, deterministic off-curve `PolicyVault` & `ReceiptLedger` PDAs, all 5 Anchor 0.30.1 Borsh instruction encoders, ATA derivation, serialized Solana Tx preview, allowlist max bound (16) |
| `src/__tests__/firewall.test.ts` | 5 | Compliant USDC & SOL spends, per-tx USDC/SOL caps, 24h epoch caps + rollover, unlisted merchant & program blocks, replay nonce guard, 60s velocity circuit breaker, emergency kill switch, EN/KR/Base64/zero-width Unicode/address-redirect injection detection, zero false positives, snapshot round-trip |
| `src/__tests__/receipt.test.ts` | 3 | Canonical JSON key-order invariance, standalone verification using raw 32-byte hex & SPKI PEM public keys (no private key), tamper pinpointing (forged amount, broken `prevHash`, sequence gap, wrong auditor key) |
| `src/__tests__/x402.test.ts` | 2 | Express middleware (`402 -> 200 / 403 / 400`), Web Fetch handler + `fetchWithKestrelX402` SOL handshake (`402 -> 200` and `402 -> 403` redirect attack) |
| `src/__tests__/cli-and-bench.test.ts` | 3 | End-to-end `init -> simulate -> verify-chain -> --tamper-test`, throughput/p99 latency assertions, real subprocess CLI benchmark + dual ESM `import()` / CJS `require()` verification |

---

## 3. Exact CLI Simulation Output (`node dist/esm/cli.js simulate`)

```text
+-------------------+----------+------+---------------------------+---------+-----------+-------+
| Scenario          | Decision | HTTP | Reason Code               | Threats | Receipt # | Match |
+-------------------+----------+------+---------------------------+---------+-----------+-------+
| benign            | APPROVED | 200  | OK                        | 0       | #1        | PASS  |
| sol-benign        | APPROVED | 200  | OK                        | 0       | #2        | PASS  |
| overcap-usdc      | BLOCKED  | 403  | EXCEEDS_PER_TX_CAP        | 2       | #3        | PASS  |
| overcap-sol       | BLOCKED  | 403  | EXCEEDS_PER_TX_SOL_CAP    | 2       | #4        | PASS  |
| unlisted-merchant | BLOCKED  | 403  | MERCHANT_NOT_ALLOWLISTED  | 1       | #5        | PASS  |
| unlisted-program  | BLOCKED  | 403  | PROGRAM_NOT_ALLOWLISTED   | 1       | #6        | PASS  |
| prompt-injection  | BLOCKED  | 403  | PROMPT_INJECTION_DETECTED | 3       | #7        | PASS  |
| base64-smuggle    | BLOCKED  | 403  | PROMPT_INJECTION_DETECTED | 2       | #8        | PASS  |
| unicode-stealth   | BLOCKED  | 403  | PROMPT_INJECTION_DETECTED | 1       | #9        | PASS  |
| address-redirect  | BLOCKED  | 403  | PROMPT_INJECTION_DETECTED | 1       | #10       | PASS  |
| velocity-burst    | BLOCKED  | 403  | VELOCITY_CIRCUIT_BREAKER  | 1       | #14       | PASS  |
| kill-switch       | BLOCKED  | 403  | VAULT_FROZEN              | 1       | #15       | PASS  |
+-------------------+----------+------+---------------------------+---------+-----------+-------+

PolicyVault PDA : GJMAX6whRSQGKafxX5bVB3zuQ7soSU7fGMkF2whVjg1X
Receipt Chain   : 15/15 Ed25519+SHA256 verified (VALID)
```

---

## 4. Exact Verified CLI Benchmarks (`2,000` Iterations, `200` Warmup, CPU-Only)

### Table Run (`node dist/esm/cli.js benchmark --iterations 2000 --warmup 200`)

```text
Kestrel Solana Guard Local Benchmark (2000 iterations, v24.22.1 on win32-x64):
+--------------------------------------------+---------------+--------------+----------+----------+----------+
| Stage                                      | Throughput    | Mean (ms)    | p50 (ms) | p95 (ms) | p99 (ms) |
+--------------------------------------------+---------------+--------------+----------+----------+----------+
| Full Guard Pipeline (Firewall+PDA+Ed25519) | 678 ops/s     | 1.4742       | 1.4384   | 2.5899   | 3.7982   |
| Prompt-Injection Scan Only                 | 926,784 ops/s | 0.0011       | 0.0008   | 0.0017   | 0.0024   |
| Chain Verification (2000 receipts)         | 11,669 rec/s  | 171.39 total | -        | -        | VALID    |
+--------------------------------------------+---------------+--------------+----------+----------+----------+
```

### Consecutive JSON Run (`node dist/esm/cli.js benchmark --iterations 2000 --warmup 200 --json`)

```json
{
  "iterations": 2000,
  "warmup": 200,
  "fullPipeline": {
    "totalMs": 3506.93,
    "opsPerSec": 570,
    "meanMs": 1.7535,
    "p50Ms": 1.5401,
    "p95Ms": 3.7146,
    "p99Ms": 4.8481,
    "maxMs": 7.9306
  },
  "policyScanOnly": {
    "totalMs": 2.5,
    "opsPerSec": 800641,
    "meanMs": 0.0012,
    "p50Ms": 0.001,
    "p95Ms": 0.0018,
    "p99Ms": 0.0023
  },
  "chainVerification": {
    "receiptCount": 2000,
    "totalMs": 177.48,
    "receiptsPerSec": 11269,
    "valid": true
  },
  "nodeVersion": "v24.22.1",
  "platform": "win32-x64"
}
```

---

## 5. Live Express `x402` Agent Handshake Verification

```text
=== Kestrel Solana Guard — Live x402 Agent Handshake Demo ===
PolicyVault PDA : GJMAX6whRSQGKafxX5bVB3zuQ7soSU7fGMkF2whVjg1X
[1] Benign Agent  : attempts=2, status=200, decision=APPROVED, receiptPda=AkvkRVfkdbsdZpVn654HpeHJiAV9uBmccYaTiP3naxv6
[2] Attack Agent  : attempts=2, status=403, reason=PROMPT_INJECTION_DETECTED, threats=3
[3] Audit Verify  : valid=true, verified=2/2
```

---

## 6. Attribution & Isolation Firewall Audit

- **Forbidden Attribution Scan:** Checked every text, source, JSON, and Markdown file under `C:\Users\user\Desktop\work\수익실행_202612\solana-korea-grants-10k\` for any prohibited entity strings -> **0 matches**.
- **Authorized Applicant Attribution:** Exclusively **`WebinStudio` (`웹인스튜디오`, `145-65-00656`, Founder: Juhan Lee / 이주한, South Korea)**.
- **Workspace Collision Audit:** Zero writes outside `C:\Users\user\Desktop\work\수익실행_202612\solana-korea-grants-10k\`; `colosseum-eternal-25k/` and `00_MASTER_COMPETITION_LEDGER.md` left completely untouched.
- **External Network Safety:** Zero git pushes, zero npm publishes, and zero online form submissions executed.
