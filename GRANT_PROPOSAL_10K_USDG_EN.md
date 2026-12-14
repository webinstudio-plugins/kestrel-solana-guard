# Solana Foundation Korea Grants Application — `$10,000 USDG`

**Target Program:** Solana Foundation Korea Grants (Superteam Korea — `https://earn.superteam.fun/grants/korea-grants`)  
**Project Name:** `@webinstudio/kestrel-solana-guard` — Open-Source Deterministic Spend-Policy Firewall, Anchor PDA SDK & `x402` Payment Safety CLI for Solana AI Agents  
**Requested Grant:** **`$10,000 USDG`** (3-Milestone Tranches: `$3,000` -> `$3,500` -> `$3,500`)  
**License:** **MIT** (100% Public Good, Zero Token, Zero Protocol Fees, Zero Lock-In)  
**Applicant:** **WebinStudio** (`웹인스튜디오`, Business Reg. `145-65-00656`, Solo Builder: Juhan Lee / 이주한, South Korea)  
**Target Repository:** `https://github.com/webinstudio-plugins/kestrel-solana-guard`  
**Target npm Package:** `@webinstudio/kestrel-solana-guard`  

---

## 1. Executive Summary (Copy-Paste Pitch)

Autonomous AI agents on Solana are rapidly adopting HTTP `x402` and MCP tool payments to purchase RPC telemetry, market data, and inference in USDC and SOL. Yet almost every production agent prototype still hands raw hot-wallet signing authority to an LLM runtime—exposing treasuries to **prompt-injection wallet drains, Base64/Unicode payload smuggling, runaway retry billing loops, and zero cryptographic auditability**.

**`@webinstudio/kestrel-solana-guard`** solves this as a **100% MIT-licensed Solana Public Good**: a zero-bloat (`~64 kB` packed, single runtime dependency `@solana/web3.js`) dual ESM+CJS TypeScript SDK and CLI (`kestrel-guard`) that any Korean or global Solana developer can `npm install` in 30 seconds to enforce:

1. **Deterministic Dual-Asset Spend Policies (USDC + SOL):** Per-tx caps, rolling 24-hour epoch budgets, merchant & Solana program allowlists, 60-second velocity circuit breakers, monotonic replay nonces, and an instant emergency kill switch.
2. **Multi-Vector Prompt-Injection Defense (EN + KR):** Sub-3µs detection of direct English & Korean override directives, Base64-smuggled instructions, hidden zero-width/bidi Unicode characters, and unauthorized embedded Base58 Solana recipient-redirect addresses.
3. **Anchor 0.30.1 On-Chain PDA Alignment:** Deterministic `PolicyVault` & `ReceiptLedger` PDA derivation plus full Borsh instruction encoders for all 5 instructions in `idl/kestrel_vault.json`.
4. **Tamper-Evident Ed25519 + SHA-256 Receipt Chains:** Append-only cryptographic audit receipts verifiable offline using **only** the auditor's public key.
5. **Drop-In Express & Web Fetch `x402` Middleware:** Standard `402 Payment Required -> 200 OK / 403 Policy Blocked` gateway + `fetchWithKestrelX402` client wrapper.

**Proof of Work Already Shipped:** Unlike pitch-only applications, v0.1.0 is **already built, compiled (`tsc --noEmit` 0 errors, dual ESM+CJS), and verified (`17/17` Vitest tests, `12/12` CLI attack simulation scenarios, `678 ops/sec` full pipeline / `926,784 ops/sec` scan-only benchmarks, and a live Express `x402` handshake demo)**.

---

## 2. Problem Statement & Why Solana

### The Problem
- **LLM Agents Cannot Enforce Their Own Budgets:** Asking an LLM prompt to "never spend more than 5 USDC" fails immediately against indirect prompt injection embedded in scraped web pages, API responses, memos, or tool arguments.
- **No Lightweight Open-Source Standard:** Existing institutional custody stacks require centralized SaaS APIs, heavy MPC subscriptions, or custodial key proxies—antithetical to Solana's permissionless, decentralized ethos and inaccessible to indie Korean builders and university guilds.
- **Korean Builder Documentation Gap:** South Korea has a rapidly expanding AI + Solana developer community (Superteam Korea, Startup Village Seoul, university blockchain societies), yet nearly all `x402` and agent-security primitives lack Korean developer guides, Korean prompt-injection test fixtures, and localized starter kits.

### Why Solana Specifically?
- **Sub-Second Finality & Micro-Fee Economics:** Autonomous agents paying `$0.05–$1.50 USDC` per `x402` API call require ~400ms confirmation and ~5,000 lamport (`<$0.001`) transaction fees. Anchoring `PolicyVault` PDAs and `ReceiptLedger` PDAs per spend event is economically native to Solana and unviable on high-fee L1s.
- **Native PDA Authority Delegation:** Solana's Program Derived Addresses (`["kestrel_vault", owner, agent_delegate]`) allow owner-controlled treasury vaults to delegate bounded SPL USDC spend authority without ever exposing the owner's root private key to the AI agent.
- **Native Ed25519 Primitives:** Both Solana keys and Kestrel's off-chain receipt attestation chains share Ed25519 cryptography, enabling clean parity between off-chain millisecond enforcement and on-chain Anchor settlement.

---

## 3. Public-Goods & Superteam Korea Ecosystem Impact

1. **100% Open-Source MIT Public Good:** Free forever for all Solana teams, hackathon participants, DeFi bots, MCP servers, and consumer AI apps. No token, no protocol rent, no closed backend.
2. **Promotes Decentralization & Censorship Resistance:** Eliminates reliance on centralized SaaS spending proxies. Policy verification executes locally in `< 2 ms` and settles deterministically against permissionless Solana PDAs.
3. **Direct Acceleration of the Korean Solana Ecosystem:**
   - Complete **bilingual Korean + English** documentation, API reference, and security cookbook.
   - Native **Korean prompt-injection detection rules & adversarial test corpus** (`PI-KR-01` and expanded Korean jailbreak vectors in M2).
   - **2 Korean developer workshops / live technical walkthroughs** (in collaboration with Superteam Korea / Seoul developer guilds) + **5+ open-source starter templates** covering Solana Agent Kit, ElizaOS, Express `x402`, Next.js App Router, and MCP servers.

---

## 4. Technical Architecture

```text
Autonomous AI Agent (Solana Agent Kit / ElizaOS / MCP / Custom LLM)
        │  HTTP Request (402 Payment Required -> X-Kestrel-Intent)
        ▼
┌─────────────────────────────────────────────────────────────────────────┐
│            @webinstudio/kestrel-solana-guard (MIT SDK + CLI)            │
│                                                                         │
│  1. x402.ts      : Express 4/5 & Web Fetch 402 -> 200 / 403 Gateway     │
│  2. firewall.ts  : Deterministic Dual-Asset Policy Engine               │
│                    • Per-tx & 24h Rolling Caps (USDC + SOL)             │
│                    • Merchant & Solana Program Allowlists               │
│                    • 60s Velocity Circuit Breaker & Kill Switch         │
│                    • EN/KR + Base64 + Zero-Width Unicode + Addr Shield  │
│  3. pda.ts       : Anchor 0.30.1 PDA Derivation & 5 Ix Borsh Encoders   │
│                    • PolicyVault PDA ["kestrel_vault", owner, agent]    │
│                    • ReceiptLedger PDA ["kestrel_receipt", vault, n]    │
│  4. receipt.ts   : Ed25519 + SHA-256 Append-Only Audit Chain            │
│                    • Offline Public-Key-Only Tamper Verifier            │
│  5. cli.ts       : kestrel-guard (init|simulate|verify-chain|benchmark) │
└─────────────────────────────────────────────────────────────────────────┘
        │                                             │
        ▼ (On-Chain Settlement via Anchor 0.30.1)     ▼ (Offline Forensic Audit)
  Solana Devnet / Mainnet                       Portable JSON Receipt Chain
  PolicyVault + ReceiptLedger PDAs              (Verified with Pubkey Only)
```

---

## 5. Verified Working Prototype Metrics (Already Completed)

All metrics below were measured directly on the working v0.1.0 codebase (`Node v24.22.1`, `win32-x64`, CPU-only):

| Verification Gate | Verified Result |
|---|---|
| **TypeScript Strict Typecheck (`tsc --noEmit`)** | **0 errors** (`strict`, `noUnusedLocals`, `noUnusedParameters`, `noImplicitReturns`) |
| **Dual ESM + CJS Build (`npm run build`)** | **0 errors** — verified with real `import()` AND `require()` subprocess tests |
| **Vitest Automated Suite (`--maxWorkers=2`)** | **5/5 test files, 17/17 tests PASSED** (`pda`, `firewall`, `receipt`, `x402`, `cli-and-bench`) |
| **CLI Attack Simulation (`kestrel-guard simulate`)** | **12/12 scenarios PASS** (USDC + SOL benign, caps, allowlists, EN/KR injection, Base64, Unicode, address redirect, velocity burst, kill switch; **15/15 Ed25519 receipts verified**) |
| **Full Guard Pipeline Benchmark (2,000 iters)** | **678 ops/sec** (`mean 1.4742 ms`, `p50 1.4384 ms`, `p95 2.5899 ms`, **`p99 3.7982 ms`**) |
| **Prompt-Injection Scan Only (2,000 iters)** | **926,784 ops/sec** (`mean 0.0011 ms`, **`p99 0.0024 ms`**) |
| **Standalone Ed25519 Chain Verifier (2,000 receipts)** | **11,669 receipts/sec** (`171.39 ms` total, `VALID 2000/2000`) |
| **Live Express `x402` Handshake Demo** | `402 -> 200` (benign) & `402 -> 403` (attack, 3 threats) & `2/2` verified |
| **npm Package Footprint (`npm pack --dry-run`)** | **`~64 kB`** packed tarball, **1 runtime dependency** (`@solana/web3.js`) |

---

## 6. Three-Milestone Roadmap & `$10,000 USDG` Budget Breakdown

Total Grant Request: **`$10,000 USDG`** over **3 months**, structured into 3 objectively verifiable monthly tranches:

### Milestone 1 — Devnet Deployment, Verified Anchor Program & Public npm Publish (`$3,000 USDG`, Month 1)
- **Deliverables:**
  1. Publish `@webinstudio/kestrel-solana-guard` (`v0.2.0`) to public npm registry + public MIT GitHub repo (`github.com/webinstudio-plugins/kestrel-solana-guard`) with GitHub Actions CI (Node 18/20/22/24 matrix).
  2. Deploy and verify the Anchor 0.30.1 `kestrel_vault` program on **Solana Devnet** with verifiable build hash (`anchor verify`) and live Devnet integration tests (`initialize_vault`, `execute_agent_spend`, `record_blocked_attempt`, `toggle_freeze`).
  3. Add RPC transaction submission helpers (`submitGuardedSpend`, `fetchPolicyVaultAccount`, `fetchReceiptLedgerAccount`) with automatic retry and priority-fee estimation.
  4. Expand CLI with `kestrel-guard devnet-check` and `kestrel-guard inspect-vault <pda>`.
- **Verification Criteria:** Public npm tarball installable via `npm i @webinstudio/kestrel-solana-guard`, verified Devnet Program ID + Explorer transaction signatures, green CI across Node 18–24.
- **Budget (`$3,000 USDG`):** Core Rust/Anchor & TypeScript engineering (`$2,400`), Devnet RPC/CI & testing infrastructure (`$300`), technical specs & Devnet walkthrough video (`$300`).

### Milestone 2 — Mainnet Audit-Ready v1.0.0 SDK, Security Hardening & Korean Developer Docs/Workshops (`$3,500 USDG`, Month 2)
- **Deliverables:**
  1. Security hardening & fuzz testing of `kestrel_vault` Anchor constraints and SDK firewall rules (expanded **Korean + English adversarial prompt-injection dataset** covering 50+ attack vectors: homoglyphs, JSON/YAML smuggling, multi-turn splits, Token-2022 edge cases).
  2. Publish **audit-ready v1.0.0** SDK with complete security threat model (`SECURITY.md`), formal Anchor invariant checklist, and SPL Token + Token-2022 + USDG/USDC mint compatibility.
  3. Launch comprehensive **Korean + English Developer Documentation Portal** (quickstart, x402 integration cookbook, Anchor PDA reference, incident-response kill-switch playbook).
  4. Host **2 Korean Solana developer workshops / technical sessions** (Seoul/online with Superteam Korea community & university guilds) with recorded walkthroughs and hands-on CLI labs.
- **Verification Criteria:** Published `v1.0.0` release + fuzz/security test report (`100+` passing tests), live bilingual KR+EN docs site, published workshop recordings & open-source lab repositories.
- **Budget (`$3,500 USDG`):** Security hardening, fuzz suite & v1.0.0 engineering (`$2,200`), Korean documentation portal & bilingual technical writing (`$700`), Korean developer workshops & community lab ops (`$600`).

### Milestone 3 — Solana Agent Ecosystem Integrations & 5+ Korean/Global Starter Templates (`$3,500 USDG`, Month 3)
- **Deliverables:**
  1. Official drop-in adapters for major Solana AI & server stacks:
     - **Solana Agent Kit** plugin adapter
     - **ElizaOS** Solana action guard plugin
     - **Model Context Protocol (MCP)** TypeScript payment-guard wrapper
     - **Hono / Next.js App Router / Cloudflare Workers** `x402` edge templates
  2. Release **5+ production-ready Korean & global open-source starter templates** (e.g., *Seoul DeFi Arbitrage Guard Bot*, *x402 Paywalled Solana Data Oracle*, *MCP Paid Research Agent*, *Multi-Agent Treasury Cap Controller*, *Next.js Korean x402 SaaS Demo*).
  3. Publish an open **Solana AI Agent Security Benchmark Suite** so any ecosystem team can test their own agents against Kestrel's adversarial attack vectors.
- **Verification Criteria:** 4+ published ecosystem adapter packages/modules, 5+ verified runnable starter repositories with CI checks, public benchmark report & community PRs/adoption log.
- **Budget (`$3,500 USDG`):** Ecosystem adapter engineering (`$2,000`), 5+ runnable starter templates with bilingual docs (`$1,000`), community support, issue triage & final grant impact report (`$500`).

### Summary Budget Table

| Milestone | Timeline | Key Output | Grant Tranche (USDG) |
|---|---|---|---:|
| **M1** | Month 1 | Devnet deployment + npm `v0.2.0` + RPC helpers + CI | `$3,000 USDG` |
| **M2** | Month 2 | Mainnet audit-ready `v1.0.0` + 50+ KR/EN attack suite + Korean docs & 2 workshops | `$3,500 USDG` |
| **M3** | Month 3 | Solana Agent Kit / ElizaOS / MCP / Hono adapters + 5+ starter templates | `$3,500 USDG` |
| **Total** | **3 Months** | **Complete MIT Solana AI Agent & x402 Public-Goods Safety Stack** | **`$10,000 USDG`** |

---

## 7. Builder Track Record & Execution Readiness

- **Builder / Entity:** **Juhan Lee (`이주한`)**, Founder of **WebinStudio (`웹인스튜디오`, Business Reg. `145-65-00656`, South Korea)**.
- **Engineering Profile:** Full-stack TypeScript, Rust/Anchor, cryptographic systems, and AI agent infrastructure builder focused on developer tools, deterministic security middleware, and open-source SDKs.
- **Demonstrated Execution Speed:** Designed, engineered, and verified the complete Anchor 0.30.1 `kestrel_vault` program architecture, dual ESM+CJS `@webinstudio/kestrel-solana-guard` SDK, 4-command CLI, Express/Fetch `x402` middleware, and 17-test Vitest verification suite prior to requesting a single dollar of grant funding.
- **Compliance & Payout Readiness:** Registered South Korean sole proprietorship (`WebinStudio`), ready for Solana Foundation KYC verification and direct Solana USDG milestone disbursal.
