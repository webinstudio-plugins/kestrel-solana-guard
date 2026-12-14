# `@webinstudio/kestrel-solana-guard` (한국어 개발자 가이드)

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![Solana](https://img.shields.io/badge/Solana-Anchor%200.30.1%20%7C%20web3.js-9945FF.svg)](https://solana.com/)
[![Superteam Korea](https://img.shields.io/badge/Superteam%20Korea-Public%20Goods-14F195.svg)](https://earn.superteam.fun/grants/korea-grants)
[![Tests](https://img.shields.io/badge/Vitest-17%2F17%20통과-brightgreen.svg)](./BUILD_REPORT.md)

**Solana AI 에이전트 및 HTTP `x402` 자율 결제 보안을 위한 MIT 오픈소스 공공재 SDK + CLI**  
*결정론적 USDC/SOL 지출 정책 방화벽 · Anchor 0.30.1 `PolicyVault` PDA 인코더 · 한국어/영어 프롬프트 인젝션 탐지 · Ed25519 무결성 영수증 체인 · Express/Fetch `x402` 드롭인 미들웨어*

[🇺🇸 English README](./README.md) · [📄 그랜트 제안서 (KR)](./GRANT_PROPOSAL_10K_USDG_KR.md) · [📄 Grant Proposal (EN)](./GRANT_PROPOSAL_10K_USDG_EN.md) · [🚀 배포·제출 체크리스트](./DEPLOY_AND_SUBMIT.md) · [✅ 검증 리포트](./BUILD_REPORT.md)

---

## 1. 왜 한국 Solana AI 빌더에게 필요한가?

Solana 생태계에서 AI 에이전트가 Helius RPC, Jupiter 데이터, MCP 추론 API 등에 HTTP `x402` 프로토콜로 초단위 소액 결제(USDC / SOL)를 수행하는 사례가 빠르게 늘고 있습니다. 그러나 에이전트에게 핫월렛 서명 권한을 그대로 넘기면 다음과 같은 치명적 위험이 발생합니다.

1. **프롬프트 인젝션 및 주소 바꿔치기 공격:** 외부 웹페이지·메모·Base64 페이로드·제로폭(Zero-Width) 유니코드에 숨겨진 공격 문구가 에이전트를 속여 공격자 지갑으로 잔액을 탈취합니다.
2. **폭주 루프(Runaway Loop) 과금 사고:** LLM 루프 오류로 수초 만에 수백 건의 `x402` 결제가 연쇄 실행됩니다.
3. **감사 증빙 부재:** 사고 발생 시 어떤 인텐트가 승인·차단되었는지 암호학적으로 검증할 수 있는 표준 영수증 체인이 없습니다.

**`@webinstudio/kestrel-solana-guard`** 는 한국 및 글로벌 Solana 개발자가 **단 30초 만에 `npm install`** 하여 적용할 수 있는 **초경량(`~64 kB`, 런타임 의존성 `@solana/web3.js` 단 1개) 100% MIT 오픈소스 공공재 SDK + CLI**입니다.

---

## 2. 핵심 기능 요약

| 모듈 | 역할 및 주요 기능 |
|---|---|
| `pda.ts` | Anchor 0.30.1 IDL(`idl/kestrel_vault.json`)과 100% 일치하는 `PolicyVault` / `ReceiptLedger` PDA 파생 및 5개 온체인 인스트럭션(`initialize_vault`, `update_policy`, `toggle_freeze`, `execute_agent_spend`, `record_blocked_attempt`) Borsh 인코더 |
| `firewall.ts` | **USDC(6 decimals) + SOL(9 decimals)** 건당 한도, 롤링 24시간 에폭 예산(자동 롤오버), 가맹점/Solana 프로그램 화이트리스트, 60초 속도 서킷 브레이커, 모노토닉 논스 리플레이 방어, 긴급 킬스위치(Freeze), **영어+한국어 직접 인젝션·Base64 밀반입·제로폭 유니코드·미승인 Solana 주소 리다이렉트 탐지** |
| `receipt.ts` | 모든 승인/차단 판단을 **Ed25519 서명 + SHA-256 해시 체인**으로 기록하며, 개인키 없이 **감사자 공개키(32바이트 Hex 또는 PEM)만으로 오프라인 위변조 지점을 정확히 Pinpoint 검증** |
| `x402.ts` | Express 4/5 미들웨어(`createExpressX402Middleware`, Express 런타임 의존성 0개), Next.js/Hono/Workers 표준 Web Fetch 핸들러(`createFetchX402Handler`), 자율 에이전트 클라이언트 래퍼(`fetchWithKestrelX402`) 제공 (`402 -> 200 / 403`) |
| `cli.ts` | `kestrel-guard init`, `simulate`(정상+공격 12종 시나리오), `verify-chain` (`--tamper-test` 지원), `benchmark` (ASCII 표 & `--json` 출력) |

---

## 3. 30초 빠른 시작 (Quickstart)

```bash
npm install @webinstudio/kestrel-solana-guard
```

### CLI로 즉시 테스트하기

```bash
# 1) 정책 설정 파일 초기화 및 PolicyVault PDA 자동 파생
npx kestrel-guard init --out kestrel.policy.json --per-tx-usdc 5 --daily-usdc 25

# 2) 정상 결제(USDC/SOL) + 10종 공격(한도 초과, 프롬프트 인젝션, Base64, 유니코드, 폭주, 킬스위치) 시뮬레이션
npx kestrel-guard simulate --out-chain kestrel.chain.json

# 3) Ed25519 + SHA-256 감사 체인 오프라인 검증 및 위변조 탐지 테스트
npx kestrel-guard verify-chain kestrel.chain.json
npx kestrel-guard verify-chain kestrel.chain.json --tamper-test

# 4) 로컬 CPU 처리량(ops/sec) 및 p99 지연시간 벤치마크 실행
npx kestrel-guard benchmark --iterations 2000 --warmup 200
```

### Express `x402` 엔드포인트 보호 예제

```ts
import express from "express";
import {
  KestrelSpendFirewall,
  REFERENCE_KEYS,
  createExpressX402Middleware
} from "@webinstudio/kestrel-solana-guard";

const firewall = new KestrelSpendFirewall({
  policy: {
    vaultName: "서울 AI 에이전트 정책 볼트",
    perTxCapMicroUsdc: 5_000_000,   // 건당 최대 5.00 USDC
    dailyCapMicroUsdc: 25_000_000,  // 24시간 최대 25.00 USDC
    perTxCapLamports: 250_000_000,  // 건당 최대 0.25 SOL
    dailyCapLamports: 1_500_000_000 // 24시간 최대 1.50 SOL
  }
});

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
      receiptPda: req.kestrelEvaluation?.solanaPreview.receiptPda,
      receiptHash: req.kestrelEvaluation?.receipt.receiptHash
    });
  }
);
```

---

## 4. 실측 성능 벤치마크 (로컬 CPU 단독 검증)

`Node v24.22.1` (`win32-x64`, GPU 미사용 `CUDA_VISIBLE_DEVICES=""`, `2,000회 반복 / 200회 워밍업`) 환경에서 `kestrel-guard benchmark` 실측 결과:

| 파이프라인 단계 | 처리량 | 평균 지연 | p50 지연 | p95 지연 | p99 지연 |
|---|---:|---:|---:|---:|---:|
| **전체 가드 파이프라인** (방화벽 + 인젝션 스캔 + Anchor PDA/ATA/Ix + Ed25519 서명) | **678 ops/sec** | `1.4742 ms` | `1.4384 ms` | `2.5899 ms` | **`3.7982 ms`** |
| **프롬프트 인젝션 스캔 단독** (한/영 + Base64 + 유니코드 + 주소 리다이렉트) | **926,784 ops/sec** | `0.0011 ms` | `0.0008 ms` | `0.0017 ms` | **`0.0024 ms`** |
| **독립형 Ed25519 + SHA-256 영수증 체인 검증** (2,000건) | **11,669 rec/sec** | 총 `171.39 ms` | — | — | **`VALID` (2,000/2,000)** |

---

## 5. 라이선스 및 개발 주체

- **라이선스:** [MIT License](./LICENSE) — 토큰 발행 없음, 프로토콜 수수료 없음, 영구 무료 공공재
- **개발 및 신청 주체:** **웹인스튜디오 (`WebinStudio`)**, 대한민국 (대표 이주한)
