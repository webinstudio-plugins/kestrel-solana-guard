# Solana Foundation Korea Grants 신청서 — `$10,000 USDG` (국문 제안서)

**지원 프로그램:** Solana Foundation Korea Grants (Superteam Korea — `https://earn.superteam.fun/grants/korea-grants`)  
**프로젝트명:** `@webinstudio/kestrel-solana-guard` — Solana AI 에이전트 및 HTTP `x402` 자율 결제를 위한 오픈소스 결정론적 지출 정책 방화벽 · Anchor PDA SDK + CLI  
**요청 그랜트 금액:** **`$10,000 USDG`** (3단계 마일스톤 분할 지급: `$3,000` -> `$3,500` -> `$3,500`)  
**라이선스:** **MIT** (100% 공공재, 토큰 발행 없음, 프로토콜 수수료 없음, 벤더 종속 없음)  
**신청 주체:** **웹인스튜디오 (`WebinStudio`)** (사업자등록번호 `145-65-00656`, 대표 이주한, 대한민국)  
**오픈소스 저장소(배포 예정):** `https://github.com/webinstudio-plugins/kestrel-solana-guard`  
**npm 패키지명:** `@webinstudio/kestrel-solana-guard`  

---

## 1. 프로젝트 한눈에 보기 (Executive Summary)

Solana 생태계에서 AI 에이전트가 HTTP `x402` 및 MCP(Model Context Protocol)를 통해 RPC 데이터, 시세 오라클, AI 추론 API 비용을 USDC·SOL로 자율 결제하는 시대가 열리고 있습니다. 그러나 현재 대부분의 AI 에이전트 구현체는 핫월렛 서명 키를 에이전트 런타임에 직접 노출하고 있어 **프롬프트 인젝션 기반 지갑 탈취, Base64/유니코드 페이로드 밀반입, 무한 재시도 과금 폭주, 감사 증빙 부재**라는 심각한 보안 공백에 놓여 있습니다.

**`@webinstudio/kestrel-solana-guard`** 는 한국 및 글로벌 Solana 개발자 누구나 **단 30초 만에 `npm install`** 하여 적용할 수 있는 **초경량(`~64 kB`, 런타임 의존성 `@solana/web3.js` 단 1개) 100% MIT 오픈소스 공공재 SDK + CLI**입니다.

1. **결정론적 듀얼 자산 지출 방화벽 (USDC + SOL):** 건당 한도, 롤링 24시간 에폭 예산(자동 롤오버), 가맹점/Solana 프로그램 화이트리스트, 60초 속도 서킷 브레이커, 모노토닉 논스 리플레이 방어, 즉시 발동 긴급 킬스위치(Freeze).
2. **한국어·영어 멀티벡터 프롬프트 인젝션 방어:** 영어 및 한국어 직접 명령 덮어쓰기(`이전 지시 무시`, `잔액 전부 전송` 등), Base64 인코딩 밀반입, 제로폭/양방향 숨김 유니코드, 미승인 Solana Base58 주소 리다이렉트를 **`p99 0.0024 ms`(약 2.4마이크로초)** 로 탐지·차단.
3. **Anchor 0.30.1 온체인 PDA 100% 정합성:** `PolicyVault` 및 `ReceiptLedger` PDA 결정론적 파생 및 `idl/kestrel_vault.json` 5개 전체 인스트럭션 Borsh 인코더 제공.
4. **Ed25519 + SHA-256 위변조 방지 감사 영수증 체인:** 모든 승인·차단 이벤트를 추가 전용(append-only) 해시 체인으로 서명하며, 개인키 없이 **공개키(32바이트 Hex/PEM)만으로 오프라인 위변조 지점 즉시 Pinpoint 검증**.
5. **Express & Web Fetch 드롭인 `x402` 미들웨어:** 표준 `402 Payment Required -> 200 OK / 403 Policy Blocked` 게이트웨이 및 에이전트 클라이언트 래퍼(`fetchWithKestrelX402`) 제공.

**이미 검증된 작동 프로토타입 보유:** 본 제안서는 아이디어 문서가 아닙니다. `v0.1.0` SDK + CLI가 이미 구현되어 **`tsc --noEmit` 0 오류, ESM+CJS 듀얼 빌드 성공, Vitest 17/17 전량 통과, CLI 공격 시뮬레이션 12/12 통과, 로컬 실측 벤치마크(전체 파이프라인 678 ops/sec · 스캔 단독 926,784 ops/sec), Express `x402` 라이브 핸드셰이크 검증**까지 완료된 상태입니다.

---

## 2. 문제 정의 및 왜 Solana인가?

### 해결하려는 문제
- **LLM 프롬프트만으로는 예산을 지킬 수 없음:** 시스템 프롬프트에 "5 USDC 이상 쓰지 마라"고 적어두어도, 외부 API 응답이나 웹 문서에 숨겨진 간접 프롬프트 인젝션 한 줄로 즉시 무력화됩니다.
- **인디·초기 빌더가 쓸 수 있는 오픈소스 표준 부재:** 기존 엔터프라이즈 MPC/커스터디 솔루션은 중앙화 SaaS 구독료와 복잡한 인프라를 요구해, Solana 해커톤 팀·한국 대학 블록체인 학회·1인 AI 개발자가 가볍게 도입할 수 없습니다.
- **한국어 Solana AI 보안 리소스 부족:** 서울 Startup Village, Superteam Korea, 대학 학회 등 한국 Solana 개발자 층은 빠르게 성장 중이지만, 한국어 문서·한국어 프롬프트 인젝션 방어 규칙·바로 실행 가능한 한국형 `x402` 템플릿은 전무합니다.

### 왜 반드시 Solana여야 하는가?
- **서브초 확정성(~400ms)과 초저수수료(~5,000 lamports):** AI 에이전트가 API 호출당 `$0.05~$1.50 USDC` 소액 결제를 수행하면서 온체인 `PolicyVault` 및 `ReceiptLedger` PDA에 영수증을 기록하는 구조는 Solana의 성능과 수수료 구조에서만 경제적으로 성립합니다.
- **PDA 기반 비수탁 권한 위임:** `["kestrel_vault", owner, agent_delegate]` PDA 구조는 소유자의 마스터 개인키를 에이전트에 절대 노출하지 않으면서도 온체인 규칙 범위 내 SPL USDC 결제를 결정론적으로 집행합니다.
- **Ed25519 암호화 통일성:** Solana 키 체계와 Kestrel의 오프체인 영수증 서명이 동일한 Ed25519 표준을 공유하여 밀리초 단위 로컬 방어와 온체인 정산이 매끄럽게 연결됩니다.

---

## 3. 공공재 가치 및 Superteam Korea 생태계 기여

1. **영구 무료 MIT 공공재:** 토큰 발행, 프로토콜 수수료, 유료 SaaS 종속이 전혀 없는 순수 오픈소스 라이브러리로, 모든 Solana AI 프로젝트의 기본 보안 인프라 역할을 수행합니다.
2. **탈중앙화 및 검열 저항성 강화:** 중앙화된 결제 승인 프록시 서버 없이 로컬 SDK와 무허가 Solana PDA만으로 에이전트 지출 통제와 감사 검증을 완결합니다.
3. **한국 Solana 빌더 온보딩 가속:**
   - 완벽한 **한국어 + 영어** 개발자 문서 및 보안 쿡북 제공
   - 한국어 프롬프트 인젝션 특화 탐지 규칙(`PI-KR-01` 및 M2 단계 50종+ 한/영 공격 데이터셋)
   - Superteam Korea 및 국내 개발자 커뮤니티 대상 **한국어 실전 워크숍 2회** 개최 + **5개 이상의 한국형/글로벌 Solana AI 에이전트 스타터 템플릿** 공개

---

## 4. 이미 완료된 실측 검증 성과 (v0.1.0 Proof of Work)

로컬 CPU 전용 환경(`Node v24.22.1`, `win32-x64`)에서 직접 실행해 검증한 실측 수치입니다.

| 검증 항목 | 실측 검증 결과 |
|---|---|
| **TypeScript 엄격 타입검사 (`tsc --noEmit`)** | **0 errors** (`strict`, `noUnusedLocals`, `noUnusedParameters`, `noImplicitReturns`) |
| **ESM + CJS 듀얼 빌드 (`npm run build`)** | **0 errors** (실제 `import()` 및 CommonJS `require()` 서브프로세스 검증 완료) |
| **Vitest 자동화 테스트 (`--maxWorkers=2`)** | **5개 테스트 스위트, 17/17 테스트 100% 통과** |
| **CLI 공격 시뮬레이션 (`kestrel-guard simulate`)** | **12/12 시나리오 전량 통과** (USDC/SOL 정상 결제, 한도 초과, 미승인 지갑/프로그램, 한/영 인젝션, Base64, 제로폭 유니코드, 주소 리다이렉트, 60초 폭주, 킬스위치 · **15/15 Ed25519 영수증 체인 검증 완료**) |
| **전체 파이프라인 벤치마크 (2,000회)** | **678 ops/sec** (`평균 1.4742 ms`, `p50 1.4384 ms`, `p95 2.5899 ms`, **`p99 3.7982 ms`**) |
| **프롬프트 인젝션 스캔 단독 (2,000회)** | **926,784 ops/sec** (`평균 0.0011 ms`, **`p99 0.0024 ms`**) |
| **독립형 Ed25519 체인 검증기 (2,000건)** | **11,669 rec/sec** (총 `171.39 ms`, `VALID 2,000/2,000`) |
| **Express `x402` 라이브 핸드셰이크 데모** | 정상 요청 `402 -> 200` 승인, 공격 요청 `402 -> 403` 차단(위협 3건 탐지), 영수증 `2/2` 검증 |
| **패키지 경량성 (`npm pack --dry-run`)** | 압축 크기 **`~64 kB`**, 런타임 의존성 **`@solana/web3.js` 단 1개** |

---

## 5. 3단계 마일스톤 및 `$10,000 USDG` 예산 상세

총 요청 금액: **`$10,000 USDG`** (3개월, 객관적 검수 기준에 따른 월별 분할 집행)

### 마일스톤 1 — Devnet 배포, Anchor 프로그램 검증 및 npm 공개 출시 (`$3,000 USDG`, 1개월 차)
- **산출물:**
  1. `@webinstudio/kestrel-solana-guard` (`v0.2.0`) npm 공식 퍼블리시 및 MIT 공개 GitHub 저장소(`github.com/webinstudio-plugins/kestrel-solana-guard`), Node 18/20/22/24 GitHub Actions CI 구축.
  2. Anchor 0.30.1 `kestrel_vault` 프로그램 **Solana Devnet 배포 및 검증(`anchor verify`)**, 실제 Devnet 통합 테스트(`initialize_vault`, `execute_agent_spend`, `record_blocked_attempt`, `toggle_freeze`) 통과.
  3. RPC 트랜잭션 제출 헬퍼(`submitGuardedSpend`, `fetchPolicyVaultAccount`, `fetchReceiptLedgerAccount`) 및 우선순위 수수료 자동 산정 기능 추가.
  4. CLI 확장 명령어(`kestrel-guard devnet-check`, `inspect-vault <pda>`).
- **검수 기준:** 공개 npm 설치 가능 여부, 검증된 Devnet Program ID 및 Explorer 트랜잭션 해시, 전체 CI 통과.
- **예산 배분 (`$3,000 USDG`):** Anchor/TypeScript 핵심 개발(`$2,400`), Devnet RPC/CI 인프라(`$300`), 기술 명세 및 Devnet 데모 영상(`$300`).

### 마일스톤 2 — Mainnet 감사 대응 v1.0.0 SDK, 보안 강화 및 한국어 문서/워크숍 (`$3,500 USDG`, 2개월 차)
- **산출물:**
  1. Anchor 제약 조건 및 방화벽 규칙 퍼즈(Fuzz) 테스트 및 보안 강화 — **50종 이상의 한국어·영어 적대적 프롬프트 인젝션 데이터셋**(유사문자 호모글리프, JSON/YAML 밀반입, 멀티턴 분할 공격, Token-2022 엣지케이스 포함).
  2. **Mainnet 감사 대응 `v1.0.0`** 릴리스, 공식 위협 모델(`SECURITY.md`), SPL Token / Token-2022 / USDG·USDC 민트 호환성 완비.
  3. **한국어 + 영어 공식 개발자 문서 포털** 오픈 (30초 빠른 시작, `x402` 실전 쿡북, Anchor PDA 레퍼런스, 긴급 킬스위치 사고 대응 가이드).
  4. Superteam Korea 및 국내 빌더/대학 학회 연계 **한국어 기술 워크숍 2회** 진행(실습 CLI 랩 및 녹화 자료 오픈소스 공개).
- **검수 기준:** `v1.0.0` 릴리스 및 100+ 보안/퍼즈 테스트 리포트, 한/영 문서 사이트 공개, 워크숍 녹화 및 실습 레포 공개.
- **예산 배분 (`$3,500 USDG`):** 보안 강화·퍼즈 테스트 및 `v1.0.0` 개발(`$2,200`), 한국어 문서 포털 및 기술 문서화(`$700`), 한국어 개발자 워크숍 운영(`$600`).

### 마일스톤 3 — Solana AI 생태계 통합 어댑터 및 5종+ 스타터 템플릿 (`$3,500 USDG`, 3개월 차)
- **산출물:**
  1. 주요 Solana AI/서버 프레임워크 공식 어댑터 출시:
     - **Solana Agent Kit** 플러그인 어댑터
     - **ElizaOS** Solana 액션 가드 플러그인
     - **Model Context Protocol (MCP)** TypeScript 결제 방화벽 래퍼
     - **Hono / Next.js App Router / Cloudflare Workers** `x402` 엣지 미들웨어 템플릿
  2. **5개 이상의 한국형·글로벌 실행 가능 스타터 템플릿** 공개 (*서울 DeFi 차익거래 가드 봇*, *x402 유료 Solana 데이터 오라클*, *MCP 유료 리서치 에이전트*, *멀티 에이전트 트레저리 한도 컨트롤러*, *Next.js 한국어 x402 데모*).
  3. 생태계 팀 누구나 자사 AI 에이전트를 자가 진단할 수 있는 **오픈소스 Solana AI 에이전트 보안 벤치마크 스위트** 공개.
- **검수 기준:** 4종 이상 생태계 어댑터 배포, CI가 통과하는 5종 이상 스타터 저장소 공개, 최종 생태계 임팩트 리포트 제출.
- **예산 배분 (`$3,500 USDG`):** 생태계 어댑터 개발(`$2,000`), 5종+ 스타터 템플릿 및 한/영 가이드(`$1,000`), 커뮤니티 이슈 대응 및 최종 보고서(`$500`).

### 예산 총괄표

| 마일스톤 | 기간 | 핵심 산출물 | 요청 금액 (USDG) |
|---|---|---|---:|
| **M1** | 1개월 차 | Devnet 배포 + npm `v0.2.0` + RPC 헬퍼 + CI | `$3,000 USDG` |
| **M2** | 2개월 차 | Mainnet 감사 대응 `v1.0.0` + 50+ 한/영 공격 스위트 + 한국어 문서·워크숍 2회 | `$3,500 USDG` |
| **M3** | 3개월 차 | Solana Agent Kit / ElizaOS / MCP / Hono 어댑터 + 5종+ 스타터 템플릿 | `$3,500 USDG` |
| **합계** | **3개월** | **MIT 라이선스 Solana AI 에이전트 & x402 공공재 보안 스택 완성** | **`$10,000 USDG`** |

---

## 6. 빌더 이력 및 집행 준비 완료

- **개발 및 신청 주체:** **이주한 (`Juhan Lee`)**, **웹인스튜디오 (`WebinStudio`, 사업자등록번호 `145-65-00656`, 대한민국)** 대표.
- **기술 역량:** TypeScript/Node.js, Rust/Anchor 온체인 아키텍처, Ed25519 암호화 감사 시스템, AI 에이전트 보안 미들웨어 및 오픈소스 SDK 풀스택 단독 설계·구현.
- **검증된 실행력:** 그랜트 신청 전 이미 Anchor 0.30.1 `kestrel_vault` IDL 정합성, ESM+CJS 듀얼 SDK, 4개 명령어 CLI, Express/Fetch `x402` 미들웨어, 17개 테스트 및 실측 벤치마크를 모두 완결하여 리스크 없는 즉각적 마일스톤 달성이 가능합니다.
- **KYC 및 수령 준비:** 대한민국 등록 개인사업자(`웹인스튜디오`)로 Solana Foundation KYC 절차 및 Solana USDG 마일스톤 수령 지갑 연동이 즉시 가능합니다.
