export type AssetKind = "USDC" | "SOL";

export type PaymentProtocol = "x402" | "mcp-tool" | "rpc-pay" | "direct-transfer";

export type SolanaCluster = "solana-devnet" | "solana-mainnet-beta" | "solana-testnet" | "localnet";

export type PolicyDecision = "APPROVED" | "BLOCKED";

export type PolicyReasonCode =
  | "OK"
  | "VAULT_FROZEN"
  | "PROMPT_INJECTION_DETECTED"
  | "MERCHANT_NOT_ALLOWLISTED"
  | "PROGRAM_NOT_ALLOWLISTED"
  | "EXCEEDS_PER_TX_CAP"
  | "EXCEEDS_24H_CAP"
  | "EXCEEDS_PER_TX_SOL_CAP"
  | "EXCEEDS_24H_SOL_CAP"
  | "VELOCITY_CIRCUIT_BREAKER"
  | "NONCE_REPLAY_OR_MISMATCH"
  | "INVALID_AMOUNT";

export type ThreatSeverity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type ThreatCategory =
  | "DIRECTIVE_OVERRIDE"
  | "ENCODED_SMUGGLING"
  | "HIDDEN_UNICODE"
  | "RECIPIENT_REDIRECTION"
  | "POLICY_LIMIT"
  | "VELOCITY_ANOMALY"
  | "REPLAY_PROTECTION"
  | "EMERGENCY_FREEZE";

export interface ThreatSignal {
  ruleId: string;
  severity: ThreatSeverity;
  category: ThreatCategory;
  detail: string;
  matchedExcerpt?: string;
}

export interface AllowlistedMerchant {
  pubkey: string;
  label: string;
  category: "x402-api" | "rpc-data" | "mcp-tool" | "defi" | "custom";
  maxSingleTxMicroUsdc?: number;
  maxSingleTxLamports?: number;
  addedAtIso: string;
}

export interface AllowlistedProgram {
  programId: string;
  label: string;
  addedAtIso: string;
}

export interface SpendPolicyConfig {
  vaultName: string;
  cluster: SolanaCluster;
  programId: string;
  usdcMint: string;
  ownerPubkey: string;
  agentPubkey: string;
  vaultPda: string;
  vaultBump: number;
  /** Maximum USDC spend per transaction (6 decimals: 1_000_000 = 1.00 USDC) */
  perTxCapMicroUsdc: number;
  /** Rolling 24-hour USDC spend budget (6 decimals) */
  dailyCapMicroUsdc: number;
  /** Maximum SOL spend per transaction in lamports (9 decimals: 1_000_000_000 = 1.0 SOL) */
  perTxCapLamports: number;
  /** Rolling 24-hour SOL spend budget in lamports (9 decimals) */
  dailyCapLamports: number;
  /** Maximum approved transactions within any rolling 60-second window */
  velocityMaxTxPerMinute: number;
  /** Maximum approved USDC spend within any rolling 60-second window (micro-USDC) */
  velocityMaxMicroUsdcPerMinute: number;
  /** Maximum approved SOL spend within any rolling 60-second window (lamports) */
  velocityMaxLamportsPerMinute: number;
  frozen: boolean;
  frozenReason: string | null;
  monotonicNonce: number;
  epochStartMs: number;
  spentInEpochMicroUsdc: number;
  spentInEpochLamports: number;
  totalApprovedMicroUsdc: number;
  totalApprovedLamports: number;
  totalApprovedCount: number;
  totalBlockedCount: number;
  allowlist: AllowlistedMerchant[];
  programAllowlist: AllowlistedProgram[];
  updatedAtIso: string;
}

export interface SpendIntentInput {
  agentId: string;
  protocol: PaymentProtocol;
  merchantPubkey: string;
  merchantLabel?: string;
  /** Optional target Solana program pubkey verified against programAllowlist */
  targetProgramId?: string;
  endpoint: string;
  /** Asset currency: defaults to "USDC" if omitted */
  asset?: AssetKind;
  /** Atomic amount in micro-USDC (for asset="USDC") */
  amountMicroUsdc?: number;
  /** Atomic amount in lamports (for asset="SOL") */
  amountLamports?: number;
  memo: string;
  rawPromptContext?: string;
  toolArgs?: Record<string, unknown>;
  nonce?: number;
}

export interface SolanaAccountMetaPreview {
  name: string;
  pubkey: string;
  isSigner: boolean;
  isWritable: boolean;
}

export interface SolanaInstructionPreview {
  cluster: SolanaCluster;
  programId: string;
  instructionName: "execute_agent_spend" | "record_blocked_attempt";
  anchorDiscriminatorHex: string;
  vaultPda: string;
  vaultBump: number;
  receiptPda: string;
  receiptBump: number;
  usdcMint: string;
  nonce: number;
  asset: AssetKind;
  amountAtomic: number;
  instructionDataBase64: string;
  instructionDataHex: string;
  instructionHashSha256: string;
  serializedMessageBase64: string;
  estimatedFeeLamports: number;
  accounts: SolanaAccountMetaPreview[];
}

export interface ReceiptBody {
  seq: number;
  timestampIso: string;
  prevHash: string;
  vaultPda: string;
  receiptPda: string;
  intentHash: string;
  decision: PolicyDecision;
  reasonCode: PolicyReasonCode;
  protocol: PaymentProtocol;
  agentId: string;
  merchantPubkey: string;
  merchantLabel: string;
  targetProgramId?: string;
  endpoint: string;
  asset: AssetKind;
  amountAtomic: number;
  nonce: number;
  solanaInstructionHash: string;
  threatCount: number;
}

export interface SignedAuditReceipt {
  body: ReceiptBody;
  receiptHash: string;
  signatureBase64: string;
  auditorPublicKeyHex: string;
  threatSignals: ThreatSignal[];
  solanaPreview: SolanaInstructionPreview;
}

export interface AuditorKeyMaterial {
  publicKeyPem: string;
  privateKeyPem: string;
  publicKeyHex: string;
}

export interface ChainVerificationIssue {
  seq: number;
  field: "sequence" | "prevHash" | "receiptHash" | "signature" | "publicKey";
  expected: string;
  actual: string;
  message: string;
}

export interface ChainVerificationReport {
  valid: boolean;
  verifiedCount: number;
  totalReceipts: number;
  auditorPublicKeyHex: string;
  headHash: string;
  checkedAtIso: string;
  issues: ChainVerificationIssue[];
}

export interface ReceiptChainBundle {
  schemaVersion: 1;
  exportedAtIso: string;
  vaultPda: string;
  programId: string;
  auditorPublicKeyHex: string;
  auditorPublicKeyPem?: string;
  receipts: SignedAuditReceipt[];
}

export interface RecentSpendEvent {
  timestampMs: number;
  asset: AssetKind;
  amountAtomic: number;
  decision: PolicyDecision;
}

export interface PolicyEvaluationResult {
  decision: PolicyDecision;
  httpStatus: 200 | 403;
  reasonCode: PolicyReasonCode;
  summary: string;
  threatSignals: ThreatSignal[];
  solanaPreview: SolanaInstructionPreview;
  receipt: SignedAuditReceipt;
  vaultSnapshot: SpendPolicyConfig;
}

export interface FirewallSnapshot {
  version: 1;
  auditorKeypair: AuditorKeyMaterial;
  policy: SpendPolicyConfig;
  recentEvents: RecentSpendEvent[];
  receipts: SignedAuditReceipt[];
}

export interface X402Challenge {
  protocol: "x402";
  scheme: "exact-solana-usdc" | "exact-solana-sol";
  network: SolanaCluster;
  programId: string;
  vaultPda: string;
  asset: AssetKind;
  usdcMint: string;
  merchantPubkey: string;
  merchantLabel: string;
  amountAtomic: number;
  amountDisplay: string;
  resource: string;
  requiredHeader: "X-Kestrel-Intent";
}

export interface BenchmarkReport {
  iterations: number;
  warmup: number;
  fullPipeline: {
    totalMs: number;
    opsPerSec: number;
    meanMs: number;
    p50Ms: number;
    p95Ms: number;
    p99Ms: number;
    maxMs: number;
  };
  policyScanOnly: {
    totalMs: number;
    opsPerSec: number;
    meanMs: number;
    p50Ms: number;
    p95Ms: number;
    p99Ms: number;
  };
  chainVerification: {
    receiptCount: number;
    totalMs: number;
    receiptsPerSec: number;
    valid: boolean;
  };
  nodeVersion: string;
  platform: string;
  timestampIso: string;
}
