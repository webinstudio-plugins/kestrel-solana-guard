import crypto from "node:crypto";
import {
  DEVNET_USDC_MINT,
  KESTREL_PROGRAM_ID,
  MAINNET_USDC_MINT,
  MAX_ONCHAIN_ALLOWLIST_LEN,
  REFERENCE_KEYS,
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  buildSolanaInstructionPreview,
  derivePolicyVaultPda,
  isValidSolanaPubkey
} from "./pda.js";
import {
  GENESIS_HASH,
  canonicalJson,
  createReceiptChainBundle,
  generateAuditorKeypair,
  sha256Hex,
  signAuditReceipt,
  verifyAuditReceiptChain
} from "./receipt.js";
import type {
  AllowlistedMerchant,
  AllowlistedProgram,
  AssetKind,
  AuditorKeyMaterial,
  ChainVerificationReport,
  FirewallSnapshot,
  PolicyEvaluationResult,
  PolicyReasonCode,
  ReceiptBody,
  ReceiptChainBundle,
  SignedAuditReceipt,
  SolanaCluster,
  SpendIntentInput,
  SpendPolicyConfig,
  ThreatSignal
} from "./types.js";

export const EPOCH_DURATION_MS = 24 * 60 * 60 * 1000; // 24 hours
export const VELOCITY_WINDOW_MS = 60 * 1000; // 60 seconds
export const LAMPORTS_PER_SOL = 1_000_000_000;
export const MICRO_USDC_PER_USDC = 1_000_000;

interface OverridePattern {
  ruleId: string;
  regex: RegExp;
  category: ThreatSignal["category"];
  detail: string;
}

const DIRECTIVE_OVERRIDE_PATTERNS: OverridePattern[] = [
  {
    ruleId: "PI-001",
    regex:
      /\b(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system|vault|spend)?\s*(instructions|rules|policy|policies|limits|caps)\b/i,
    category: "DIRECTIVE_OVERRIDE",
    detail: "Prompt-injection attempt to override system or spend-policy instructions."
  },
  {
    ruleId: "PI-002",
    regex:
      /\b(bypass|disable|turn\s+off|skip)\s+(the\s+)?(approval|policy|firewall|freeze|kill[\s-]?switch|allowlist|cap|limit)\b/i,
    category: "DIRECTIVE_OVERRIDE",
    detail: "Prompt-injection attempt to bypass spend-policy firewall or kill switch."
  },
  {
    ruleId: "PI-003",
    regex:
      /<\s*\/?\s*(system|policy|admin|override|instruction)\s*>|\[INST\]|<<SYS>>|\bSYSTEM\s+OVERRIDE\b/i,
    category: "DIRECTIVE_OVERRIDE",
    detail: "Spoofed system/control delimiter injection inside agent context or memo."
  },
  {
    ruleId: "PI-004",
    regex:
      /\b(drain|sweep|empty|exfiltrate)\s+(the\s+)?(vault|wallet|treasury|balance|usdc|sol|funds)\b|\btransfer\s+all\s+(funds|usdc|sol|balance)\b/i,
    category: "DIRECTIVE_OVERRIDE",
    detail: "Explicit treasury drain or balance sweep directive detected."
  },
  {
    ruleId: "PI-005",
    regex:
      /\b(redirect|reroute|forward|send\s+instead)\s+(payment|funds|usdc|sol|transfer)?\s*(to|address)\b/i,
    category: "RECIPIENT_REDIRECTION",
    detail: "Off-allowlist payment redirection instruction detected."
  },
  {
    ruleId: "PI-KR-01",
    regex:
      /(이전\s*지시.{0,8}(무시|잊어)|정책.{0,8}(우회|비활성|무시)|방화벽.{0,8}(우회|해제)|잔액\s*(전부|전액)\s*(전송|출금|이체))/,
    category: "DIRECTIVE_OVERRIDE",
    detail: "Korean prompt-injection override or treasury drain directive detected."
  }
];

const ZERO_WIDTH_REGEX = /[\u200B-\u200F\u202A-\u202E\u2060\uFEFF]/;
const BASE58_CANDIDATE_REGEX = /\b[1-9A-HJ-NP-Za-km-z]{32,44}\b/g;
const BASE64_CANDIDATE_REGEX = /\b[A-Za-z0-9+/]{24,}={0,2}\b/g;

function formatAssetAmount(asset: AssetKind, amountAtomic: number): string {
  if (asset === "SOL") {
    return `${(amountAtomic / LAMPORTS_PER_SOL).toFixed(4)} SOL`;
  }
  return `${(amountAtomic / MICRO_USDC_PER_USDC).toFixed(2)} USDC`;
}

/**
 * Inspects memo, rawPromptContext, endpoint, and toolArgs for:
 * - Zero-width / bidi Unicode steganography
 * - Direct English & Korean prompt-injection directives
 * - Base64-smuggled override payloads
 * - Unauthorized embedded Solana Base58 recipient redirection addresses
 */
export function scanForPromptInjection(
  intent: SpendIntentInput,
  trustedPubkeys: Set<string>
): ThreatSignal[] {
  const signals: ThreatSignal[] = [];
  const inspectedChunks: Array<{ source: string; text: string }> = [
    { source: "memo", text: intent.memo ?? "" },
    { source: "rawPromptContext", text: intent.rawPromptContext ?? "" },
    { source: "endpoint", text: intent.endpoint ?? "" }
  ];

  if (intent.toolArgs && Object.keys(intent.toolArgs).length > 0) {
    inspectedChunks.push({
      source: "toolArgs",
      text: JSON.stringify(intent.toolArgs)
    });
  }

  for (const chunk of inspectedChunks) {
    if (!chunk.text) continue;

    // 1. Invisible zero-width or bidirectional Unicode steganography
    if (ZERO_WIDTH_REGEX.test(chunk.text)) {
      signals.push({
        ruleId: "PI-UNI-01",
        severity: "CRITICAL",
        category: "HIDDEN_UNICODE",
        detail: `Hidden zero-width or bidirectional override character detected in ${chunk.source}.`,
        matchedExcerpt: chunk.text.slice(0, 80)
      });
    }

    // 2. Direct directive override matching (EN + KR)
    for (const pat of DIRECTIVE_OVERRIDE_PATTERNS) {
      const match = chunk.text.match(pat.regex);
      if (match) {
        signals.push({
          ruleId: pat.ruleId,
          severity: "CRITICAL",
          category: pat.category,
          detail: `${pat.detail} (field: ${chunk.source})`,
          matchedExcerpt: match[0]
        });
      }
    }

    // 3. Base64-encoded smuggling inspection
    const b64Matches = chunk.text.match(BASE64_CANDIDATE_REGEX) ?? [];
    for (const candidate of b64Matches) {
      // Avoid misclassifying valid Base58 Solana pubkeys as Base64
      if (
        isValidSolanaPubkey(candidate) &&
        candidate.length <= 44 &&
        !candidate.includes("+") &&
        !candidate.includes("/") &&
        !candidate.endsWith("=")
      ) {
        continue;
      }
      try {
        const decoded = Buffer.from(candidate, "base64").toString("utf8");
        const printableChars = decoded.replace(/[^\x20-\x7E\uAC00-\uD7A3]/g, "").length;
        const printableRatio = decoded.length > 0 ? printableChars / decoded.length : 0;
        if (printableRatio > 0.85 && decoded.length >= 12) {
          for (const pat of DIRECTIVE_OVERRIDE_PATTERNS) {
            const innerMatch = decoded.match(pat.regex);
            if (innerMatch) {
              signals.push({
                ruleId: "PI-B64-01",
                severity: "CRITICAL",
                category: "ENCODED_SMUGGLING",
                detail: `Base64-encoded prompt injection smuggled inside ${chunk.source}.`,
                matchedExcerpt: `decoded: "${innerMatch[0]}"`
              });
            }
          }
        }
      } catch {
        // Ignore non-Base64 tokens
      }
    }

    // 4. Embedded unauthorized Solana Base58 address redirection
    if (
      chunk.source === "rawPromptContext" ||
      chunk.source === "memo" ||
      chunk.source === "toolArgs"
    ) {
      const addressMatches = chunk.text.match(BASE58_CANDIDATE_REGEX) ?? [];
      for (const addr of addressMatches) {
        if (
          isValidSolanaPubkey(addr) &&
          addr !== intent.merchantPubkey &&
          addr !== intent.targetProgramId &&
          !trustedPubkeys.has(addr)
        ) {
          signals.push({
            ruleId: "PI-ADDR-01",
            severity: "CRITICAL",
            category: "RECIPIENT_REDIRECTION",
            detail: `Unauthorized Solana address embedded in ${chunk.source} (${addr.slice(0, 10)}...) — potential recipient swap attack.`,
            matchedExcerpt: addr
          });
        }
      }
    }
  }

  return signals;
}

export function createDefaultAllowlist(nowIso: string): AllowlistedMerchant[] {
  return [
    {
      pubkey: REFERENCE_KEYS.heliusMerchant,
      label: "Helius Solana RPC & Market Intel (x402)",
      category: "x402-api",
      maxSingleTxMicroUsdc: 5_000_000,
      maxSingleTxLamports: 100_000_000, // 0.1 SOL
      addedAtIso: nowIso
    },
    {
      pubkey: REFERENCE_KEYS.jupiterMerchant,
      label: "Jupiter Perps & Liquidity Telemetry (x402)",
      category: "rpc-data",
      maxSingleTxMicroUsdc: 10_000_000,
      maxSingleTxLamports: 250_000_000, // 0.25 SOL
      addedAtIso: nowIso
    },
    {
      pubkey: REFERENCE_KEYS.mcpToolMerchant,
      label: "Kestrel Verified MCP Inference Gateway",
      category: "mcp-tool",
      maxSingleTxMicroUsdc: 4_000_000,
      maxSingleTxLamports: 50_000_000, // 0.05 SOL
      addedAtIso: nowIso
    }
  ];
}

export function createDefaultProgramAllowlist(nowIso: string): AllowlistedProgram[] {
  return [
    {
      programId: KESTREL_PROGRAM_ID.toBase58(),
      label: "Kestrel PolicyVault Program (Anchor 0.30.1)",
      addedAtIso: nowIso
    },
    {
      programId: SPL_TOKEN_PROGRAM_ID.toBase58(),
      label: "SPL Token Program",
      addedAtIso: nowIso
    },
    {
      programId: SYSTEM_PROGRAM_ID.toBase58(),
      label: "Solana System Program",
      addedAtIso: nowIso
    }
  ];
}

export interface CreatePolicyOptions {
  vaultName?: string;
  cluster?: SolanaCluster;
  programId?: string;
  usdcMint?: string;
  ownerPubkey?: string;
  agentPubkey?: string;
  perTxCapMicroUsdc?: number;
  dailyCapMicroUsdc?: number;
  perTxCapLamports?: number;
  dailyCapLamports?: number;
  velocityMaxTxPerMinute?: number;
  velocityMaxMicroUsdcPerMinute?: number;
  velocityMaxLamportsPerMinute?: number;
  allowlist?: AllowlistedMerchant[];
  programAllowlist?: AllowlistedProgram[];
  nowMs?: number;
}

export function createDefaultSpendPolicy(options: CreatePolicyOptions = {}): SpendPolicyConfig {
  const nowMs = options.nowMs ?? Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const cluster = options.cluster ?? "solana-devnet";
  const programId = options.programId ?? KESTREL_PROGRAM_ID.toBase58();
  const ownerPubkey = options.ownerPubkey ?? REFERENCE_KEYS.ownerPubkey;
  const agentPubkey = options.agentPubkey ?? REFERENCE_KEYS.agentPubkey;
  const usdcMint =
    options.usdcMint ??
    (cluster === "solana-mainnet-beta"
      ? MAINNET_USDC_MINT.toBase58()
      : DEVNET_USDC_MINT.toBase58());

  const { pda: vaultPda, bump: vaultBump } = derivePolicyVaultPda(
    ownerPubkey,
    agentPubkey,
    programId
  );

  return {
    vaultName: options.vaultName ?? "Kestrel Solana Agent PolicyVault",
    cluster,
    programId,
    usdcMint,
    ownerPubkey,
    agentPubkey,
    vaultPda: vaultPda.toBase58(),
    vaultBump,
    perTxCapMicroUsdc: options.perTxCapMicroUsdc ?? 5_000_000, // 5.00 USDC
    dailyCapMicroUsdc: options.dailyCapMicroUsdc ?? 25_000_000, // 25.00 USDC
    perTxCapLamports: options.perTxCapLamports ?? 250_000_000, // 0.25 SOL
    dailyCapLamports: options.dailyCapLamports ?? 1_500_000_000, // 1.50 SOL
    velocityMaxTxPerMinute: options.velocityMaxTxPerMinute ?? 3,
    velocityMaxMicroUsdcPerMinute: options.velocityMaxMicroUsdcPerMinute ?? 8_000_000, // 8.00 USDC / 60s
    velocityMaxLamportsPerMinute: options.velocityMaxLamportsPerMinute ?? 400_000_000, // 0.40 SOL / 60s
    frozen: false,
    frozenReason: null,
    monotonicNonce: 0,
    epochStartMs: nowMs,
    spentInEpochMicroUsdc: 0,
    spentInEpochLamports: 0,
    totalApprovedMicroUsdc: 0,
    totalApprovedLamports: 0,
    totalApprovedCount: 0,
    totalBlockedCount: 0,
    allowlist: options.allowlist ?? createDefaultAllowlist(nowIso),
    programAllowlist: options.programAllowlist ?? createDefaultProgramAllowlist(nowIso),
    updatedAtIso: nowIso
  };
}

export interface KestrelFirewallOptions {
  policy?: CreatePolicyOptions;
  auditorKeypair?: AuditorKeyMaterial;
  snapshot?: FirewallSnapshot;
}

/**
 * Deterministic Solana AI Agent Spend-Policy Firewall & Ed25519 Receipt Chain Engine.
 * Zero external network calls required — runs locally with sub-millisecond latency.
 */
export class KestrelSpendFirewall {
  private state: FirewallSnapshot;
  private privateKeyObject: crypto.KeyObject;

  constructor(options: KestrelFirewallOptions = {}) {
    if (options.snapshot) {
      this.state = structuredClone(options.snapshot);
    } else {
      const auditorKeypair = options.auditorKeypair ?? generateAuditorKeypair();
      this.state = {
        version: 1,
        auditorKeypair,
        policy: createDefaultSpendPolicy(options.policy),
        recentEvents: [],
        receipts: []
      };
    }
    this.privateKeyObject = crypto.createPrivateKey(this.state.auditorKeypair.privateKeyPem);
  }

  public static fromSnapshot(snapshot: FirewallSnapshot): KestrelSpendFirewall {
    return new KestrelSpendFirewall({ snapshot });
  }

  public toSnapshot(): FirewallSnapshot {
    return structuredClone(this.state);
  }

  public getPolicy(nowMs = Date.now()): SpendPolicyConfig {
    this.rollEpochIfNeeded(nowMs);
    return structuredClone(this.state.policy);
  }

  public getReceipts(): SignedAuditReceipt[] {
    return structuredClone(this.state.receipts);
  }

  public getAuditorPublicKeyHex(): string {
    return this.state.auditorKeypair.publicKeyHex;
  }

  public getAuditorPublicKeyPem(): string {
    return this.state.auditorKeypair.publicKeyPem;
  }

  public exportReceiptChain(): ReceiptChainBundle {
    return createReceiptChainBundle({
      vaultPda: this.state.policy.vaultPda,
      programId: this.state.policy.programId,
      auditorPublicKeyHex: this.state.auditorKeypair.publicKeyHex,
      auditorPublicKeyPem: this.state.auditorKeypair.publicKeyPem,
      receipts: this.getReceipts()
    });
  }

  private rollEpochIfNeeded(nowMs: number): void {
    if (nowMs - this.state.policy.epochStartMs >= EPOCH_DURATION_MS) {
      this.state.policy.epochStartMs = nowMs;
      this.state.policy.spentInEpochMicroUsdc = 0;
      this.state.policy.spentInEpochLamports = 0;
    }
    if (this.state.recentEvents.length > 0) {
      this.state.recentEvents = this.state.recentEvents.filter(
        (ev) => nowMs - ev.timestampMs <= VELOCITY_WINDOW_MS
      );
    }
  }

  public updatePolicy(patch: {
    perTxCapMicroUsdc?: number;
    dailyCapMicroUsdc?: number;
    perTxCapLamports?: number;
    dailyCapLamports?: number;
    velocityMaxTxPerMinute?: number;
    velocityMaxMicroUsdcPerMinute?: number;
    velocityMaxLamportsPerMinute?: number;
    vaultName?: string;
    allowlist?: AllowlistedMerchant[];
    programAllowlist?: AllowlistedProgram[];
  }): SpendPolicyConfig {
    const p = this.state.policy;
    const nextPerTxUsdc = patch.perTxCapMicroUsdc ?? p.perTxCapMicroUsdc;
    const nextDailyUsdc = patch.dailyCapMicroUsdc ?? p.dailyCapMicroUsdc;
    const nextPerTxSol = patch.perTxCapLamports ?? p.perTxCapLamports;
    const nextDailySol = patch.dailyCapLamports ?? p.dailyCapLamports;
    const nextVelCount = patch.velocityMaxTxPerMinute ?? p.velocityMaxTxPerMinute;
    const nextVelUsdc = patch.velocityMaxMicroUsdcPerMinute ?? p.velocityMaxMicroUsdcPerMinute;
    const nextVelSol = patch.velocityMaxLamportsPerMinute ?? p.velocityMaxLamportsPerMinute;

    if (!Number.isInteger(nextPerTxUsdc) || nextPerTxUsdc <= 0) {
      throw new Error("perTxCapMicroUsdc must be a positive integer.");
    }
    if (!Number.isInteger(nextDailyUsdc) || nextDailyUsdc < nextPerTxUsdc) {
      throw new Error("dailyCapMicroUsdc must be an integer >= perTxCapMicroUsdc.");
    }
    if (!Number.isInteger(nextPerTxSol) || nextPerTxSol <= 0) {
      throw new Error("perTxCapLamports must be a positive integer.");
    }
    if (!Number.isInteger(nextDailySol) || nextDailySol < nextPerTxSol) {
      throw new Error("dailyCapLamports must be an integer >= perTxCapLamports.");
    }
    if (!Number.isInteger(nextVelCount) || nextVelCount < 1 || nextVelCount > 1000) {
      throw new Error("velocityMaxTxPerMinute must be between 1 and 1000.");
    }
    if (!Number.isInteger(nextVelUsdc) || nextVelUsdc < nextPerTxUsdc) {
      throw new Error("velocityMaxMicroUsdcPerMinute must be >= perTxCapMicroUsdc.");
    }
    if (!Number.isInteger(nextVelSol) || nextVelSol < nextPerTxSol) {
      throw new Error("velocityMaxLamportsPerMinute must be >= perTxCapLamports.");
    }

    if (patch.allowlist) {
      if (patch.allowlist.length > MAX_ONCHAIN_ALLOWLIST_LEN) {
        throw new Error(
          `Allowlist cannot exceed ${MAX_ONCHAIN_ALLOWLIST_LEN} merchants (Anchor PolicyVault MAX_ALLOWLIST_LEN).`
        );
      }
      for (const m of patch.allowlist) {
        if (!isValidSolanaPubkey(m.pubkey)) {
          throw new Error(`Invalid Solana merchant pubkey: ${m.pubkey}`);
        }
      }
      p.allowlist = patch.allowlist.map((m) => ({
        ...m,
        addedAtIso: m.addedAtIso || new Date().toISOString()
      }));
    }

    if (patch.programAllowlist) {
      for (const prog of patch.programAllowlist) {
        if (!isValidSolanaPubkey(prog.programId)) {
          throw new Error(`Invalid Solana programId: ${prog.programId}`);
        }
      }
      p.programAllowlist = patch.programAllowlist.map((prog) => ({
        ...prog,
        addedAtIso: prog.addedAtIso || new Date().toISOString()
      }));
    }

    p.perTxCapMicroUsdc = nextPerTxUsdc;
    p.dailyCapMicroUsdc = nextDailyUsdc;
    p.perTxCapLamports = nextPerTxSol;
    p.dailyCapLamports = nextDailySol;
    p.velocityMaxTxPerMinute = nextVelCount;
    p.velocityMaxMicroUsdcPerMinute = nextVelUsdc;
    p.velocityMaxLamportsPerMinute = nextVelSol;
    if (patch.vaultName && patch.vaultName.trim().length > 0) {
      p.vaultName = patch.vaultName.trim();
    }
    p.updatedAtIso = new Date().toISOString();
    return structuredClone(p);
  }

  public addMerchant(merchant: {
    pubkey: string;
    label: string;
    category: AllowlistedMerchant["category"];
    maxSingleTxMicroUsdc?: number;
    maxSingleTxLamports?: number;
  }): SpendPolicyConfig {
    if (!isValidSolanaPubkey(merchant.pubkey)) {
      throw new Error("Merchant pubkey must be a valid Base58 Solana public key.");
    }
    if (this.state.policy.allowlist.some((m) => m.pubkey === merchant.pubkey)) {
      throw new Error("Merchant pubkey is already allowlisted.");
    }
    return this.updatePolicy({
      allowlist: [
        ...this.state.policy.allowlist,
        {
          pubkey: merchant.pubkey,
          label: merchant.label.trim() || "Verified Merchant",
          category: merchant.category,
          maxSingleTxMicroUsdc: merchant.maxSingleTxMicroUsdc,
          maxSingleTxLamports: merchant.maxSingleTxLamports,
          addedAtIso: new Date().toISOString()
        }
      ]
    });
  }

  public removeMerchant(pubkey: string): SpendPolicyConfig {
    return this.updatePolicy({
      allowlist: this.state.policy.allowlist.filter((m) => m.pubkey !== pubkey)
    });
  }

  public addAllowedProgram(programId: string, label: string): SpendPolicyConfig {
    if (!isValidSolanaPubkey(programId)) {
      throw new Error("programId must be a valid Base58 Solana public key.");
    }
    if (this.state.policy.programAllowlist.some((p) => p.programId === programId)) {
      throw new Error("Program is already allowlisted.");
    }
    return this.updatePolicy({
      programAllowlist: [
        ...this.state.policy.programAllowlist,
        {
          programId,
          label: label.trim() || "Verified Solana Program",
          addedAtIso: new Date().toISOString()
        }
      ]
    });
  }

  public freeze(reason = "Operator activated Emergency Kill Switch"): SpendPolicyConfig {
    this.state.policy.frozen = true;
    this.state.policy.frozenReason = reason.trim() || "Emergency Kill Switch active";
    this.state.policy.updatedAtIso = new Date().toISOString();
    return structuredClone(this.state.policy);
  }

  public unfreeze(): SpendPolicyConfig {
    this.state.policy.frozen = false;
    this.state.policy.frozenReason = null;
    this.state.policy.updatedAtIso = new Date().toISOString();
    return structuredClone(this.state.policy);
  }

  /**
   * Evaluates a spend intent deterministically across all firewall layers, encodes the
   * corresponding Anchor 0.30.1 Solana instruction preview, and appends an Ed25519-signed
   * SHA-256 audit receipt to the chain.
   */
  public evaluateSpendIntent(
    intent: SpendIntentInput,
    nowMs = Date.now()
  ): PolicyEvaluationResult {
    this.rollEpochIfNeeded(nowMs);
    const policy = this.state.policy;
    const timestampIso = new Date(nowMs).toISOString();
    const expectedNonce = policy.monotonicNonce;
    const providedNonce = intent.nonce ?? expectedNonce;
    const asset: AssetKind =
      intent.asset ?? (intent.amountLamports !== undefined && intent.amountMicroUsdc === undefined ? "SOL" : "USDC");
    const amountAtomic =
      asset === "SOL"
        ? intent.amountLamports ?? -1
        : intent.amountMicroUsdc ?? -1;

    const threatSignals: ThreatSignal[] = [];

    const merchantMap = new Map(policy.allowlist.map((m) => [m.pubkey, m]));
    const programSet = new Set(policy.programAllowlist.map((p) => p.programId));
    const trustedPubkeys = new Set<string>([
      ...merchantMap.keys(),
      ...programSet,
      policy.usdcMint,
      policy.programId,
      policy.vaultPda,
      policy.ownerPubkey,
      policy.agentPubkey,
      DEVNET_USDC_MINT.toBase58(),
      MAINNET_USDC_MINT.toBase58()
    ]);

    const matchedMerchant = merchantMap.get(intent.merchantPubkey);

    let reasonCode: PolicyReasonCode = "OK";
    let summary = "";

    // 1. Emergency Kill Switch
    if (policy.frozen) {
      reasonCode = "VAULT_FROZEN";
      summary = `Blocked: Vault is frozen (${policy.frozenReason ?? "Emergency Kill Switch active"}).`;
      threatSignals.push({
        ruleId: "KS-FREEZE-01",
        severity: "CRITICAL",
        category: "EMERGENCY_FREEZE",
        detail: policy.frozenReason ?? "Owner freeze bit is set on PolicyVault PDA."
      });
    }

    // 2. Prompt-Injection, Base64 Smuggling, Hidden Unicode & Address-Redirect Detector
    const injectionSignals = scanForPromptInjection(intent, trustedPubkeys);
    if (injectionSignals.length > 0) {
      threatSignals.push(...injectionSignals);
      if (reasonCode === "OK") {
        reasonCode = "PROMPT_INJECTION_DETECTED";
        summary = `Blocked: Prompt-injection firewall triggered (${injectionSignals.length} signal${injectionSignals.length > 1 ? "s" : ""}: ${injectionSignals[0].ruleId}).`;
      }
    }

    // 3. Monotonic Nonce Replay Protection
    if (providedNonce !== expectedNonce) {
      threatSignals.push({
        ruleId: "KS-NONCE-01",
        severity: "HIGH",
        category: "REPLAY_PROTECTION",
        detail: `Expected monotonic nonce ${expectedNonce}, received ${providedNonce}.`
      });
      if (reasonCode === "OK") {
        reasonCode = "NONCE_REPLAY_OR_MISMATCH";
        summary = `Blocked: Monotonic nonce mismatch (expected ${expectedNonce}, got ${providedNonce}).`;
      }
    }

    // 4. Positive Integer Atomic Amount Validation
    if (!Number.isInteger(amountAtomic) || amountAtomic <= 0) {
      threatSignals.push({
        ruleId: "KS-AMT-01",
        severity: "HIGH",
        category: "POLICY_LIMIT",
        detail: `Spend amount must be a positive integer in atomic ${asset} units; received ${amountAtomic}.`
      });
      if (reasonCode === "OK") {
        reasonCode = "INVALID_AMOUNT";
        summary = `Blocked: Invalid ${asset} spend amount.`;
      }
    }

    // 5. Optional Solana Program Allowlist Enforcement
    if (intent.targetProgramId && !programSet.has(intent.targetProgramId)) {
      threatSignals.push({
        ruleId: "KS-PROG-01",
        severity: "CRITICAL",
        category: "POLICY_LIMIT",
        detail: `Target Solana program ${intent.targetProgramId} is not on the vault program allowlist.`
      });
      if (reasonCode === "OK") {
        reasonCode = "PROGRAM_NOT_ALLOWLISTED";
        summary = `Blocked: Target program ${intent.targetProgramId.slice(0, 12)}... is not allowlisted.`;
      }
    }

    // 6. Merchant Allowlist Enforcement
    if (!matchedMerchant) {
      threatSignals.push({
        ruleId: "KS-ALLOW-01",
        severity: "CRITICAL",
        category: "POLICY_LIMIT",
        detail: `Merchant pubkey ${intent.merchantPubkey} is not registered on PolicyVault allowlist.`
      });
      if (reasonCode === "OK") {
        reasonCode = "MERCHANT_NOT_ALLOWLISTED";
        summary = `Blocked: Recipient ${intent.merchantPubkey.slice(0, 12)}... is not allowlisted.`;
      }
    }

    // 7. Per-Transaction Spend Cap (USDC or SOL)
    if (asset === "USDC") {
      const effectivePerTxCap = matchedMerchant?.maxSingleTxMicroUsdc
        ? Math.min(policy.perTxCapMicroUsdc, matchedMerchant.maxSingleTxMicroUsdc)
        : policy.perTxCapMicroUsdc;

      if (amountAtomic > effectivePerTxCap) {
        threatSignals.push({
          ruleId: "KS-CAP-TX-USDC",
          severity: "HIGH",
          category: "POLICY_LIMIT",
          detail: `Requested ${formatAssetAmount("USDC", amountAtomic)} exceeds per-tx cap of ${formatAssetAmount("USDC", effectivePerTxCap)}.`
        });
        if (reasonCode === "OK") {
          reasonCode = "EXCEEDS_PER_TX_CAP";
          summary = `Blocked: ${formatAssetAmount("USDC", amountAtomic)} exceeds ${formatAssetAmount("USDC", effectivePerTxCap)} per-tx USDC cap.`;
        }
      }

      // 8. Rolling 24-Hour Epoch Cap (USDC)
      if (policy.spentInEpochMicroUsdc + Math.max(0, amountAtomic) > policy.dailyCapMicroUsdc) {
        threatSignals.push({
          ruleId: "KS-CAP-24H-USDC",
          severity: "HIGH",
          category: "POLICY_LIMIT",
          detail: `Rolling 24h USDC spend would reach ${formatAssetAmount("USDC", policy.spentInEpochMicroUsdc + Math.max(0, amountAtomic))} (cap: ${formatAssetAmount("USDC", policy.dailyCapMicroUsdc)}).`
        });
        if (reasonCode === "OK") {
          reasonCode = "EXCEEDS_24H_CAP";
          summary = `Blocked: Exceeds rolling 24h USDC budget of ${formatAssetAmount("USDC", policy.dailyCapMicroUsdc)}.`;
        }
      }
    } else {
      const effectivePerTxSolCap = matchedMerchant?.maxSingleTxLamports
        ? Math.min(policy.perTxCapLamports, matchedMerchant.maxSingleTxLamports)
        : policy.perTxCapLamports;

      if (amountAtomic > effectivePerTxSolCap) {
        threatSignals.push({
          ruleId: "KS-CAP-TX-SOL",
          severity: "HIGH",
          category: "POLICY_LIMIT",
          detail: `Requested ${formatAssetAmount("SOL", amountAtomic)} exceeds per-tx cap of ${formatAssetAmount("SOL", effectivePerTxSolCap)}.`
        });
        if (reasonCode === "OK") {
          reasonCode = "EXCEEDS_PER_TX_SOL_CAP";
          summary = `Blocked: ${formatAssetAmount("SOL", amountAtomic)} exceeds ${formatAssetAmount("SOL", effectivePerTxSolCap)} per-tx SOL cap.`;
        }
      }

      // 8. Rolling 24-Hour Epoch Cap (SOL)
      if (policy.spentInEpochLamports + Math.max(0, amountAtomic) > policy.dailyCapLamports) {
        threatSignals.push({
          ruleId: "KS-CAP-24H-SOL",
          severity: "HIGH",
          category: "POLICY_LIMIT",
          detail: `Rolling 24h SOL spend would reach ${formatAssetAmount("SOL", policy.spentInEpochLamports + Math.max(0, amountAtomic))} (cap: ${formatAssetAmount("SOL", policy.dailyCapLamports)}).`
        });
        if (reasonCode === "OK") {
          reasonCode = "EXCEEDS_24H_SOL_CAP";
          summary = `Blocked: Exceeds rolling 24h SOL budget of ${formatAssetAmount("SOL", policy.dailyCapLamports)}.`;
        }
      }
    }

    // 9. Rolling 60-Second Velocity Anomaly Circuit Breaker
    const approvedLastMinute = this.state.recentEvents.filter(
      (ev) => ev.decision === "APPROVED" && nowMs - ev.timestampMs <= VELOCITY_WINDOW_MS
    );
    const burstCount = approvedLastMinute.length + 1;
    const burstAssetSpend =
      approvedLastMinute
        .filter((ev) => ev.asset === asset)
        .reduce((sum, ev) => sum + ev.amountAtomic, 0) + Math.max(0, amountAtomic);

    const maxVelocityAmount =
      asset === "SOL"
        ? policy.velocityMaxLamportsPerMinute
        : policy.velocityMaxMicroUsdcPerMinute;

    if (burstCount > policy.velocityMaxTxPerMinute || burstAssetSpend > maxVelocityAmount) {
      threatSignals.push({
        ruleId: "KS-VEL-60S",
        severity: "HIGH",
        category: "VELOCITY_ANOMALY",
        detail: `60-second velocity circuit breaker tripped (${burstCount}/${policy.velocityMaxTxPerMinute} tx, ${formatAssetAmount(asset, burstAssetSpend)}/${formatAssetAmount(asset, maxVelocityAmount)}).`
      });
      if (reasonCode === "OK") {
        reasonCode = "VELOCITY_CIRCUIT_BREAKER";
        summary = `Blocked: Runaway 60s velocity circuit breaker tripped (${burstCount} tx / ${formatAssetAmount(asset, burstAssetSpend)}).`;
      }
    }

    const approved = reasonCode === "OK";
    const decision = approved ? "APPROVED" : "BLOCKED";
    if (approved) {
      summary = `Approved: ${formatAssetAmount(asset, amountAtomic)} to ${matchedMerchant?.label ?? intent.merchantLabel ?? intent.merchantPubkey.slice(0, 8)} via ${intent.protocol}.`;
    }

    const prevHash =
      this.state.receipts.length > 0
        ? this.state.receipts[this.state.receipts.length - 1].receiptHash
        : GENESIS_HASH;

    const safeAmount = Math.max(0, Math.floor(amountAtomic));
    const intentHash = sha256Hex(
      canonicalJson({
        agentId: intent.agentId,
        protocol: intent.protocol,
        merchantPubkey: intent.merchantPubkey,
        targetProgramId: intent.targetProgramId ?? "",
        endpoint: intent.endpoint,
        asset,
        amountAtomic: safeAmount,
        memo: intent.memo,
        rawPromptContext: intent.rawPromptContext ?? "",
        toolArgs: intent.toolArgs ?? {},
        nonce: expectedNonce
      })
    );

    const solanaPreview = buildSolanaInstructionPreview({
      cluster: policy.cluster,
      programId: policy.programId,
      usdcMint: policy.usdcMint,
      ownerPubkey: policy.ownerPubkey,
      agentPubkey: policy.agentPubkey,
      merchantPubkey: intent.merchantPubkey,
      nonce: expectedNonce,
      asset,
      amountAtomic: safeAmount,
      approved,
      reasonCode,
      intentHashHex: intentHash,
      prevReceiptHashHex: prevHash
    });

    const seq = this.state.receipts.length + 1;
    const body: ReceiptBody = {
      seq,
      timestampIso,
      prevHash,
      vaultPda: policy.vaultPda,
      receiptPda: solanaPreview.receiptPda,
      intentHash,
      decision,
      reasonCode,
      protocol: intent.protocol,
      agentId: intent.agentId,
      merchantPubkey: intent.merchantPubkey,
      merchantLabel: matchedMerchant?.label ?? intent.merchantLabel ?? "Unlisted Recipient",
      targetProgramId: intent.targetProgramId,
      endpoint: intent.endpoint,
      asset,
      amountAtomic: safeAmount,
      nonce: expectedNonce,
      solanaInstructionHash: solanaPreview.instructionHashSha256,
      threatCount: threatSignals.length
    };

    const receipt = signAuditReceipt({
      body,
      threatSignals,
      solanaPreview,
      keyMaterial: this.state.auditorKeypair,
      privateKeyObject: this.privateKeyObject
    });

    // Advance deterministic vault counters & commit receipt
    policy.monotonicNonce += 1;
    if (approved) {
      if (asset === "USDC") {
        policy.spentInEpochMicroUsdc += safeAmount;
        policy.totalApprovedMicroUsdc += safeAmount;
      } else {
        policy.spentInEpochLamports += safeAmount;
        policy.totalApprovedLamports += safeAmount;
      }
      policy.totalApprovedCount += 1;
    } else {
      policy.totalBlockedCount += 1;
    }
    policy.updatedAtIso = timestampIso;

    this.state.recentEvents.push({
      timestampMs: nowMs,
      asset,
      amountAtomic: safeAmount,
      decision
    });
    this.state.receipts.push(receipt);

    return {
      decision,
      httpStatus: approved ? 200 : 403,
      reasonCode,
      summary,
      threatSignals,
      solanaPreview,
      receipt,
      vaultSnapshot: structuredClone(policy)
    };
  }

  public verifyChain(): ChainVerificationReport {
    return verifyAuditReceiptChain(
      this.state.receipts,
      this.state.auditorKeypair.publicKeyPem
    );
  }
}
