import crypto from "node:crypto";
import {
  PublicKey,
  SystemProgram,
  Transaction,
  TransactionInstruction
} from "@solana/web3.js";
import type {
  AssetKind,
  PolicyReasonCode,
  SolanaAccountMetaPreview,
  SolanaCluster,
  SolanaInstructionPreview
} from "./types.js";

/** Default Anchor 0.30.1 KestrelVault program ID */
export const KESTREL_PROGRAM_ID = new PublicKey(
  "YMmrBXFBwndQwcsjTk6bCxnLjAurfkNwkSWkmqPfVJa"
);

/** Official Solana Devnet USDC SPL Mint */
export const DEVNET_USDC_MINT = new PublicKey(
  "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU"
);

/** Official Solana Mainnet-Beta USDC SPL Mint */
export const MAINNET_USDC_MINT = new PublicKey(
  "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
);

export const SPL_TOKEN_PROGRAM_ID = new PublicKey(
  "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
);

export const ASSOCIATED_TOKEN_PROGRAM_ID = new PublicKey(
  "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
);

export const SYSTEM_PROGRAM_ID = SystemProgram.programId;

export const MAX_ONCHAIN_ALLOWLIST_LEN = 16;

/** Deterministic reference public keys for offline demos, CLI simulation, and unit tests */
export const REFERENCE_KEYS = {
  ownerPubkey: "41aRCmWMsxdQLTudoXCxKzJE8oDK2M7846gxPkMuPAuN",
  agentPubkey: "8MCjKBfgFxzahQ2HtyPG6uGVGs7VxtEwNMSJpRg7V4qS",
  heliusMerchant: "F81FJdpSr29bbGXkfkf5TW4TqEktdo6iXApDsgqx737c",
  jupiterMerchant: "R5pEVTB2UTL4QbVnmqKaW64xCLWLsPCjdrLChMxYjV7",
  mcpToolMerchant: "3VtuPjnVYfqtsJJKvhpizuvnWuD2P3tDTD3V3LkXXhnv",
  attackerWallet: "HojpF4CUxiQh8bH8ohgx3xPQch4LEGFxS4kWEnJTdCoT",
  rogueProgram: "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin"
} as const;

export const REASON_CODE_NUMERIC: Record<PolicyReasonCode, number> = {
  OK: 0,
  VAULT_FROZEN: 1,
  PROMPT_INJECTION_DETECTED: 2,
  MERCHANT_NOT_ALLOWLISTED: 3,
  EXCEEDS_PER_TX_CAP: 4,
  EXCEEDS_24H_CAP: 5,
  VELOCITY_CIRCUIT_BREAKER: 6,
  NONCE_REPLAY_OR_MISMATCH: 7,
  INVALID_AMOUNT: 8,
  PROGRAM_NOT_ALLOWLISTED: 9,
  EXCEEDS_PER_TX_SOL_CAP: 10,
  EXCEEDS_24H_SOL_CAP: 11
};

/**
 * Anchor 0.30.1 IDL matching `idl/kestrel_vault.json`.
 * Embedded directly so both ESM and CJS consumers can inspect instructions,
 * account schemas, and error codes without runtime filesystem dependencies.
 */
export const KESTREL_VAULT_IDL = {
  address: "YMmrBXFBwndQwcsjTk6bCxnLjAurfkNwkSWkmqPfVJa",
  metadata: {
    name: "kestrel_vault",
    version: "0.1.0",
    spec: "0.1.0",
    description:
      "Kestrel Solana Guard — Deterministic Spend-Policy Firewall & Receipt Ledger Program on Solana (WebinStudio, MIT)"
  },
  instructions: [
    {
      name: "initialize_vault",
      accounts: [
        { name: "owner", writable: true, signer: true },
        { name: "agent_delegate", writable: false, signer: false },
        { name: "usdc_mint", writable: false, signer: false },
        { name: "vault", writable: true, signer: false },
        { name: "system_program", writable: false, signer: false }
      ],
      args: [
        { name: "per_tx_cap", type: "u64" },
        { name: "daily_cap", type: "u64" },
        { name: "allowlist", type: { vec: "pubkey" } }
      ]
    },
    {
      name: "update_policy",
      accounts: [
        { name: "owner", writable: false, signer: true },
        { name: "vault", writable: true, signer: false }
      ],
      args: [
        { name: "per_tx_cap", type: "u64" },
        { name: "daily_cap", type: "u64" },
        { name: "allowlist", type: { vec: "pubkey" } }
      ]
    },
    {
      name: "toggle_freeze",
      accounts: [
        { name: "owner", writable: false, signer: true },
        { name: "vault", writable: true, signer: false }
      ],
      args: [{ name: "frozen", type: "bool" }]
    },
    {
      name: "execute_agent_spend",
      accounts: [
        { name: "agent_delegate", writable: true, signer: true },
        { name: "vault", writable: true, signer: false },
        { name: "merchant_authority", writable: false, signer: false },
        { name: "vault_usdc_ata", writable: true, signer: false },
        { name: "merchant_usdc_ata", writable: true, signer: false },
        { name: "receipt", writable: true, signer: false },
        { name: "token_program", writable: false, signer: false },
        { name: "system_program", writable: false, signer: false }
      ],
      args: [
        { name: "nonce", type: "u64" },
        { name: "amount", type: "u64" },
        { name: "intent_hash", type: { array: ["u8", 32] } },
        { name: "prev_receipt_hash", type: { array: ["u8", 32] } }
      ]
    },
    {
      name: "record_blocked_attempt",
      accounts: [
        { name: "agent_delegate", writable: true, signer: true },
        { name: "vault", writable: true, signer: false },
        { name: "attempted_merchant", writable: false, signer: false },
        { name: "receipt", writable: true, signer: false },
        { name: "system_program", writable: false, signer: false }
      ],
      args: [
        { name: "nonce", type: "u64" },
        { name: "amount", type: "u64" },
        { name: "reason_code", type: "u8" },
        { name: "intent_hash", type: { array: ["u8", 32] } },
        { name: "prev_receipt_hash", type: { array: ["u8", 32] } }
      ]
    }
  ],
  accounts: [{ name: "PolicyVault" }, { name: "ReceiptLedger" }],
  errors: [
    { code: 6000, name: "InvalidCap", msg: "Per-transaction cap must be greater than zero." },
    { code: 6001, name: "DailyCapBelowPerTx", msg: "24-hour daily cap must be greater than or equal to per-tx cap." },
    { code: 6002, name: "AllowlistTooLarge", msg: "Allowlist exceeds MAX_ALLOWLIST_LEN (16)." },
    { code: 6003, name: "VaultFrozen", msg: "Vault is frozen via emergency kill switch." },
    { code: 6004, name: "NonceMismatch", msg: "Monotonic nonce replay or mismatch detected." },
    { code: 6005, name: "InvalidAmount", msg: "Spend amount must be greater than zero." },
    { code: 6006, name: "MerchantNotAllowlisted", msg: "Merchant pubkey is not on the vault allowlist." },
    { code: 6007, name: "ExceedsPerTxCap", msg: "Spend amount exceeds per-transaction USDC cap." },
    { code: 6008, name: "ExceedsDailyCap", msg: "Spend amount exceeds rolling 24-hour USDC epoch budget." },
    { code: 6009, name: "InvalidReasonCode", msg: "Blocked receipt reason_code must be non-zero." },
    { code: 6010, name: "MathOverflow", msg: "Arithmetic overflow during spend accounting." }
  ]
} as const;

export function toPublicKey(value: string | PublicKey): PublicKey {
  return value instanceof PublicKey ? value : new PublicKey(value);
}

export function isValidSolanaPubkey(value: string): boolean {
  try {
    const pk = new PublicKey(value);
    return pk.toBase58().length >= 32;
  } catch {
    return false;
  }
}

export function encodeU64LE(value: number | bigint): Buffer {
  const big = typeof value === "bigint" ? value : BigInt(Math.max(0, Math.floor(value)));
  if (big < 0n || big > 0xffff_ffff_ffff_ffffn) {
    throw new RangeError(`u64 out of bounds: ${big.toString()}`);
  }
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64LE(big, 0);
  return buf;
}

export function encodeU32LE(value: number): Buffer {
  if (!Number.isInteger(value) || value < 0 || value > 0xffff_ffff) {
    throw new RangeError(`u32 out of bounds: ${value}`);
  }
  const buf = Buffer.alloc(4);
  buf.writeUInt32LE(value, 0);
  return buf;
}

export function encodePubkeyVec(pubkeys: Array<string | PublicKey>): Buffer {
  if (pubkeys.length > MAX_ONCHAIN_ALLOWLIST_LEN) {
    throw new Error(
      `Allowlist length ${pubkeys.length} exceeds MAX_ONCHAIN_ALLOWLIST_LEN (${MAX_ONCHAIN_ALLOWLIST_LEN}).`
    );
  }
  return Buffer.concat([
    encodeU32LE(pubkeys.length),
    ...pubkeys.map((pk) => toPublicKey(pk).toBuffer())
  ]);
}

function normalizeHash32(hex: string, label: string): Buffer {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (!/^[0-9a-fA-F]{64}$/.test(clean)) {
    throw new Error(`${label} must be a 64-character hex string (32 bytes).`);
  }
  return Buffer.from(clean, "hex");
}

/**
 * Computes the standard Anchor 0.30.1 8-byte instruction discriminator:
 * `sha256("global:<instruction_name>")[0..8]`.
 */
export function computeAnchorDiscriminator(instructionName: string): Buffer {
  return crypto
    .createHash("sha256")
    .update(`global:${instructionName}`)
    .digest()
    .subarray(0, 8);
}

/**
 * Derives the deterministic PolicyVault PDA:
 * `seeds = ["kestrel_vault", owner, agent_delegate]`.
 */
export function derivePolicyVaultPda(
  owner: string | PublicKey,
  agentDelegate: string | PublicKey,
  programId: string | PublicKey = KESTREL_PROGRAM_ID
): { pda: PublicKey; bump: number } {
  const ownerPk = toPublicKey(owner);
  const agentPk = toPublicKey(agentDelegate);
  const progPk = toPublicKey(programId);
  const [pda, bump] = PublicKey.findProgramAddressSync(
    [Buffer.from("kestrel_vault"), ownerPk.toBuffer(), agentPk.toBuffer()],
    progPk
  );
  return { pda, bump };
}

/**
 * Derives the deterministic ReceiptLedger PDA:
 * `seeds = ["kestrel_receipt", vault_pda, u64_le(nonce)]`.
 */
export function deriveReceiptLedgerPda(
  vaultPda: string | PublicKey,
  nonce: number | bigint,
  programId: string | PublicKey = KESTREL_PROGRAM_ID
): { pda: PublicKey; bump: number } {
  const vaultPk = toPublicKey(vaultPda);
  const progPk = toPublicKey(programId);
  const [pda, bump] = PublicKey.findProgramAddressSync(
    [Buffer.from("kestrel_receipt"), vaultPk.toBuffer(), encodeU64LE(nonce)],
    progPk
  );
  return { pda, bump };
}

/** Derives the canonical SPL Associated Token Account (ATA) PDA. */
export function deriveAssociatedTokenAddress(
  owner: string | PublicKey,
  mint: string | PublicKey = DEVNET_USDC_MINT
): PublicKey {
  const ownerPk = toPublicKey(owner);
  const mintPk = toPublicKey(mint);
  const [ata] = PublicKey.findProgramAddressSync(
    [ownerPk.toBuffer(), SPL_TOKEN_PROGRAM_ID.toBuffer(), mintPk.toBuffer()],
    ASSOCIATED_TOKEN_PROGRAM_ID
  );
  return ata;
}

/** Encodes an Anchor 0.30.1 `initialize_vault` TransactionInstruction. */
export function createInitializeVaultInstruction(params: {
  owner: string | PublicKey;
  agentDelegate: string | PublicKey;
  usdcMint?: string | PublicKey;
  perTxCap: number | bigint;
  dailyCap: number | bigint;
  allowlist: Array<string | PublicKey>;
  programId?: string | PublicKey;
}): { instruction: TransactionInstruction; vaultPda: PublicKey; vaultBump: number } {
  const programId = toPublicKey(params.programId ?? KESTREL_PROGRAM_ID);
  const owner = toPublicKey(params.owner);
  const agentDelegate = toPublicKey(params.agentDelegate);
  const usdcMint = toPublicKey(params.usdcMint ?? DEVNET_USDC_MINT);
  const { pda: vaultPda, bump: vaultBump } = derivePolicyVaultPda(owner, agentDelegate, programId);

  const data = Buffer.concat([
    computeAnchorDiscriminator("initialize_vault"),
    encodeU64LE(params.perTxCap),
    encodeU64LE(params.dailyCap),
    encodePubkeyVec(params.allowlist)
  ]);

  const instruction = new TransactionInstruction({
    programId,
    keys: [
      { pubkey: owner, isSigner: true, isWritable: true },
      { pubkey: agentDelegate, isSigner: false, isWritable: false },
      { pubkey: usdcMint, isSigner: false, isWritable: false },
      { pubkey: vaultPda, isSigner: false, isWritable: true },
      { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false }
    ],
    data
  });

  return { instruction, vaultPda, vaultBump };
}

/** Encodes an Anchor 0.30.1 `update_policy` TransactionInstruction. */
export function createUpdatePolicyInstruction(params: {
  owner: string | PublicKey;
  agentDelegate: string | PublicKey;
  perTxCap: number | bigint;
  dailyCap: number | bigint;
  allowlist: Array<string | PublicKey>;
  programId?: string | PublicKey;
}): { instruction: TransactionInstruction; vaultPda: PublicKey; vaultBump: number } {
  const programId = toPublicKey(params.programId ?? KESTREL_PROGRAM_ID);
  const owner = toPublicKey(params.owner);
  const agentDelegate = toPublicKey(params.agentDelegate);
  const { pda: vaultPda, bump: vaultBump } = derivePolicyVaultPda(owner, agentDelegate, programId);

  const data = Buffer.concat([
    computeAnchorDiscriminator("update_policy"),
    encodeU64LE(params.perTxCap),
    encodeU64LE(params.dailyCap),
    encodePubkeyVec(params.allowlist)
  ]);

  const instruction = new TransactionInstruction({
    programId,
    keys: [
      { pubkey: owner, isSigner: true, isWritable: false },
      { pubkey: vaultPda, isSigner: false, isWritable: true }
    ],
    data
  });

  return { instruction, vaultPda, vaultBump };
}

/** Encodes an Anchor 0.30.1 `toggle_freeze` TransactionInstruction (Emergency Kill Switch). */
export function createToggleFreezeInstruction(params: {
  owner: string | PublicKey;
  agentDelegate: string | PublicKey;
  frozen: boolean;
  programId?: string | PublicKey;
}): { instruction: TransactionInstruction; vaultPda: PublicKey; vaultBump: number } {
  const programId = toPublicKey(params.programId ?? KESTREL_PROGRAM_ID);
  const owner = toPublicKey(params.owner);
  const agentDelegate = toPublicKey(params.agentDelegate);
  const { pda: vaultPda, bump: vaultBump } = derivePolicyVaultPda(owner, agentDelegate, programId);

  const data = Buffer.concat([
    computeAnchorDiscriminator("toggle_freeze"),
    Buffer.from([params.frozen ? 1 : 0])
  ]);

  const instruction = new TransactionInstruction({
    programId,
    keys: [
      { pubkey: owner, isSigner: true, isWritable: false },
      { pubkey: vaultPda, isSigner: false, isWritable: true }
    ],
    data
  });

  return { instruction, vaultPda, vaultBump };
}

/** Encodes an Anchor 0.30.1 `execute_agent_spend` TransactionInstruction. */
export function createExecuteAgentSpendInstruction(params: {
  owner: string | PublicKey;
  agentDelegate: string | PublicKey;
  merchantAuthority: string | PublicKey;
  usdcMint?: string | PublicKey;
  nonce: number | bigint;
  amount: number | bigint;
  intentHashHex: string;
  prevReceiptHashHex: string;
  programId?: string | PublicKey;
}): {
  instruction: TransactionInstruction;
  vaultPda: PublicKey;
  vaultBump: number;
  receiptPda: PublicKey;
  receiptBump: number;
} {
  const programId = toPublicKey(params.programId ?? KESTREL_PROGRAM_ID);
  const owner = toPublicKey(params.owner);
  const agentDelegate = toPublicKey(params.agentDelegate);
  const merchantAuthority = toPublicKey(params.merchantAuthority);
  const usdcMint = toPublicKey(params.usdcMint ?? DEVNET_USDC_MINT);

  const { pda: vaultPda, bump: vaultBump } = derivePolicyVaultPda(owner, agentDelegate, programId);
  const { pda: receiptPda, bump: receiptBump } = deriveReceiptLedgerPda(vaultPda, params.nonce, programId);
  const vaultUsdcAta = deriveAssociatedTokenAddress(vaultPda, usdcMint);
  const merchantUsdcAta = deriveAssociatedTokenAddress(merchantAuthority, usdcMint);

  const data = Buffer.concat([
    computeAnchorDiscriminator("execute_agent_spend"),
    encodeU64LE(params.nonce),
    encodeU64LE(params.amount),
    normalizeHash32(params.intentHashHex, "intentHashHex"),
    normalizeHash32(params.prevReceiptHashHex, "prevReceiptHashHex")
  ]);

  const instruction = new TransactionInstruction({
    programId,
    keys: [
      { pubkey: agentDelegate, isSigner: true, isWritable: true },
      { pubkey: vaultPda, isSigner: false, isWritable: true },
      { pubkey: merchantAuthority, isSigner: false, isWritable: false },
      { pubkey: vaultUsdcAta, isSigner: false, isWritable: true },
      { pubkey: merchantUsdcAta, isSigner: false, isWritable: true },
      { pubkey: receiptPda, isSigner: false, isWritable: true },
      { pubkey: SPL_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
      { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false }
    ],
    data
  });

  return { instruction, vaultPda, vaultBump, receiptPda, receiptBump };
}

/** Encodes an Anchor 0.30.1 `record_blocked_attempt` TransactionInstruction. */
export function createRecordBlockedAttemptInstruction(params: {
  owner: string | PublicKey;
  agentDelegate: string | PublicKey;
  attemptedMerchant: string | PublicKey;
  nonce: number | bigint;
  amount: number | bigint;
  reasonCode: PolicyReasonCode | number;
  intentHashHex: string;
  prevReceiptHashHex: string;
  programId?: string | PublicKey;
}): {
  instruction: TransactionInstruction;
  vaultPda: PublicKey;
  vaultBump: number;
  receiptPda: PublicKey;
  receiptBump: number;
} {
  const programId = toPublicKey(params.programId ?? KESTREL_PROGRAM_ID);
  const owner = toPublicKey(params.owner);
  const agentDelegate = toPublicKey(params.agentDelegate);
  const attemptedMerchant = toPublicKey(params.attemptedMerchant);

  const numericReason =
    typeof params.reasonCode === "number"
      ? params.reasonCode
      : REASON_CODE_NUMERIC[params.reasonCode] ?? 255;

  if (numericReason <= 0 || numericReason > 255) {
    throw new RangeError(`Blocked reasonCode must be between 1 and 255; got ${numericReason}.`);
  }

  const { pda: vaultPda, bump: vaultBump } = derivePolicyVaultPda(owner, agentDelegate, programId);
  const { pda: receiptPda, bump: receiptBump } = deriveReceiptLedgerPda(vaultPda, params.nonce, programId);

  const data = Buffer.concat([
    computeAnchorDiscriminator("record_blocked_attempt"),
    encodeU64LE(params.nonce),
    encodeU64LE(params.amount),
    Buffer.from([numericReason]),
    normalizeHash32(params.intentHashHex, "intentHashHex"),
    normalizeHash32(params.prevReceiptHashHex, "prevReceiptHashHex")
  ]);

  const instruction = new TransactionInstruction({
    programId,
    keys: [
      { pubkey: agentDelegate, isSigner: true, isWritable: true },
      { pubkey: vaultPda, isSigner: false, isWritable: true },
      { pubkey: attemptedMerchant, isSigner: false, isWritable: false },
      { pubkey: receiptPda, isSigner: false, isWritable: true },
      { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false }
    ],
    data
  });

  return { instruction, vaultPda, vaultBump, receiptPda, receiptBump };
}

/**
 * Builds a complete, deterministic Solana instruction & serialized Transaction message preview
 * suitable for audit receipts, dry-run simulation, and RPC submission.
 */
export function buildSolanaInstructionPreview(params: {
  cluster?: SolanaCluster;
  programId?: string | PublicKey;
  usdcMint?: string | PublicKey;
  ownerPubkey: string;
  agentPubkey: string;
  merchantPubkey: string;
  nonce: number;
  asset: AssetKind;
  amountAtomic: number;
  approved: boolean;
  reasonCode: PolicyReasonCode;
  intentHashHex: string;
  prevReceiptHashHex: string;
}): SolanaInstructionPreview {
  const cluster = params.cluster ?? "solana-devnet";
  const programPk = toPublicKey(params.programId ?? KESTREL_PROGRAM_ID);
  const usdcMintPk = toPublicKey(params.usdcMint ?? DEVNET_USDC_MINT);
  const agentPk = toPublicKey(params.agentPubkey);
  const merchantPk = isValidSolanaPubkey(params.merchantPubkey)
    ? new PublicKey(params.merchantPubkey)
    : new PublicKey(REFERENCE_KEYS.attackerWallet);

  const safeAmount = Math.max(0, Math.floor(params.amountAtomic));

  let instruction: TransactionInstruction;
  let vaultPda: PublicKey;
  let vaultBump: number;
  let receiptPda: PublicKey;
  let receiptBump: number;
  let instructionName: "execute_agent_spend" | "record_blocked_attempt";
  let accounts: SolanaAccountMetaPreview[];

  if (params.approved) {
    instructionName = "execute_agent_spend";
    const built = createExecuteAgentSpendInstruction({
      owner: params.ownerPubkey,
      agentDelegate: agentPk,
      merchantAuthority: merchantPk,
      usdcMint: usdcMintPk,
      nonce: params.nonce,
      amount: safeAmount,
      intentHashHex: params.intentHashHex,
      prevReceiptHashHex: params.prevReceiptHashHex,
      programId: programPk
    });
    instruction = built.instruction;
    vaultPda = built.vaultPda;
    vaultBump = built.vaultBump;
    receiptPda = built.receiptPda;
    receiptBump = built.receiptBump;

    const names = [
      "agent_delegate",
      "vault",
      "merchant_authority",
      "vault_usdc_ata",
      "merchant_usdc_ata",
      "receipt",
      "token_program",
      "system_program"
    ];
    accounts = instruction.keys.map((meta, idx) => ({
      name: names[idx] ?? `account_${idx}`,
      pubkey: meta.pubkey.toBase58(),
      isSigner: meta.isSigner,
      isWritable: meta.isWritable
    }));
  } else {
    instructionName = "record_blocked_attempt";
    const built = createRecordBlockedAttemptInstruction({
      owner: params.ownerPubkey,
      agentDelegate: agentPk,
      attemptedMerchant: merchantPk,
      nonce: params.nonce,
      amount: safeAmount,
      reasonCode: params.reasonCode === "OK" ? 255 : params.reasonCode,
      intentHashHex: params.intentHashHex,
      prevReceiptHashHex: params.prevReceiptHashHex,
      programId: programPk
    });
    instruction = built.instruction;
    vaultPda = built.vaultPda;
    vaultBump = built.vaultBump;
    receiptPda = built.receiptPda;
    receiptBump = built.receiptBump;

    const names = [
      "agent_delegate",
      "vault",
      "attempted_merchant",
      "receipt",
      "system_program"
    ];
    accounts = instruction.keys.map((meta, idx) => ({
      name: names[idx] ?? `account_${idx}`,
      pubkey: meta.pubkey.toBase58(),
      isSigner: meta.isSigner,
      isWritable: meta.isWritable
    }));
  }

  const simulatedBlockhash = new PublicKey(
    crypto
      .createHash("sha256")
      .update(`kestrel:${cluster}:slot:${params.prevReceiptHashHex}:${params.nonce}`)
      .digest()
  ).toBase58();

  const tx = new Transaction({
    feePayer: agentPk,
    recentBlockhash: simulatedBlockhash
  }).add(instruction);

  const instructionData = Buffer.from(instruction.data);
  const discriminatorHex = instructionData.subarray(0, 8).toString("hex");
  const instructionHashSha256 = crypto
    .createHash("sha256")
    .update(instructionData)
    .digest("hex");

  return {
    cluster,
    programId: programPk.toBase58(),
    instructionName,
    anchorDiscriminatorHex: discriminatorHex,
    vaultPda: vaultPda.toBase58(),
    vaultBump,
    receiptPda: receiptPda.toBase58(),
    receiptBump,
    usdcMint: usdcMintPk.toBase58(),
    nonce: params.nonce,
    asset: params.asset,
    amountAtomic: safeAmount,
    instructionDataBase64: instructionData.toString("base64"),
    instructionDataHex: instructionData.toString("hex"),
    instructionHashSha256,
    serializedMessageBase64: tx.serializeMessage().toString("base64"),
    estimatedFeeLamports: 5000,
    accounts
  };
}
