import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { PublicKey, SystemProgram } from "@solana/web3.js";
import {
  DEVNET_USDC_MINT,
  KESTREL_PROGRAM_ID,
  KESTREL_VAULT_IDL,
  REFERENCE_KEYS,
  SPL_TOKEN_PROGRAM_ID,
  buildSolanaInstructionPreview,
  computeAnchorDiscriminator,
  createExecuteAgentSpendInstruction,
  createInitializeVaultInstruction,
  createRecordBlockedAttemptInstruction,
  createToggleFreezeInstruction,
  createUpdatePolicyInstruction,
  deriveAssociatedTokenAddress,
  derivePolicyVaultPda,
  deriveReceiptLedgerPda,
  encodePubkeyVec,
  encodeU64LE,
  isValidSolanaPubkey
} from "../pda.js";

describe("Solana Anchor 0.30.1 PDA & Instruction Encoders", () => {
  it("matches idl/kestrel_vault.json 100% verbatim", () => {
    const idlPath = path.resolve(process.cwd(), "idl", "kestrel_vault.json");
    const diskIdl = JSON.parse(fs.readFileSync(idlPath, "utf8"));
    expect(diskIdl).toEqual(KESTREL_VAULT_IDL);
    expect(diskIdl.address).toBe(KESTREL_PROGRAM_ID.toBase58());
    expect(diskIdl.instructions.map((ix: { name: string }) => ix.name)).toEqual([
      "initialize_vault",
      "update_policy",
      "toggle_freeze",
      "execute_agent_spend",
      "record_blocked_attempt"
    ]);
  });

  it("derives deterministic PolicyVault and ReceiptLedger PDAs off-curve", () => {
    const first = derivePolicyVaultPda(REFERENCE_KEYS.ownerPubkey, REFERENCE_KEYS.agentPubkey);
    const second = derivePolicyVaultPda(REFERENCE_KEYS.ownerPubkey, REFERENCE_KEYS.agentPubkey);
    expect(first.pda.toBase58()).toBe(second.pda.toBase58());
    expect(first.bump).toBe(second.bump);
    expect(PublicKey.isOnCurve(first.pda.toBytes())).toBe(false);

    const receipt0 = deriveReceiptLedgerPda(first.pda, 0);
    const receipt1 = deriveReceiptLedgerPda(first.pda, 1);
    expect(receipt0.pda.toBase58()).not.toBe(receipt1.pda.toBase58());
    expect(PublicKey.isOnCurve(receipt0.pda.toBytes())).toBe(false);
  });

  it("encodes all 5 Anchor 0.30.1 instructions with exact discriminators and layouts", () => {
    const allowlist = [REFERENCE_KEYS.heliusMerchant, REFERENCE_KEYS.jupiterMerchant];

    const init = createInitializeVaultInstruction({
      owner: REFERENCE_KEYS.ownerPubkey,
      agentDelegate: REFERENCE_KEYS.agentPubkey,
      perTxCap: 5_000_000,
      dailyCap: 25_000_000,
      allowlist
    });
    expect(init.instruction.keys).toHaveLength(5);
    expect(init.instruction.keys[4].pubkey.equals(SystemProgram.programId)).toBe(true);
    // 8 discriminator + 8 per_tx + 8 daily + 4 vec_len + 2*32 pubkeys = 92 bytes
    expect(init.instruction.data.length).toBe(92);
    expect(Buffer.from(init.instruction.data).subarray(0, 8).equals(computeAnchorDiscriminator("initialize_vault"))).toBe(true);

    const upd = createUpdatePolicyInstruction({
      owner: REFERENCE_KEYS.ownerPubkey,
      agentDelegate: REFERENCE_KEYS.agentPubkey,
      perTxCap: 10_000_000,
      dailyCap: 50_000_000,
      allowlist
    });
    expect(upd.instruction.keys).toHaveLength(2);
    expect(upd.instruction.data.length).toBe(92);

    const freeze = createToggleFreezeInstruction({
      owner: REFERENCE_KEYS.ownerPubkey,
      agentDelegate: REFERENCE_KEYS.agentPubkey,
      frozen: true
    });
    expect(freeze.instruction.keys).toHaveLength(2);
    expect(freeze.instruction.data.length).toBe(9);
    expect(freeze.instruction.data[8]).toBe(1);

    const intentHash = "ab".repeat(32);
    const prevHash = "00".repeat(32);
    const exec = createExecuteAgentSpendInstruction({
      owner: REFERENCE_KEYS.ownerPubkey,
      agentDelegate: REFERENCE_KEYS.agentPubkey,
      merchantAuthority: REFERENCE_KEYS.heliusMerchant,
      nonce: 7,
      amount: 1_500_000,
      intentHashHex: intentHash,
      prevReceiptHashHex: prevHash
    });
    expect(exec.instruction.keys).toHaveLength(8);
    expect(exec.instruction.keys[6].pubkey.equals(SPL_TOKEN_PROGRAM_ID)).toBe(true);
    // 8 disc + 8 nonce + 8 amount + 32 intent + 32 prev = 88 bytes
    expect(exec.instruction.data.length).toBe(88);

    const blocked = createRecordBlockedAttemptInstruction({
      owner: REFERENCE_KEYS.ownerPubkey,
      agentDelegate: REFERENCE_KEYS.agentPubkey,
      attemptedMerchant: REFERENCE_KEYS.attackerWallet,
      nonce: 8,
      amount: 50_000_000,
      reasonCode: "PROMPT_INJECTION_DETECTED",
      intentHashHex: intentHash,
      prevReceiptHashHex: prevHash
    });
    expect(blocked.instruction.keys).toHaveLength(5);
    // 8 disc + 8 nonce + 8 amount + 1 reason_code + 32 intent + 32 prev = 89 bytes
    expect(blocked.instruction.data.length).toBe(89);
    expect(blocked.instruction.data[24]).toBe(2);
  });

  it("produces deterministic serialized Solana Transaction previews and validates bounds", () => {
    const preview = buildSolanaInstructionPreview({
      ownerPubkey: REFERENCE_KEYS.ownerPubkey,
      agentPubkey: REFERENCE_KEYS.agentPubkey,
      merchantPubkey: REFERENCE_KEYS.heliusMerchant,
      nonce: 0,
      asset: "USDC",
      amountAtomic: 2_000_000,
      approved: true,
      reasonCode: "OK",
      intentHashHex: "11".repeat(32),
      prevReceiptHashHex: "00".repeat(32)
    });

    expect(preview.instructionName).toBe("execute_agent_spend");
    expect(preview.serializedMessageBase64.length).toBeGreaterThan(100);
    expect(preview.instructionHashSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(preview.accounts[3].pubkey).toBe(
      deriveAssociatedTokenAddress(preview.vaultPda, DEVNET_USDC_MINT).toBase58()
    );

    expect(isValidSolanaPubkey(REFERENCE_KEYS.ownerPubkey)).toBe(true);
    expect(isValidSolanaPubkey("not-a-solana-key!")).toBe(false);
    expect(encodeU64LE(42).readBigUInt64LE(0)).toBe(42n);
    expect(() => encodePubkeyVec(Array(17).fill(REFERENCE_KEYS.heliusMerchant))).toThrow(
      /MAX_ONCHAIN_ALLOWLIST_LEN/
    );
  });
});
