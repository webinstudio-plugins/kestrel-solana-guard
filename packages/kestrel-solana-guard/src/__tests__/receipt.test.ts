import { describe, expect, it } from "vitest";
import { KestrelSpendFirewall } from "../firewall.js";
import { REFERENCE_KEYS } from "../pda.js";
import {
  GENESIS_HASH,
  canonicalJson,
  generateAuditorKeypair,
  verifyAuditReceiptChain
} from "../receipt.js";

describe("Ed25519 + SHA-256 Append-Only Audit Receipt Chain", () => {
  it("produces deterministic canonical JSON independent of key insertion order", () => {
    const a = canonicalJson({ z: 1, a: { d: 4, b: 2 }, arr: [3, 1, 2], undef: undefined });
    const b = canonicalJson({ arr: [3, 1, 2], a: { b: 2, d: 4 }, z: 1 });
    expect(a).toBe(b);
  });

  it("verifies a multi-receipt chain using ONLY raw 32-byte hex or SPKI PEM public keys", () => {
    const fw = new KestrelSpendFirewall();
    const baseNow = 1_760_000_000_000;

    for (let i = 0; i < 4; i++) {
      fw.evaluateSpendIntent(
        {
          agentId: "audit-agent",
          protocol: "x402",
          merchantPubkey: REFERENCE_KEYS.heliusMerchant,
          endpoint: `/v1/step/${i}`,
          amountMicroUsdc: 500_000,
          memo: `Step ${i}`
        },
        baseNow + i * 70_000
      );
    }

    const receipts = fw.getReceipts();
    expect(receipts).toHaveLength(4);
    expect(receipts[0].body.prevHash).toBe(GENESIS_HASH);
    expect(receipts[1].body.prevHash).toBe(receipts[0].receiptHash);

    const byHex = verifyAuditReceiptChain(receipts, fw.getAuditorPublicKeyHex());
    expect(byHex.valid).toBe(true);
    expect(byHex.verifiedCount).toBe(4);
    expect(byHex.issues).toHaveLength(0);

    const byPem = verifyAuditReceiptChain(receipts, fw.getAuditorPublicKeyPem());
    expect(byPem.valid).toBe(true);
    expect(byPem.verifiedCount).toBe(4);
  });

  it("pinpoints exact tampering across amount mutation, broken hash link, sequence gap, and forged key", () => {
    const fw = new KestrelSpendFirewall();
    const baseNow = 1_760_000_000_000;

    for (let i = 0; i < 3; i++) {
      fw.evaluateSpendIntent(
        {
          agentId: "audit-agent",
          protocol: "x402",
          merchantPubkey: REFERENCE_KEYS.heliusMerchant,
          endpoint: `/v1/step/${i}`,
          amountMicroUsdc: 1_000_000,
          memo: `Step ${i}`
        },
        baseNow + i * 70_000
      );
    }

    const pubHex = fw.getAuditorPublicKeyHex();

    // 1. Mutate amount on receipt #2
    const mutatedAmount = fw.getReceipts();
    mutatedAmount[1].body.amountAtomic = 99_000_000;
    const report1 = verifyAuditReceiptChain(mutatedAmount, pubHex);
    expect(report1.valid).toBe(false);
    expect(report1.issues.some((iss) => iss.seq === 2 && iss.field === "receiptHash")).toBe(true);
    expect(report1.issues.some((iss) => iss.seq === 2 && iss.field === "signature")).toBe(true);

    // 2. Break hash-chain link on receipt #3
    const brokenLink = fw.getReceipts();
    brokenLink[2].body.prevHash = "ff".repeat(32);
    const report2 = verifyAuditReceiptChain(brokenLink, pubHex);
    expect(report2.valid).toBe(false);
    expect(report2.issues.some((iss) => iss.seq === 3 && iss.field === "prevHash")).toBe(true);

    // 3. Delete receipt #2 (sequence & link break)
    const deletedMiddle = fw.getReceipts();
    deletedMiddle.splice(1, 1);
    const report3 = verifyAuditReceiptChain(deletedMiddle, pubHex);
    expect(report3.valid).toBe(false);
    expect(report3.issues.some((iss) => iss.field === "sequence")).toBe(true);

    // 4. Verify against a different auditor public key -> rejected
    const wrongKey = generateAuditorKeypair();
    const report4 = verifyAuditReceiptChain(fw.getReceipts(), wrongKey.publicKeyHex);
    expect(report4.valid).toBe(false);
    expect(report4.issues.some((iss) => iss.field === "publicKey")).toBe(true);
    expect(report4.issues.some((iss) => iss.field === "signature")).toBe(true);
  });
});
