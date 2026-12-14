import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type {
  AuditorKeyMaterial,
  ChainVerificationIssue,
  ChainVerificationReport,
  ReceiptBody,
  ReceiptChainBundle,
  SignedAuditReceipt,
  SolanaInstructionPreview,
  ThreatSignal
} from "./types.js";

/** Genesis link hash for receipt sequence #1 (32 zero bytes in hex). */
export const GENESIS_HASH = "0".repeat(64);

/** ASN.1 SPKI DER prefix for a raw 32-byte Ed25519 public key (RFC 8410). */
const ED25519_SPKI_DER_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

/** Deterministic sorted-key canonical JSON serializer (omits undefined object keys). */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item === undefined ? null : item)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const sortedKeys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return `{${sortedKeys
    .map((key) => `${JSON.stringify(key)}:${canonicalJson(obj[key])}`)
    .join(",")}}`;
}

export function sha256Hex(payload: string | Buffer): string {
  return crypto.createHash("sha256").update(payload).digest("hex");
}

/** Generates a fresh Ed25519 keypair for signing append-only audit receipts. */
export function generateAuditorKeypair(): AuditorKeyMaterial {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const spkiDer = publicKey.export({ type: "spki", format: "der" });
  const publicKeyHex = Buffer.from(spkiDer).subarray(-32).toString("hex");
  return { publicKeyPem, privateKeyPem, publicKeyHex };
}

/**
 * Reconstructs a Node.js Ed25519 KeyObject from either a SPKI PEM string
 * or a raw 32-byte (64 hex char) Ed25519 public key.
 */
export function loadEd25519PublicKey(publicKeyPemOrHex: string): {
  keyObject: crypto.KeyObject;
  publicKeyHex: string;
} {
  const trimmed = publicKeyPemOrHex.trim();
  if (trimmed.includes("BEGIN PUBLIC KEY")) {
    const keyObject = crypto.createPublicKey(trimmed);
    const spkiDer = keyObject.export({ type: "spki", format: "der" });
    const publicKeyHex = Buffer.from(spkiDer).subarray(-32).toString("hex");
    return { keyObject, publicKeyHex };
  }
  const cleanHex = trimmed.startsWith("0x") ? trimmed.slice(2) : trimmed;
  if (!/^[0-9a-fA-F]{64}$/.test(cleanHex)) {
    throw new Error("Ed25519 public key must be a valid SPKI PEM or 64-character hex string.");
  }
  const rawPub = Buffer.from(cleanHex, "hex");
  const der = Buffer.concat([ED25519_SPKI_DER_PREFIX, rawPub]);
  const keyObject = crypto.createPublicKey({ key: der, format: "der", type: "spki" });
  return { keyObject, publicKeyHex: cleanHex.toLowerCase() };
}

export function hashReceiptBody(body: ReceiptBody): string {
  return sha256Hex(canonicalJson(body));
}

export function signAuditReceipt(params: {
  body: ReceiptBody;
  threatSignals: ThreatSignal[];
  solanaPreview: SolanaInstructionPreview;
  keyMaterial: AuditorKeyMaterial;
  privateKeyObject?: crypto.KeyObject;
}): SignedAuditReceipt {
  const receiptHash = hashReceiptBody(params.body);
  const privateKey =
    params.privateKeyObject ?? crypto.createPrivateKey(params.keyMaterial.privateKeyPem);
  const signature = crypto.sign(null, Buffer.from(receiptHash, "hex"), privateKey);

  return {
    body: params.body,
    receiptHash,
    signatureBase64: signature.toString("base64"),
    auditorPublicKeyHex: params.keyMaterial.publicKeyHex,
    threatSignals: params.threatSignals,
    solanaPreview: params.solanaPreview
  };
}

/**
 * Standalone cryptographic verifier for an append-only Kestrel receipt chain.
 * Requires ONLY the auditor's public key (PEM or 32-byte hex) — zero private keys needed.
 */
export function verifyAuditReceiptChain(
  receipts: SignedAuditReceipt[],
  publicKeyPemOrHex: string
): ChainVerificationReport {
  const { keyObject, publicKeyHex } = loadEd25519PublicKey(publicKeyPemOrHex);
  const issues: ChainVerificationIssue[] = [];
  let verifiedCount = 0;

  for (let idx = 0; idx < receipts.length; idx++) {
    const receipt = receipts[idx];
    const expectedSeq = idx + 1;
    const expectedPrevHash = idx === 0 ? GENESIS_HASH : receipts[idx - 1].receiptHash;
    let receiptOk = true;

    if (receipt.body.seq !== expectedSeq) {
      receiptOk = false;
      issues.push({
        seq: receipt.body.seq,
        field: "sequence",
        expected: String(expectedSeq),
        actual: String(receipt.body.seq),
        message: `Sequence discontinuity at index ${idx}: expected #${expectedSeq}, got #${receipt.body.seq}.`
      });
    }

    if (receipt.body.prevHash !== expectedPrevHash) {
      receiptOk = false;
      issues.push({
        seq: receipt.body.seq,
        field: "prevHash",
        expected: expectedPrevHash,
        actual: receipt.body.prevHash,
        message: `Broken SHA-256 hash-chain link at receipt #${receipt.body.seq}.`
      });
    }

    if (receipt.auditorPublicKeyHex.toLowerCase() !== publicKeyHex) {
      receiptOk = false;
      issues.push({
        seq: receipt.body.seq,
        field: "publicKey",
        expected: publicKeyHex,
        actual: receipt.auditorPublicKeyHex,
        message: `Auditor public key mismatch at receipt #${receipt.body.seq}.`
      });
    }

    const recomputedHash = hashReceiptBody(receipt.body);
    if (recomputedHash !== receipt.receiptHash) {
      receiptOk = false;
      issues.push({
        seq: receipt.body.seq,
        field: "receiptHash",
        expected: recomputedHash,
        actual: receipt.receiptHash,
        message: `Payload tampering detected at receipt #${receipt.body.seq}: recomputed SHA-256 differs from committed receiptHash.`
      });
    }

    let sigValid = false;
    try {
      const sigBuf = Buffer.from(receipt.signatureBase64, "base64");
      sigValid = crypto.verify(null, Buffer.from(recomputedHash, "hex"), keyObject, sigBuf);
    } catch {
      sigValid = false;
    }

    if (!sigValid) {
      receiptOk = false;
      issues.push({
        seq: receipt.body.seq,
        field: "signature",
        expected: `Valid Ed25519 signature by ${publicKeyHex.slice(0, 16)}...`,
        actual: `${receipt.signatureBase64.slice(0, 24)}...`,
        message: `Invalid Ed25519 signature at receipt #${receipt.body.seq}.`
      });
    }

    if (receiptOk) {
      verifiedCount += 1;
    }
  }

  return {
    valid: issues.length === 0,
    verifiedCount,
    totalReceipts: receipts.length,
    auditorPublicKeyHex: publicKeyHex,
    headHash: receipts.length > 0 ? receipts[receipts.length - 1].receiptHash : GENESIS_HASH,
    checkedAtIso: new Date().toISOString(),
    issues
  };
}

export function createReceiptChainBundle(params: {
  vaultPda: string;
  programId: string;
  auditorPublicKeyHex: string;
  auditorPublicKeyPem?: string;
  receipts: SignedAuditReceipt[];
}): ReceiptChainBundle {
  return {
    schemaVersion: 1,
    exportedAtIso: new Date().toISOString(),
    vaultPda: params.vaultPda,
    programId: params.programId,
    auditorPublicKeyHex: params.auditorPublicKeyHex,
    auditorPublicKeyPem: params.auditorPublicKeyPem,
    receipts: params.receipts
  };
}

export function writeJsonAtomically(filePath: string, data: unknown): void {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tempPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tempPath, JSON.stringify(data, null, 2) + "\n", {
    encoding: "utf8",
    mode: 0o600
  });
  fs.renameSync(tempPath, filePath);
}

export function readReceiptChainBundle(filePath: string): ReceiptChainBundle {
  const raw = fs.readFileSync(filePath, "utf8");
  const parsed = JSON.parse(raw) as Partial<ReceiptChainBundle>;
  if (
    !parsed ||
    parsed.schemaVersion !== 1 ||
    !Array.isArray(parsed.receipts) ||
    typeof parsed.auditorPublicKeyHex !== "string"
  ) {
    throw new Error(`Invalid Kestrel receipt chain file: ${filePath}`);
  }
  return parsed as ReceiptChainBundle;
}
