import express from "express";
import {
  KestrelSpendFirewall,
  KESTREL_PROGRAM_ID,
  REFERENCE_KEYS,
  createExpressX402Middleware
} from "../../dist/esm/index.js";

const app = express();
app.use(express.json());

const firewall = new KestrelSpendFirewall({
  policy: {
    vaultName: "Superteam Korea Demo Agent Vault",
    perTxCapMicroUsdc: 5_000_000, // 5.00 USDC
    dailyCapMicroUsdc: 25_000_000, // 25.00 USDC
    perTxCapLamports: 250_000_000, // 0.25 SOL
    dailyCapLamports: 1_500_000_000 // 1.50 SOL
  }
});

const heliusGate = createExpressX402Middleware({
  firewall,
  merchantPubkey: REFERENCE_KEYS.heliusMerchant,
  merchantLabel: "Helius Solana Priority Fee Oracle (x402)",
  priceAtomic: 1_500_000, // 1.50 USDC
  asset: "USDC",
  resourceName: "solana-priority-fee-oracle",
  targetProgramId: KESTREL_PROGRAM_ID.toBase58()
});

app.get("/api/x402/priority-fees", heliusGate, (req, res) => {
  res.json({
    ok: true,
    cluster: "solana-devnet",
    recommendedMicroLamports: 15_000,
    receiptHash: req.kestrelEvaluation?.receipt.receiptHash,
    receiptPda: req.kestrelEvaluation?.solanaPreview.receiptPda
  });
});

app.get("/api/kestrel/audit", (_req, res) => {
  res.json({
    policy: firewall.getPolicy(),
    verification: firewall.verifyChain(),
    receipts: firewall.getReceipts()
  });
});

const port = Number(process.env.PORT ?? 4020);
app.listen(port, () => {
  console.log(`Kestrel Express x402 server listening on http://localhost:${port}`);
  console.log(`PolicyVault PDA: ${firewall.getPolicy().vaultPda}`);
});
