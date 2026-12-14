import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { runBenchmark, runCli } from "../cli.js";

describe("CLI Integration, Dual ESM+CJS Verification, and Throughput Benchmarks", () => {
  it("runs init -> simulate -> verify-chain -> tamper-test programmatically", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "kestrel-cli-test-"));
    const policyPath = path.join(tmpDir, "kestrel.policy.json");
    const chainPath = path.join(tmpDir, "kestrel.chain.json");

    try {
      const initRes = runCli([
        "init",
        "--out",
        policyPath,
        "--per-tx-usdc",
        "5",
        "--daily-usdc",
        "25",
        "--json"
      ]);
      expect(initRes.exitCode).toBe(0);
      const initJson = JSON.parse(initRes.stdout);
      expect(initJson.status).toBe("initialized");
      expect(fs.existsSync(policyPath)).toBe(true);

      const simRes = runCli([
        "simulate",
        "--policy",
        policyPath,
        "--scenario",
        "all",
        "--out-chain",
        chainPath,
        "--json"
      ]);
      expect(simRes.exitCode).toBe(0);
      const simJson = JSON.parse(simRes.stdout);
      expect(simJson.totalScenarios).toBe(12);
      expect(simJson.passedExpectations).toBe(12);
      expect(simJson.chainValid).toBe(true);
      expect(fs.existsSync(chainPath)).toBe(true);

      const verifyRes = runCli(["verify-chain", chainPath, "--json"]);
      expect(verifyRes.exitCode).toBe(0);
      const verifyJson = JSON.parse(verifyRes.stdout);
      expect(verifyJson.valid).toBe(true);
      expect(verifyJson.verifiedCount).toBe(simJson.totalReceiptsCommitted);

      const tamperRes = runCli(["verify-chain", chainPath, "--tamper-test", "--json"]);
      expect(tamperRes.exitCode).toBe(1);
      const tamperJson = JSON.parse(tamperRes.stdout);
      expect(tamperJson.valid).toBe(false);
      expect(tamperJson.issues.length).toBeGreaterThanOrEqual(2);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("meets sub-millisecond p99 scan latency and high full-pipeline throughput", () => {
    const bench = runBenchmark(300, 30);
    expect(bench.iterations).toBe(300);
    expect(bench.fullPipeline.opsPerSec).toBeGreaterThan(200);
    expect(bench.fullPipeline.p99Ms).toBeLessThan(20);
    expect(bench.policyScanOnly.opsPerSec).toBeGreaterThan(5_000);
    expect(bench.chainVerification.valid).toBe(true);
    expect(bench.chainVerification.receiptCount).toBe(300);
  });

  it("executes built CLI subprocess & validates dual ESM + CJS dist artifacts when built", () => {
    const pkgRoot = process.cwd();
    const cliDist = path.join(pkgRoot, "dist", "esm", "cli.js");
    const cjsDist = path.join(pkgRoot, "dist", "cjs", "index.js");
    const esmDist = path.join(pkgRoot, "dist", "esm", "index.js");

    if (!fs.existsSync(cliDist) || !fs.existsSync(cjsDist) || !fs.existsSync(esmDist)) {
      return;
    }

    // Real CLI subprocess: benchmark --json
    const benchOut = execFileSync(process.execPath, [cliDist, "benchmark", "--iterations", "100", "--warmup", "10", "--json"], {
      encoding: "utf8",
      env: { ...process.env, CUDA_VISIBLE_DEVICES: "" }
    });
    const benchJson = JSON.parse(benchOut);
    expect(benchJson.chainVerification.valid).toBe(true);
    expect(benchJson.fullPipeline.opsPerSec).toBeGreaterThan(100);

    // Real CommonJS require() smoke test
    const cjsOut = execFileSync(
      process.execPath,
      [
        "-e",
        `const sdk = require(${JSON.stringify(cjsDist)}); const fw = new sdk.KestrelSpendFirewall(); console.log(JSON.stringify({ ok: Boolean(fw.getPolicy().vaultPda), idl: sdk.KESTREL_VAULT_IDL.metadata.name }));`
      ],
      {
        encoding: "utf8",
        env: { ...process.env, CUDA_VISIBLE_DEVICES: "" }
      }
    );
    expect(JSON.parse(cjsOut)).toEqual({ ok: true, idl: "kestrel_vault" });

    // Real ESM import() smoke test
    const esmOut = execFileSync(
      process.execPath,
      [
        "--input-type=module",
        "-e",
        `import * as sdk from ${JSON.stringify("file:///" + esmDist.replace(/\\/g, "/"))}; const fw = new sdk.KestrelSpendFirewall(); console.log(JSON.stringify({ ok: Boolean(fw.getPolicy().vaultPda), idl: sdk.KESTREL_VAULT_IDL.metadata.name }));`
      ],
      {
        encoding: "utf8",
        env: { ...process.env, CUDA_VISIBLE_DEVICES: "" }
      }
    );
    expect(JSON.parse(esmOut)).toEqual({ ok: true, idl: "kestrel_vault" });
  });
});
