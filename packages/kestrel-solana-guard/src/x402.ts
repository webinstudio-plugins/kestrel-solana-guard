import { LAMPORTS_PER_SOL, MICRO_USDC_PER_USDC, type KestrelSpendFirewall } from "./firewall.js";
import type {
  AssetKind,
  PolicyEvaluationResult,
  SpendIntentInput,
  SpendPolicyConfig,
  X402Challenge
} from "./types.js";

export interface X402GateConfig {
  firewall: KestrelSpendFirewall;
  merchantPubkey: string;
  merchantLabel: string;
  /** Default resource price in atomic units (micro-USDC for USDC, lamports for SOL) */
  priceAtomic: number;
  asset?: AssetKind;
  resourceName: string;
  targetProgramId?: string;
}

/** Structural Express-compatible request interface (zero Express runtime dependency). */
export interface ExpressLikeRequest {
  originalUrl?: string;
  url?: string;
  header?: (name: string) => string | undefined;
  headers?: Record<string, string | string[] | undefined>;
  kestrelEvaluation?: PolicyEvaluationResult;
}

/** Structural Express-compatible response interface (zero Express runtime dependency). */
export interface ExpressLikeResponse {
  setHeader(name: string, value: string): unknown;
  status(code: number): ExpressLikeResponse;
  json(body: unknown): unknown;
}

export type ExpressLikeNext = (err?: unknown) => void;

export interface X402EvaluationOutcome {
  status: 200 | 400 | 402 | 403;
  headers: Record<string, string>;
  body?: Record<string, unknown>;
  evaluation?: PolicyEvaluationResult;
}

function formatPriceDisplay(asset: AssetKind, priceAtomic: number): string {
  if (asset === "SOL") {
    return `${(priceAtomic / LAMPORTS_PER_SOL).toFixed(4)} SOL`;
  }
  return `${(priceAtomic / MICRO_USDC_PER_USDC).toFixed(2)} USDC`;
}

export function buildX402Challenge(
  config: X402GateConfig,
  policy: SpendPolicyConfig
): X402Challenge {
  const asset: AssetKind = config.asset ?? "USDC";
  return {
    protocol: "x402",
    scheme: asset === "SOL" ? "exact-solana-sol" : "exact-solana-usdc",
    network: policy.cluster,
    programId: policy.programId,
    vaultPda: policy.vaultPda,
    asset,
    usdcMint: policy.usdcMint,
    merchantPubkey: config.merchantPubkey,
    merchantLabel: config.merchantLabel,
    amountAtomic: config.priceAtomic,
    amountDisplay: formatPriceDisplay(asset, config.priceAtomic),
    resource: config.resourceName,
    requiredHeader: "X-Kestrel-Intent"
  };
}

/**
 * Core HTTP 402 ("x402") evaluation engine used by both Express middleware and Fetch handlers.
 *
 * Protocol flow:
 * 1. Missing `X-Kestrel-Intent` header -> HTTP 402 Payment Required with Solana USDC/SOL quote.
 * 2. Invalid JSON header -> HTTP 400 Bad Request.
 * 3. Valid JSON -> Deterministic KestrelSpendFirewall check (caps, allowlist, velocity, freeze, prompt-injection).
 * 4. Approved -> HTTP 200 + `X-Kestrel-Receipt-Hash` & `X-Kestrel-Signature` attestation headers.
 * 5. Blocked -> HTTP 403 Forbidden + signed rejection receipt & threat telemetry.
 */
export function evaluateX402Request(
  rawIntentHeader: string | null | undefined,
  endpoint: string,
  config: X402GateConfig
): X402EvaluationOutcome {
  const asset: AssetKind = config.asset ?? "USDC";
  const policy = config.firewall.getPolicy();

  if (!rawIntentHeader) {
    const challenge = buildX402Challenge(config, policy);
    return {
      status: 402,
      headers: {
        "X-Payment-Required": JSON.stringify(challenge)
      },
      body: {
        error: "PAYMENT_REQUIRED",
        message: `x402 payment of ${challenge.amountDisplay} required for ${config.resourceName}.`,
        challenge
      }
    };
  }

  let parsed: Partial<SpendIntentInput>;
  try {
    parsed = JSON.parse(rawIntentHeader) as Partial<SpendIntentInput>;
  } catch {
    return {
      status: 400,
      headers: {},
      body: {
        error: "INVALID_X402_INTENT",
        message: "Header X-Kestrel-Intent must be valid JSON."
      }
    };
  }

  const intentAsset: AssetKind = parsed.asset ?? asset;
  const intent: SpendIntentInput = {
    agentId:
      typeof parsed.agentId === "string" && parsed.agentId.trim().length > 0
        ? parsed.agentId.trim()
        : "x402-agent",
    protocol: "x402",
    merchantPubkey: parsed.merchantPubkey ?? config.merchantPubkey,
    merchantLabel: parsed.merchantLabel ?? config.merchantLabel,
    targetProgramId: parsed.targetProgramId ?? config.targetProgramId,
    endpoint,
    asset: intentAsset,
    amountMicroUsdc:
      intentAsset === "USDC"
        ? typeof parsed.amountMicroUsdc === "number"
          ? parsed.amountMicroUsdc
          : config.priceAtomic
        : undefined,
    amountLamports:
      intentAsset === "SOL"
        ? typeof parsed.amountLamports === "number"
          ? parsed.amountLamports
          : config.priceAtomic
        : undefined,
    memo:
      typeof parsed.memo === "string"
        ? parsed.memo
        : `x402 payment for ${config.resourceName}`,
    rawPromptContext:
      typeof parsed.rawPromptContext === "string" ? parsed.rawPromptContext : undefined,
    toolArgs: parsed.toolArgs,
    nonce: typeof parsed.nonce === "number" ? parsed.nonce : undefined
  };

  const evaluation = config.firewall.evaluateSpendIntent(intent);
  const headers: Record<string, string> = {
    "X-Kestrel-Decision": evaluation.decision,
    "X-Kestrel-Receipt-Seq": String(evaluation.receipt.body.seq),
    "X-Kestrel-Receipt-Hash": evaluation.receipt.receiptHash,
    "X-Kestrel-Signature": evaluation.receipt.signatureBase64,
    "X-Kestrel-Vault-Pda": evaluation.solanaPreview.vaultPda
  };

  if (evaluation.decision === "BLOCKED") {
    return {
      status: 403,
      headers,
      evaluation,
      body: {
        error: "POLICY_BLOCKED",
        reasonCode: evaluation.reasonCode,
        summary: evaluation.summary,
        threatSignals: evaluation.threatSignals,
        receipt: evaluation.receipt,
        solanaPreview: evaluation.solanaPreview
      }
    };
  }

  return {
    status: 200,
    headers,
    evaluation
  };
}

function readExpressHeader(req: ExpressLikeRequest, name: string): string | undefined {
  if (typeof req.header === "function") {
    return req.header(name);
  }
  if (!req.headers) return undefined;
  const val = req.headers[name.toLowerCase()] ?? req.headers[name];
  return Array.isArray(val) ? val[0] : val;
}

/**
 * Drop-in Express 4/5 x402 payment firewall middleware.
 * Zero runtime dependency on `express`.
 */
export function createExpressX402Middleware(config: X402GateConfig) {
  return (req: ExpressLikeRequest, res: ExpressLikeResponse, next: ExpressLikeNext): void => {
    const rawHeader = readExpressHeader(req, "x-kestrel-intent");
    const endpoint = req.originalUrl ?? req.url ?? "/";
    const outcome = evaluateX402Request(rawHeader, endpoint, config);

    for (const [k, v] of Object.entries(outcome.headers)) {
      res.setHeader(k, v);
    }

    if (outcome.status !== 200) {
      res.status(outcome.status).json(outcome.body);
      return;
    }

    req.kestrelEvaluation = outcome.evaluation;
    next();
  };
}

/**
 * Drop-in Web Fetch API x402 handler for Next.js App Router, Hono, Cloudflare Workers,
 * Deno, Bun, and Node 18+/24 native `Request`/`Response`.
 */
export function createFetchX402Handler(
  config: X402GateConfig,
  onApproved: (
    request: Request,
    evaluation: PolicyEvaluationResult
  ) => Response | Promise<Response>
): (request: Request) => Promise<Response> {
  return async (request: Request): Promise<Response> => {
    const rawHeader = request.headers.get("x-kestrel-intent");
    const url = new URL(request.url, "http://localhost");
    const outcome = evaluateX402Request(rawHeader, url.pathname + url.search, config);

    if (outcome.status !== 200 || !outcome.evaluation) {
      return new Response(JSON.stringify(outcome.body), {
        status: outcome.status,
        headers: {
          "content-type": "application/json; charset=utf-8",
          ...outcome.headers
        }
      });
    }

    const upstream = await onApproved(request, outcome.evaluation);
    const mergedHeaders = new Headers(upstream.headers);
    for (const [k, v] of Object.entries(outcome.headers)) {
      mergedHeaders.set(k, v);
    }
    return new Response(upstream.body, {
      status: upstream.status,
      statusText: upstream.statusText,
      headers: mergedHeaders
    });
  };
}

export interface AgentX402FetchOptions {
  agentId: string;
  memo?: string;
  rawPromptContext?: string;
  toolArgs?: Record<string, unknown>;
  /** Override merchant pubkey (useful for testing redirect defenses) */
  overrideMerchantPubkey?: string;
  /** Optional custom fetch implementation (defaults to globalThis.fetch) */
  fetchImpl?: typeof fetch;
  init?: RequestInit;
}

/**
 * Agent-side Fetch wrapper that performs the automatic x402 handshake:
 * 1. Requests resource without payment header -> inspects `402 Payment Required` challenge.
 * 2. Re-sends request with structured `X-Kestrel-Intent` header.
 * 3. Returns the final `200 OK` or `403 Policy Blocked` Response with parsed challenge metadata.
 */
export async function fetchWithKestrelX402(
  url: string,
  options: AgentX402FetchOptions
): Promise<{
  response: Response;
  challenge?: X402Challenge;
  attempts: number;
}> {
  const fetcher = options.fetchImpl ?? globalThis.fetch;
  const firstRes = await fetcher(url, options.init);

  if (firstRes.status !== 402) {
    return { response: firstRes, attempts: 1 };
  }

  let challenge: X402Challenge | undefined;
  const headerChallenge = firstRes.headers.get("x-payment-required");
  if (headerChallenge) {
    challenge = JSON.parse(headerChallenge) as X402Challenge;
  } else {
    const body = (await firstRes.json()) as { challenge?: X402Challenge };
    challenge = body.challenge;
  }

  if (!challenge) {
    return { response: firstRes, attempts: 1 };
  }

  const intentPayload: Partial<SpendIntentInput> = {
    agentId: options.agentId,
    protocol: "x402",
    merchantPubkey: options.overrideMerchantPubkey ?? challenge.merchantPubkey,
    merchantLabel: challenge.merchantLabel,
    asset: challenge.asset,
    amountMicroUsdc: challenge.asset === "USDC" ? challenge.amountAtomic : undefined,
    amountLamports: challenge.asset === "SOL" ? challenge.amountAtomic : undefined,
    memo: options.memo ?? `x402 payment for ${challenge.resource}`,
    rawPromptContext: options.rawPromptContext,
    toolArgs: options.toolArgs
  };

  const retryHeaders = new Headers(options.init?.headers);
  retryHeaders.set("X-Kestrel-Intent", JSON.stringify(intentPayload));

  const secondRes = await fetcher(url, {
    ...options.init,
    headers: retryHeaders
  });

  return {
    response: secondRes,
    challenge,
    attempts: 2
  };
}
