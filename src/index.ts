/**
 * @northvane/stripe-webhook-verifier-nextjs
 *
 * Verify Stripe webhook signatures with a typed Result return value
 * instead of try/catch on opaque SDK errors. Designed for Next.js 15 App
 * Router (where you read the raw body via `await req.text()`), but the
 * verifier itself is framework-agnostic and works with any handler that
 * can hand it a raw body string + the `stripe-signature` header.
 *
 * The Stripe SDK's own `webhooks.constructEvent` throws on every failure
 * with a single error class; consumers either lose the failure mode in
 * the catch or have to substring-match on `error.message`. This wrapper
 * classifies failures into named `reason` codes so route handlers can
 * branch on them deliberately.
 */

import Stripe from 'stripe';

/** Default tolerance for signature timestamp drift. Matches Stripe's recommendation. */
export const DEFAULT_TOLERANCE_SECONDS = 300;

export type VerifyFailureReason =
  /** No `stripe-signature` header was provided on the request. */
  | 'missing_signature'
  /** The signature header was present but did not validate against the body + secret. */
  | 'invalid_signature'
  /** The signature timestamp drifted outside `toleranceSeconds`. Likely a replay or clock skew. */
  | 'timestamp_out_of_tolerance'
  /** The signature header lacked a parseable `t=...` component. */
  | 'malformed_timestamp'
  /** The body was not valid JSON or was otherwise unparseable. */
  | 'invalid_payload'
  /** A required option (signing secret, body, etc.) was empty or undefined. */
  | 'configuration_error';

export type VerifyResult =
  | { ok: true; event: Stripe.Event }
  | { ok: false; reason: VerifyFailureReason; message: string };

export interface VerifyStripeWebhookOptions {
  /**
   * The RAW request body as a string. Must NOT be JSON-parsed first.
   * In Next.js 15 App Router: `const body = await req.text();`
   */
  body: string;
  /**
   * The value of the `stripe-signature` header. Pass `null`/`undefined`
   * unchecked; the verifier returns `missing_signature` rather than throwing.
   */
  signature: string | null | undefined;
  /**
   * Your webhook signing secret from the Stripe dashboard (starts with `whsec_`).
   * Read from an environment variable; never hardcode.
   */
  signingSecret: string;
  /**
   * Tolerance in seconds for the timestamp inside the signature. Defaults
   * to 300 seconds (5 minutes), matching Stripe's documented recommendation.
   */
  toleranceSeconds?: number;
  /**
   * An existing Stripe SDK instance to reuse. If omitted, a default instance
   * is constructed lazily with a placeholder API key. The verifier does not
   * make any outbound Stripe API calls (signature checking is purely local
   * HMAC), so the placeholder key is safe.
   */
  stripe?: Stripe;
}

/**
 * Verify the signature on a Stripe webhook request.
 *
 * Returns a tagged `VerifyResult`. Never throws.
 *
 * Example (Next.js 15 App Router):
 * ```ts
 * import { NextRequest, NextResponse } from 'next/server';
 * import { verifyStripeWebhook } from '@northvane/stripe-webhook-verifier-nextjs';
 *
 * export const runtime = 'nodejs';
 *
 * export async function POST(req: NextRequest) {
 *   const body = await req.text();
 *   const signature = req.headers.get('stripe-signature');
 *   const result = verifyStripeWebhook({
 *     body,
 *     signature,
 *     signingSecret: process.env.STRIPE_WEBHOOK_SECRET!,
 *   });
 *   if (!result.ok) {
 *     return NextResponse.json({ error: result.reason }, { status: 400 });
 *   }
 *   // result.event is a typed Stripe.Event
 *   return NextResponse.json({ received: true });
 * }
 * ```
 */
export function verifyStripeWebhook(opts: VerifyStripeWebhookOptions): VerifyResult {
  if (!opts.signature) {
    return {
      ok: false,
      reason: 'missing_signature',
      message: 'Missing stripe-signature header on the request.',
    };
  }
  if (!opts.signingSecret) {
    return {
      ok: false,
      reason: 'configuration_error',
      message: 'signingSecret is empty or undefined. Set it from your environment.',
    };
  }
  if (typeof opts.body !== 'string') {
    return {
      ok: false,
      reason: 'configuration_error',
      message: 'body must be the raw request string. Use `await req.text()` in App Router.',
    };
  }

  const tolerance = opts.toleranceSeconds ?? DEFAULT_TOLERANCE_SECONDS;
  const stripe = opts.stripe ?? getDefaultStripe();

  try {
    const event = stripe.webhooks.constructEvent(
      opts.body,
      opts.signature,
      opts.signingSecret,
      tolerance,
    );
    return { ok: true, event };
  } catch (err) {
    return classifyError(err);
  }
}

/**
 * Map an underlying SDK error to one of our named failure reasons.
 *
 * The Stripe SDK throws `StripeSignatureVerificationError` with English
 * messages. We match conservatively on the most specific patterns first
 * and fall back to `invalid_signature` for anything else, since the
 * majority of unmapped failure modes ARE signature mismatches.
 *
 * Notably we do NOT broad-match the substring "payload": Stripe's
 * signature-mismatch message literally reads "No signatures found
 * matching the expected signature for payload", which contains "payload"
 * but is a signature failure, not a payload-parse failure.
 */
function classifyError(err: unknown): VerifyResult {
  const message = err instanceof Error ? err.message : String(err);
  const lower = message.toLowerCase();

  if (lower.includes('outside the tolerance')) {
    return { ok: false, reason: 'timestamp_out_of_tolerance', message };
  }
  if (lower.includes('unable to extract timestamp')) {
    return { ok: false, reason: 'malformed_timestamp', message };
  }
  return { ok: false, reason: 'invalid_signature', message };
}

let _defaultStripe: Stripe | undefined;

function getDefaultStripe(): Stripe {
  if (!_defaultStripe) {
    // The Stripe SDK requires an API key on construction but does not
    // validate its format. Webhook signature verification is purely
    // local HMAC; no Stripe API call is made. The placeholder key
    // below is therefore safe and never leaves the process.
    _defaultStripe = new Stripe('sk_placeholder_for_offline_verify_only');
  }
  return _defaultStripe;
}

/** Test seam: replace the cached Stripe instance with a mock. */
export function __setStripeForTests(stripe: Stripe | undefined): void {
  _defaultStripe = stripe;
}
