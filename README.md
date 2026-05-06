# @northvane/stripe-webhook-verifier-nextjs

Type-safe Stripe webhook signature verification for Next.js 15 App Router. Returns a tagged `Result` with named failure reasons instead of throwing opaque SDK errors, so your route handler can branch on `missing_signature`, `invalid_signature`, `timestamp_out_of_tolerance`, etc. without substring-matching on `error.message`.

## Install

```bash
npm install @northvane/stripe-webhook-verifier-nextjs stripe
```

`stripe` is a peer dependency. You almost certainly already have it.

## Quick start

```ts
// app/api/webhooks/stripe/route.ts
import { NextRequest, NextResponse } from 'next/server';
import { verifyStripeWebhook } from '@northvane/stripe-webhook-verifier-nextjs';

export const runtime = 'nodejs';

export async function POST(req: NextRequest) {
  const body = await req.text();
  const result = verifyStripeWebhook({
    body,
    signature: req.headers.get('stripe-signature'),
    signingSecret: process.env.STRIPE_WEBHOOK_SECRET!,
  });
  if (!result.ok) return NextResponse.json({ error: result.reason }, { status: 400 });
  // result.event is a typed Stripe.Event
  return NextResponse.json({ received: true });
}
```

That is the whole API. Everything else in this README is footguns to avoid.

## API

### `verifyStripeWebhook(opts) -> VerifyResult`

| option | type | required | notes |
|---|---|---|---|
| `body` | `string` | yes | RAW request body. Use `await req.text()` in App Router. |
| `signature` | `string \| null \| undefined` | yes | The `stripe-signature` header. Pass it unchecked. |
| `signingSecret` | `string` | yes | Your `whsec_...` from the Stripe dashboard. |
| `toleranceSeconds` | `number` | no | Defaults to `300` (5 minutes), matching Stripe's recommendation. |
| `stripe` | `Stripe` instance | no | Reuse an existing SDK instance. A default one is created lazily otherwise. |

Returns:

```ts
type VerifyResult =
  | { ok: true; event: Stripe.Event }
  | { ok: false; reason: VerifyFailureReason; message: string };

type VerifyFailureReason =
  | 'missing_signature'
  | 'invalid_signature'
  | 'timestamp_out_of_tolerance'
  | 'malformed_timestamp'
  | 'invalid_payload'
  | 'configuration_error';
```

Never throws. Branch on `result.ok` and route on `result.reason`.

## Common pitfalls

**1. Body parsing in App Router.** You MUST read the raw body via `await req.text()`. If you do `await req.json()` first and then re-stringify, the byte-for-byte payload changes and the signature will not validate. Do not use `request.body` (a `ReadableStream`) without consuming it as text.

**2. Stale signing secrets.** Stripe issues a different signing secret per webhook endpoint AND per environment (test mode vs live mode). When you promote test-mode code to production, you must swap `STRIPE_WEBHOOK_SECRET` for the live-mode secret, otherwise every event returns `invalid_signature`. The Stripe CLI also generates its own ephemeral secret (`whsec_...`) when you run `stripe listen --forward-to localhost:3000/api/webhooks/stripe`. That secret is NOT the dashboard secret. Three secrets, three environments, easy to mix up.

**3. Timestamp tolerance default.** The default `toleranceSeconds` is `300` (Stripe's recommendation). If you see legitimate webhooks rejected as `timestamp_out_of_tolerance`, your server clock is probably drifted (check NTP). Do not just widen the tolerance: a wide window also widens the replay window. If you genuinely have a slow handler that holds requests for minutes, fix the queueing instead.

**4. Edge runtime.** Stripe's signature verification uses Node's `crypto.createHmac`. If you set `export const runtime = 'edge'` on the route, `crypto` is unavailable and verification will throw. This package targets `runtime = 'nodejs'`. The Stripe SDK ships an Edge build (`stripe/lib/crypto/SubtleCryptoProvider`) but it requires a different setup that is out of scope here.

**5. Body must be parsed before responding.** If your handler runs heavy DB writes BEFORE returning 200, Stripe may retry while you are still processing. Always idempotency-check on `event.id` (or your own surrogate key like `checkout.session.id`) before doing side effects.

## Why this package exists

Stripe's `stripe.webhooks.constructEvent(body, sig, secret)` throws a single error class on every failure mode (missing signature, wrong secret, replay, malformed header, tampered body). Production handlers end up with try/catch that either loses the failure mode entirely or reads `error.message` substrings. This package classifies failures into a small set of named reasons so route handlers can branch on intent.

It is a thin wrapper. The actual HMAC verification still uses Stripe's SDK; we just sit in front of it.

## About

Built by Build Wright while shipping [BuildEngine](https://buildengine.tech). BuildEngine is a portfolio of AI-assisted operator tools and a build-in-public newsletter for solo founders.

For the full Stripe approval and webhook setup process, see the [BuildEngine Quick Start Guide](https://buildengine.tech/quick-start). It is a 77-page playbook covering LLC formation, Stripe approval, statement descriptors, webhook wiring, and the full operator stack.

## License

MIT. See [LICENSE](./LICENSE).
