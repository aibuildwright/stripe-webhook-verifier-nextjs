import { afterEach, describe, expect, it } from 'vitest';
import { createHmac } from 'node:crypto';
import {
  DEFAULT_TOLERANCE_SECONDS,
  __setStripeForTests,
  verifyStripeWebhook,
} from './index.js';

const SIGNING_SECRET = 'whsec_test_secret_for_unit_tests_only';

/**
 * Build a Stripe-format signature header for a given payload + secret + timestamp.
 * Header format: `t=<unix>,v1=<hex_hmac_sha256>`
 * where the signed string is `<unix>.<payload>` per Stripe's spec.
 */
function signTestPayload(input: {
  payload: string;
  secret: string;
  timestamp: number;
}): string {
  const signedPayload = `${input.timestamp}.${input.payload}`;
  const v1 = createHmac('sha256', input.secret).update(signedPayload).digest('hex');
  return `t=${input.timestamp},v1=${v1}`;
}

const SAMPLE_EVENT = {
  id: 'evt_test_1',
  object: 'event',
  api_version: '2024-10-28',
  created: 1700000000,
  data: { object: { id: 'cs_test_abc', object: 'checkout.session' } },
  type: 'checkout.session.completed',
  livemode: false,
  pending_webhooks: 0,
  request: { id: null, idempotency_key: null },
};

const SAMPLE_BODY = JSON.stringify(SAMPLE_EVENT);

afterEach(() => {
  __setStripeForTests(undefined);
});

describe('verifyStripeWebhook - happy path', () => {
  it('returns ok:true with a parsed Stripe.Event for a valid signature', () => {
    const now = Math.floor(Date.now() / 1000);
    const signature = signTestPayload({
      payload: SAMPLE_BODY,
      secret: SIGNING_SECRET,
      timestamp: now,
    });
    const result = verifyStripeWebhook({
      body: SAMPLE_BODY,
      signature,
      signingSecret: SIGNING_SECRET,
    });
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.event.id).toBe('evt_test_1');
      expect(result.event.type).toBe('checkout.session.completed');
    }
  });

  it('respects a custom toleranceSeconds (allows slightly older signatures)', () => {
    const tenMinutesAgo = Math.floor(Date.now() / 1000) - 600;
    const signature = signTestPayload({
      payload: SAMPLE_BODY,
      secret: SIGNING_SECRET,
      timestamp: tenMinutesAgo,
    });
    // With default 300s tolerance this would reject; widen to 900s.
    const result = verifyStripeWebhook({
      body: SAMPLE_BODY,
      signature,
      signingSecret: SIGNING_SECRET,
      toleranceSeconds: 900,
    });
    expect(result.ok).toBe(true);
  });

  it('exports DEFAULT_TOLERANCE_SECONDS as 300 (Stripe-recommended)', () => {
    expect(DEFAULT_TOLERANCE_SECONDS).toBe(300);
  });
});

describe('verifyStripeWebhook - missing signature', () => {
  it('returns missing_signature when header is null', () => {
    const result = verifyStripeWebhook({
      body: SAMPLE_BODY,
      signature: null,
      signingSecret: SIGNING_SECRET,
    });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.reason).toBe('missing_signature');
  });

  it('returns missing_signature when header is undefined', () => {
    const result = verifyStripeWebhook({
      body: SAMPLE_BODY,
      signature: undefined,
      signingSecret: SIGNING_SECRET,
    });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.reason).toBe('missing_signature');
  });

  it('returns missing_signature when header is empty string', () => {
    const result = verifyStripeWebhook({
      body: SAMPLE_BODY,
      signature: '',
      signingSecret: SIGNING_SECRET,
    });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.reason).toBe('missing_signature');
  });
});

describe('verifyStripeWebhook - invalid signature', () => {
  it('returns invalid_signature when v1 hash is wrong', () => {
    const now = Math.floor(Date.now() / 1000);
    const signature = `t=${now},v1=deadbeef${'0'.repeat(56)}`;
    const result = verifyStripeWebhook({
      body: SAMPLE_BODY,
      signature,
      signingSecret: SIGNING_SECRET,
    });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.reason).toBe('invalid_signature');
  });

  it('returns invalid_signature when secret does not match', () => {
    const now = Math.floor(Date.now() / 1000);
    const signature = signTestPayload({
      payload: SAMPLE_BODY,
      secret: 'whsec_different_secret',
      timestamp: now,
    });
    const result = verifyStripeWebhook({
      body: SAMPLE_BODY,
      signature,
      signingSecret: SIGNING_SECRET,
    });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.reason).toBe('invalid_signature');
  });

  it('returns invalid_signature when body is mutated after signing (tamper detection)', () => {
    const now = Math.floor(Date.now() / 1000);
    const signature = signTestPayload({
      payload: SAMPLE_BODY,
      secret: SIGNING_SECRET,
      timestamp: now,
    });
    const tamperedBody = SAMPLE_BODY.replace('evt_test_1', 'evt_test_2');
    const result = verifyStripeWebhook({
      body: tamperedBody,
      signature,
      signingSecret: SIGNING_SECRET,
    });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.reason).toBe('invalid_signature');
  });
});

describe('verifyStripeWebhook - replay attack (timestamp out of tolerance)', () => {
  it('rejects a signature whose timestamp is older than tolerance', () => {
    const tenMinutesAgo = Math.floor(Date.now() / 1000) - 600;
    const signature = signTestPayload({
      payload: SAMPLE_BODY,
      secret: SIGNING_SECRET,
      timestamp: tenMinutesAgo,
    });
    // Default 300s tolerance.
    const result = verifyStripeWebhook({
      body: SAMPLE_BODY,
      signature,
      signingSecret: SIGNING_SECRET,
    });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.reason).toBe('timestamp_out_of_tolerance');
  });

  it('documents that far-future timestamps are NOT rejected (SDK only guards past)', () => {
    // Stripe's `verifyHeader` checks `now - timestamp > tolerance`, which
    // is only true when the timestamp is far in the past. A signature with
    // a far-future timestamp validates as long as the HMAC matches. This
    // is upstream SDK behavior, surfaced here so callers know about it.
    const farFuture = Math.floor(Date.now() / 1000) + 10_000;
    const signature = signTestPayload({
      payload: SAMPLE_BODY,
      secret: SIGNING_SECRET,
      timestamp: farFuture,
    });
    const result = verifyStripeWebhook({
      body: SAMPLE_BODY,
      signature,
      signingSecret: SIGNING_SECRET,
    });
    expect(result.ok).toBe(true);
  });
});

describe('verifyStripeWebhook - malformed signature header', () => {
  it('rejects a header missing the t= component', () => {
    const result = verifyStripeWebhook({
      body: SAMPLE_BODY,
      signature: 'v1=abcdef',
      signingSecret: SIGNING_SECRET,
    });
    expect(result.ok).toBe(false);
    if (!result.ok) {
      // Either malformed_timestamp or invalid_signature is acceptable
      // depending on exact SDK message; both signal "this header is broken".
      expect(['malformed_timestamp', 'invalid_signature']).toContain(result.reason);
    }
  });

  it('rejects a header with an unparseable timestamp', () => {
    const result = verifyStripeWebhook({
      body: SAMPLE_BODY,
      signature: 't=not-a-number,v1=abcdef',
      signingSecret: SIGNING_SECRET,
    });
    expect(result.ok).toBe(false);
    if (!result.ok) {
      // The SDK reports this as a generic signature mismatch rather than
      // a structured timestamp parse failure. Either reason is acceptable.
      expect(['malformed_timestamp', 'invalid_signature']).toContain(result.reason);
    }
  });

  it('rejects an empty header explicitly differently from a missing one', () => {
    // Empty == missing per our contract; both surface as missing_signature.
    const result = verifyStripeWebhook({
      body: SAMPLE_BODY,
      signature: '',
      signingSecret: SIGNING_SECRET,
    });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.reason).toBe('missing_signature');
  });
});

describe('verifyStripeWebhook - configuration errors', () => {
  it('returns configuration_error when signingSecret is empty', () => {
    const now = Math.floor(Date.now() / 1000);
    const signature = signTestPayload({
      payload: SAMPLE_BODY,
      secret: SIGNING_SECRET,
      timestamp: now,
    });
    const result = verifyStripeWebhook({
      body: SAMPLE_BODY,
      signature,
      signingSecret: '',
    });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.reason).toBe('configuration_error');
  });

  it('returns configuration_error when body is not a string', () => {
    const now = Math.floor(Date.now() / 1000);
    const signature = signTestPayload({
      payload: SAMPLE_BODY,
      secret: SIGNING_SECRET,
      timestamp: now,
    });
    const result = verifyStripeWebhook({
      body: { id: 'evt_test_1' } as unknown as string,
      signature,
      signingSecret: SIGNING_SECRET,
    });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.reason).toBe('configuration_error');
  });
});

describe('verifyStripeWebhook - body parsing edge cases', () => {
  it('handles a body with unicode characters intact (no UTF-8 mangling)', () => {
    const now = Math.floor(Date.now() / 1000);
    const unicodeBody = JSON.stringify({
      ...SAMPLE_EVENT,
      data: { object: { description: 'Café - $5 - rouge' } },
    });
    const signature = signTestPayload({
      payload: unicodeBody,
      secret: SIGNING_SECRET,
      timestamp: now,
    });
    const result = verifyStripeWebhook({
      body: unicodeBody,
      signature,
      signingSecret: SIGNING_SECRET,
    });
    expect(result.ok).toBe(true);
  });

  it('handles a body with a trailing newline (some proxies append one)', () => {
    const now = Math.floor(Date.now() / 1000);
    const bodyWithNewline = SAMPLE_BODY + '\n';
    const signature = signTestPayload({
      payload: bodyWithNewline,
      secret: SIGNING_SECRET,
      timestamp: now,
    });
    const result = verifyStripeWebhook({
      body: bodyWithNewline,
      signature,
      signingSecret: SIGNING_SECRET,
    });
    expect(result.ok).toBe(true);
  });

  it('rejects when body is signed but presented with a stripped trailing newline', () => {
    // Demonstrates exactly why you must use req.text() (which preserves the
    // raw body) rather than re-serializing parsed JSON.
    const now = Math.floor(Date.now() / 1000);
    const bodyWithNewline = SAMPLE_BODY + '\n';
    const signature = signTestPayload({
      payload: bodyWithNewline,
      secret: SIGNING_SECRET,
      timestamp: now,
    });
    const result = verifyStripeWebhook({
      body: SAMPLE_BODY, // newline stripped
      signature,
      signingSecret: SIGNING_SECRET,
    });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.reason).toBe('invalid_signature');
  });
});
