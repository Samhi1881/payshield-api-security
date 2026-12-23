# Payment method and webhook security

## Synthetic payment methods

PayShield stores only a synthetic provider token reference, brand label, and last four digits. The API rejects unexpected fields, including PAN/CVV-style fields. The token reference is a demo identifier and is not a real payment-provider token. Methods are scoped to the authenticated owner for list and delete operations.

- `POST /payment-methods`: add a synthetic token reference.
- `GET /payment-methods`: list the current user's methods.
- `DELETE /payment-methods/{id}`: remove an owned method.

Example request:

```json
{
  "label": "Personal card",
  "brand": "visa",
  "last4": "4242",
  "token_reference": "tok_demo_user_0001"
}
```

Never submit a real card number, CVV, PIN, or bank credential.

## Signed webhook processing

`POST /webhooks/payment` accepts only `payment.succeeded` and `payment.failed` events for an existing simulated transaction.

Required configuration: `PAYSHIELD_WEBHOOK_SECRET`, a random secret with at least 32 characters. It must be shared only with the trusted webhook sender and stored outside source control.

The sender computes HMAC-SHA256 over the exact bytes:

```text
timestamp + "." + raw_request_body
```

It sends:
- `X-PayShield-Timestamp`: Unix timestamp in seconds.
- `X-PayShield-Signature`: lowercase hexadecimal HMAC-SHA256 digest.

The receiver checks the timestamp is within five minutes, compares signatures in constant time, validates event shape and transaction existence, inserts the unique event ID, and updates the simulated transaction status in the same database transaction. Replayed event IDs return HTTP 409. A changed body requires a new signature.

This is a learning implementation, not a PCI-compliant payment integration. Production webhook systems should also use provider-managed signing keys, secret rotation, durable queues, retry/dead-letter handling, event ordering rules, audit retention, and operational alerting.
\n## Transaction event ordering\n\nWebhook events are idempotent by event ID. The demo currently accepts distinct valid events for a transaction and applies the latest accepted event; production integrations should validate provider event sequence/version and enforce an explicit transaction state machine to prevent stale events from reversing terminal states.\n