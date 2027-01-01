# Changelog

All notable changes to `channels-paymos` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.2] - 2027-01-01

- fix(plugins): add missing CIs, restore 4 PyPI auto-triggers, harden 21 lockfile-less JS/TS workflows

## [1.0.1] - 2026-12-31

- fix(ecosystem): align mirror keys with repo names and fix conformance/version tests in 5 mirrors

## [1.0.0] - 2026-12-20

### Added
- `PaymosWebhookConsumer` (`AsyncHttpConsumer`) for ASGI 3.0 Paymos webhook ingestion with strict HTTP framing order (`405` -> `413` 1 MiB streaming cap -> `415` `Content-Encoding` -> `400` header/framing -> `415` `Content-Type` -> `401` constant-time dual-secret `X-Webhook-Signature` -> `400` strict RFC 8259 JSON & domain validation), bounded idempotency deduplication, RFC 9457 `ProblemDetails` error responses, and sanitized Channels group broadcasting.
- `PaymosInvoiceUpdatesConsumer` (`AsyncJsonWebsocketConsumer`) with fail-closed `authorize_subscription` hook (`4403`), monotonic invoice status updates (including `invoice.paid_late` preserving terminal `expired`/`underpaid` + `paid_late_at`), Hosted Checkout URL allowlisting, Live/Sandbox partition isolation, bounded per-connection subscription caps, and safe `group_discard` cleanup.
- `PaymosGroupNames` deterministic `<100`-char ASCII Django Channels group builders (`invoice_group`, `withdrawal_group`, `payment_channel_group`, `project_group`).
- `PaymosSigningClient` and `sign_paymos_request` locked to `https://api.paymos.io` with strict `sk_live_*`/`sk_test_*` secret validation and full 20/20 `contract.json` conformance.
- Pure-Python `catalog`, `signer`, `webhook`, `problem`, `groups`, `idempotency`, and strictly `O(N)` fail-closed `redactor` modules importable without Django settings configured.
