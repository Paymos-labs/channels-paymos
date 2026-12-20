# channels-paymos

Zero-extra-bloat **Django Channels 4.x** ASGI library for real-time [Paymos](https://paymos.io/) payment updates, verified webhook ingestion, partitioned group broadcasting, canonical HMAC-SHA256 request signing, and strictly linear-time `O(N)` fail-closed secret redaction.

[Paymos](https://paymos.io/) is a custodial crypto payment processor supporting **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`** across **13 mainnet deposit networks** and **11 withdrawal / Payment Channel networks** (`NEAR` and `SUI` are deposit-only), priced in **45 ISO 4217 fiat currencies** or crypto, with unified double-entry merchant balances per asset, a **1.0%** standard incoming processing fee (down to **0.3%** on request for high-volume merchants), and **0% Paymos withdrawal commission** (disclosed subsidised network fee only).

## Features

- **`PaymosWebhookConsumer` (`AsyncHttpConsumer`)** — handles `POST` webhooks directly over ASGI 3.0 without WSGI threadpool overhead:
  - Strict HTTP framing order: `405 Allow: POST` (including method-override headers and `_method` query overrides) -> `413` 1 MiB streaming cap -> `415` `Content-Encoding` -> `400` header/framing (`CL+TE`, invalid `TE`/`CL`, invalid UTF-8 query string, legacy aliases, duplicate `X-Webhook-Signature`) -> `415` `Content-Type: application/json` -> `401` constant-time dual-secret (`webhook_secret` + `secondary_webhook_secret`) HMAC-SHA256 verification with `±300s` replay tolerance -> `400` strict RFC 8259 JSON & domain schema validation.
  - Bounded in-memory / pluggable `EventDedupStore` idempotency deduplication by partitioned `event_id`.
  - Broadcasts sanitized, browser-safe JSON events (zero secrets, raw headers, or tracebacks) via `channel_layer.group_send(...)` to validated `<100`-char ASCII Django Channels groups.
  - Returns fixed, non-oracle **RFC 9457 `ProblemDetails`** (`application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`).
- **`PaymosInvoiceUpdatesConsumer` (`AsyncJsonWebsocketConsumer`)** — pushes real-time invoice and project updates to checkout and POS clients:
  - **Fail-closed authorization:** requires a user-supplied `authorize_subscription(scope, resource_type, resource_id, is_test)` async hook; unauthorized clients are rejected with WebSocket close code `4403`.
  - **Monotonic status progression:** enforces `awaiting_payment -> confirming -> paid` (and never regresses terminal states), while preserving `invoice.paid_late` terminal status (`expired` or `underpaid`) alongside `paid_late_at`.
  - **Hosted Checkout URL allowlist:** validates any `hosted_checkout_url` / `payment_url` strictly against `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` before forwarding.
  - **Strict Live/Sandbox partition isolation:** `paymos.live.*` and `paymos.test.*` groups never cross-contaminate.
  - Bounded per-connection subscription cap (default `50`) and safe `group_discard` on disconnect.
- **`PaymosSigningClient`, `sign_paymos_request`, `verify_webhook_signature`, `PaymosGroupNames`** — full Paymos Merchant API v1 contract conformance pinned against all 20/20 signing and TON webhook vectors, locked to `https://api.paymos.io` (both Production and Sandbox, selected purely by `pk_live_*`/`rk_live_*` + `sk_live_*` vs `pk_test_*`/`rk_test_*` + `sk_test_*`), with strict `bool` loopback HTTP opt-in for local testing.
- **Standalone pure-Python protocol modules:** `channels_paymos.catalog`, `signer`, `webhook`, `redactor`, `problem`, `groups`, and `idempotency` import cleanly even before Django settings are configured.

## Installation

```bash
pip install channels-paymos
```

Requires Python 3.10+ and Django Channels 4.x (`channels>=4.0,<5.0`).

## Quick Start (`asgi.py`)

Configure `CHANNEL_LAYERS` in your Django settings (for example `channels_redis` in production or `InMemoryChannelLayer` in tests), then mount both ASGI consumers inside `ProtocolTypeRouter`:

```python
import os
from channels.auth import AuthMiddlewareStack
from channels.routing import ProtocolTypeRouter, URLRouter
from django.core.asgi import get_asgi_application
from django.urls import path

from channels_paymos import (
    PaymosInvoiceUpdatesConsumer,
    PaymosWebhookConsumer,
)

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "myproject.settings")
django_asgi_app = get_asgi_application()


async def authorize_paymos_subscription(scope, resource_type: str, resource_id: str, is_test: bool) -> bool:
    """Verify the authenticated user or checkout session owns this invoice or project."""
    user = scope.get("user")
    if not user or not user.is_authenticated:
        return False
    if resource_type == "invoice":
        return await user_owns_invoice(user.id, resource_id, is_test=is_test)
    if resource_type == "project":
        return await user_owns_project(user.id, resource_id, is_test=is_test)
    return False


application = ProtocolTypeRouter(
    {
        "http": URLRouter(
            [
                path(
                    "webhooks/paymos/",
                    PaymosWebhookConsumer.as_asgi(
                        webhook_secret=os.environ["PAYMOS_WEBHOOK_SECRET"],
                        secondary_webhook_secret=os.environ.get("PAYMOS_SECONDARY_WEBHOOK_SECRET"),
                    ),
                ),
                path("", django_asgi_app),
            ]
        ),
        "websocket": AuthMiddlewareStack(
            URLRouter(
                [
                    path(
                        "ws/paymos/",
                        PaymosInvoiceUpdatesConsumer.as_asgi(
                            authorize_subscription=authorize_paymos_subscription,
                        ),
                    ),
                    path(
                        "ws/paymos/invoices/<str:invoice_id>/",
                        PaymosInvoiceUpdatesConsumer.as_asgi(
                            authorize_subscription=authorize_paymos_subscription,
                        ),
                    ),
                    path(
                        "ws/paymos/projects/<str:project_id>/",
                        PaymosInvoiceUpdatesConsumer.as_asgi(
                            authorize_subscription=authorize_paymos_subscription,
                        ),
                    ),
                ]
            )
        ),
    }
)
```

### Django Settings Fallback

Instead of passing secrets directly into `as_asgi(...)`, you may set them in `settings.py`:

```python
PAYMOS_WEBHOOK_SECRET = os.environ["PAYMOS_WEBHOOK_SECRET"]
PAYMOS_SECONDARY_WEBHOOK_SECRET = os.environ.get("PAYMOS_SECONDARY_WEBHOOK_SECRET")
PAYMOS_WEBHOOK_TOLERANCE_SECONDS = 300
PAYMOS_WEBHOOK_MAX_BODY_BYTES = 1_048_576
```

## Deterministic Channels Group Names

Every group name built by `PaymosGroupNames` strictly adheres to Django Channels' `<100`-char ASCII `[A-Za-z0-9._-]` constraint and keeps Live (`is_test=False`) and Sandbox (`is_test=True`) traffic partitioned:

| Resource | Partitioned Group Name | Unpartitioned Helper |
| --- | --- | --- |
| Invoice (`inv_*`) | `paymos.live.invoice.<id>` / `paymos.test.invoice.<id>` | `paymos.invoice.<id>` |
| Withdrawal (`wdr_*`) | `paymos.live.withdrawal.<id>` / `paymos.test.withdrawal.<id>` | `paymos.withdrawal.<id>` |
| Payment Channel | `paymos.live.channel.<id>` / `paymos.test.channel.<id>` | `paymos.channel.<id>` |
| Project (`prj_*`) | `paymos.live.project.<id>` / `paymos.test.project.<id>` | *(strict `is_test` required)* |

```python
from channels_paymos import PaymosGroupNames

live_inv = PaymosGroupNames.invoice("inv_74BPZFhr9qy9Uz2fbRkdJX", is_test=False)
test_prj = PaymosGroupNames.project("prj_storefront", is_test=True)
```

## Signing Merchant API Requests & Verifying Webhooks

```python
from channels_paymos import PaymosSigningClient, format_minor_amount, verify_webhook_signature

client = PaymosSigningClient(
    api_key=os.environ["PAYMOS_API_KEY"],       # pk_live_* / pk_test_* or rk_live_* / rk_test_*
    api_secret=os.environ["PAYMOS_API_SECRET"], # sk_live_* or sk_test_*
)
headers = client.build_headers(
    "POST",
    "/v1/invoices",
    body='{"amount":"10.50","currency":"USD"}',
)

# Exact integer minor-unit formatting (no float drift)
assert format_minor_amount(1050, "USD") == "10.50"
assert format_minor_amount(50000, "XAUT") == "0.050000"
assert format_minor_amount(1500, "JPY") == "1500"
assert format_minor_amount(1250, "KWD") == "1.250"

# Constant-time dual-secret webhook verification
is_valid = verify_webhook_signature(
    raw_body,
    signature_header,
    os.environ["PAYMOS_WEBHOOK_SECRET"],
    secondary_webhook_secret=os.environ.get("PAYMOS_SECONDARY_WEBHOOK_SECRET"),
)
```

## Documentation & Links

- [Paymos](https://paymos.io/)
- [Paymos API Overview](https://paymos.io/docs/overview)
- [Paymos Webhooks Guide](https://paymos.io/docs/webhooks)
- [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing](https://paymos.io/docs/testing)
- [RFC 9457 Error Codes](https://paymos.io/docs/errors/codes)

## License

MIT License — see [LICENSE](LICENSE).
