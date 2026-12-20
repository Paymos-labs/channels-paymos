"""Convenience Django Channels URL routing helpers for Paymos ASGI endpoints."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any

from django.urls import path

from .consumers import (
    AuthorizationHook,
    ConnectAuthorizationHook,
    PaymosInvoiceUpdatesConsumer,
    PaymosWebhookConsumer,
)
from .idempotency import EventDedupStore

__all__ = (
    "get_http_urlpatterns",
    "get_websocket_urlpatterns",
)


def get_http_urlpatterns(
    *,
    webhook_path: str = "webhooks/paymos/",
    webhook_secret: str | None = None,
    secondary_webhook_secret: str | None = None,
    tolerance_seconds: int | None = None,
    max_body_bytes: int | None = None,
    default_is_test: bool | None = None,
    dedup_store: EventDedupStore | None = None,
    now_provider: Callable[[], int] | None = None,
) -> list[Any]:
    """Return a Django ``URLRouter`` pattern list mounting :class:`PaymosWebhookConsumer`."""
    clean_path = webhook_path.lstrip("/")
    return [
        path(
            clean_path,
            PaymosWebhookConsumer.as_asgi(
                webhook_secret=webhook_secret,
                secondary_webhook_secret=secondary_webhook_secret,
                tolerance_seconds=tolerance_seconds,
                max_body_bytes=max_body_bytes,
                default_is_test=default_is_test,
                dedup_store=dedup_store,
                now_provider=now_provider,
            ),
        ),
    ]


def get_websocket_urlpatterns(
    *,
    authorize_subscription: AuthorizationHook,
    authorize_connect: ConnectAuthorizationHook | None = None,
    prefix: str = "ws/paymos/",
    allowed_resource_types: Sequence[str] | None = None,
    max_subscriptions: int | None = None,
    default_is_test: bool | None = None,
) -> list[Any]:
    """Return Django ``URLRouter`` WebSocket patterns for multiplexed, invoice, and project streams."""
    clean_prefix = prefix.lstrip("/")
    if clean_prefix and not clean_prefix.endswith("/"):
        clean_prefix += "/"

    consumer_kwargs: dict[str, Any] = {
        "authorize_subscription": authorize_subscription,
        "authorize_connect": authorize_connect,
        "allowed_resource_types": allowed_resource_types,
        "max_subscriptions": max_subscriptions,
        "default_is_test": default_is_test,
    }
    return [
        path(
            f"{clean_prefix}",
            PaymosInvoiceUpdatesConsumer.as_asgi(**consumer_kwargs),
        ),
        path(
            f"{clean_prefix}invoices/<str:invoice_id>/",
            PaymosInvoiceUpdatesConsumer.as_asgi(**consumer_kwargs),
        ),
        path(
            f"{clean_prefix}projects/<str:project_id>/",
            PaymosInvoiceUpdatesConsumer.as_asgi(**consumer_kwargs),
        ),
    ]
