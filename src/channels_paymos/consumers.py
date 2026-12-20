"""Django Channels 4.x ASGI consumers for Paymos webhooks and real-time checkout/POS updates.

Provides two production-grade ASGI 3.0 consumers:
- :class:`PaymosWebhookConsumer` (:class:`~channels.generic.http.AsyncHttpConsumer`):
  Streams POST webhooks directly on ASGI with strict framing order
  (``405`` -> ``413`` 1 MiB streaming cap -> ``415`` Content-Encoding -> ``400`` framing/headers ->
  ``415`` Content-Type -> ``401`` dual-secret constant-time ``X-Webhook-Signature`` ->
  ``400`` strict RFC 8259 JSON & Paymos domain validation), per-mount bounded idempotency
  dedup by ``event_id``, and sanitized browser-safe ``channel_layer.group_send`` broadcast.
- :class:`PaymosInvoiceUpdatesConsumer` (:class:`~channels.generic.websocket.AsyncJsonWebsocketConsumer`):
  Fail-closed authenticated WebSocket consumer (``4403`` when unauthorized) pushing
  monotonic invoice status updates (including ``invoice.paid_late`` preserving terminal
  ``expired``/``underpaid`` with ``paid_late_at``), strict Hosted Checkout URL allowlisting
  bound to ``invoice_id``, strict ``is_test`` Live/Sandbox partition isolation, strict
  subscription resource binding, and bounded per-connection subscriptions.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl

from channels.exceptions import StopConsumer
from channels.generic.http import AsyncHttpConsumer
from channels.generic.websocket import AsyncJsonWebsocketConsumer

from .catalog import (
    DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    INVOICE_EVENT_TO_STATUS,
    MAX_UNIX_TIMESTAMP,
    MAX_WEBHOOK_TOLERANCE_SECONDS,
    MIN_WEBHOOK_TOLERANCE_SECONDS,
    PAYMENT_CHANNEL_EVENT_TO_STATUS,
    WITHDRAWAL_EVENT_TO_STATUS,
    can_transition_invoice_status,
    is_crypto_currency,
    is_deposit_network,
    is_invoice_status,
    is_late_payment_eligible_status,
    is_payment_channel_network,
    is_supported_currency,
    is_valid_checkout_url,
    is_webhook_event,
    is_withdrawal_network,
    validate_checkout_url,
    validate_prefixed_invoice_id,
    validate_project_id,
    validate_resource_id,
    validate_withdrawal_id,
)
from .groups import (
    RESOURCE_TYPES,
    PaymosGroupNames,
    invoice_group,
    partition_label,
    payment_channel_group,
    project_group,
    withdrawal_group,
)
from .idempotency import EventDedupStore, InMemoryEventDedupStore
from .problem import (
    ProblemDetails,
    build_problem_details,
    problem_response_headers,
)
from .redactor import (
    redact_and_truncate,
)
from .webhook import (
    PAYMOS_WWW_AUTHENTICATE,
    PaymosWebhookEvent,
    WebhookError,
    WebhookHeaderError,
    WebhookMethodNotAllowedError,
    WebhookPayloadError,
    WebhookPayloadTooLargeError,
    is_method_override_query_param,
    strict_json_loads,
    validate_content_encoding_values,
    verify_http_webhook_request,
    webhook_error_to_problem,
)

__all__ = (
    "DEFAULT_MAX_CLIENT_MESSAGE_BYTES",
    "DEFAULT_MAX_SUBSCRIPTIONS",
    "WS_CLOSE_BAD_REQUEST",
    "WS_CLOSE_FORBIDDEN",
    "WS_CLOSE_SERVICE_UNAVAILABLE",
    "AuthorizationHook",
    "BroadcastPlan",
    "PaymosInvoiceUpdatesConsumer",
    "PaymosWebhookConsumer",
    "plan_webhook_broadcast",
    "sanitize_broadcast_event",
)

AuthorizationHook = Callable[[Mapping[str, Any], str, str, bool], Awaitable[bool] | bool]
ConnectAuthorizationHook = Callable[[Mapping[str, Any]], Awaitable[bool] | bool]

DEFAULT_MAX_SUBSCRIPTIONS = 50
MAX_CONFIGURED_SUBSCRIPTIONS = 500
DEFAULT_MAX_CLIENT_MESSAGE_BYTES = 16_384  # 16 KiB
_MAX_EMPTY_ASGI_CHUNKS = 1024
_MAX_TRACKED_INVOICE_STATES = 4096

WS_CLOSE_BAD_REQUEST = 4400
WS_CLOSE_FORBIDDEN = 4403
WS_CLOSE_SERVICE_UNAVAILABLE = 4503

_METHOD_OVERRIDE_HEADERS = frozenset(
    {"x-http-method-override", "x-method-override", "x-http-method"}
)
_CANONICAL_CL_DIGITS = frozenset("0123456789")

_SAFE_SCALAR_STR_FIELDS: tuple[str, ...] = (
    "amount",
    "gross",
    "fee",
    "net",
    "currency",
    "network",
    "type",
    "mode",
    "external_order_id",
)
_SAFE_SCALAR_INT_FIELDS: tuple[str, ...] = (
    "created_at",
    "updated_at",
    "completed_at",
)
_SAFE_PAYMENT_STR_FIELDS: tuple[str, ...] = (
    "network",
    "currency",
    "expected",
    "paid",
    "remaining",
    "address",
    "contract_address",
)
_SAFE_PAYMENT_FIELD_SET = frozenset(_SAFE_PAYMENT_STR_FIELDS)
_WS_OUTBOUND_SCALAR_STR_KEYS = frozenset(
    {
        "event_id",
        "event_type",
        "resource_type",
        "resource_id",
        "project_id",
        "status",
        "hosted_checkout_url",
        "payment_url",
        "invoice_id",
        "withdrawal_id",
        "channel_id",
        "deposit_id",
        *_SAFE_SCALAR_STR_FIELDS,
    }
)
_WS_OUTBOUND_INT_KEYS = frozenset(
    {
        "version",
        "occurred_at",
        "paid_late_at",
        *_SAFE_SCALAR_INT_FIELDS,
    }
)
_WS_OUTBOUND_BOOL_KEYS = frozenset({"is_test", "is_final"})


class _InvalidConfigurationError(ValueError):
    """Raised internally when a Django setting or consumer option is misconfigured."""


def _read_django_setting(name: str, default: Any = None) -> Any:
    """Read a Django setting lazily without failing when Django settings are unconfigured."""
    try:
        from django.conf import settings as django_settings
    except ImportError:
        return default
    if not getattr(django_settings, "configured", False):
        return default
    return getattr(django_settings, name, default)


def _is_canonical_cl(raw: str) -> bool:
    if not raw:
        return False
    if len(raw) > 1 and raw[0] == "0":
        return False
    return all(ch in _CANONICAL_CL_DIGITS for ch in raw)


def _is_positive_unix_int(val: Any) -> bool:
    return (
        isinstance(val, int)
        and not isinstance(val, bool)
        and 1 <= val <= MAX_UNIX_TIMESTAMP
    )


def _validate_max_body_bytes(val: Any) -> int:
    if (
        isinstance(val, bool)
        or not isinstance(val, int)
        or not (1 <= val <= DEFAULT_MAX_WEBHOOK_BODY_BYTES)
    ):
        raise _InvalidConfigurationError(
            f"max_body_bytes must be an integer between 1 and {DEFAULT_MAX_WEBHOOK_BODY_BYTES}."
        )
    return val


def _validate_tolerance_seconds(val: Any) -> int:
    if (
        isinstance(val, bool)
        or not isinstance(val, int)
        or not (MIN_WEBHOOK_TOLERANCE_SECONDS <= val <= MAX_WEBHOOK_TOLERANCE_SECONDS)
    ):
        raise _InvalidConfigurationError(
            f"tolerance_seconds must be an integer between "
            f"{MIN_WEBHOOK_TOLERANCE_SECONDS} and {MAX_WEBHOOK_TOLERANCE_SECONDS}."
        )
    return val


def _validate_optional_bool(val: Any, label: str) -> bool | None:
    if val is None:
        return None
    if not isinstance(val, bool):
        raise _InvalidConfigurationError(f"{label} must be a strict bool or None.")
    return val


def _sanitize_str(value: str, secrets: Sequence[str] = (), max_len: int = 256) -> str:
    """Redact secrets and truncate without ever clipping ``[REDACTED]`` mid-marker."""
    return redact_and_truncate(value, max_len, secrets, ellipsis="")


@dataclass(frozen=True)
class BroadcastPlan:
    """Validated broadcast plan produced from a verified Paymos webhook event."""

    resource_type: str
    resource_id: str
    project_id: str | None
    is_test: bool | None
    groups: tuple[str, ...]
    payload: dict[str, Any]
    dedup_key: str


def _validate_and_extract_checkout_urls(
    data: Mapping[str, Any],
    *,
    expected_invoice_id: str,
) -> tuple[str | None, str | None]:
    hosted_url = data.get("hosted_checkout_url")
    payment_url = data.get("payment_url")
    validated_hosted: str | None = None
    validated_payment: str | None = None
    if hosted_url is not None:
        if not isinstance(hosted_url, str):
            raise WebhookPayloadError("hosted_checkout_url must be a string.")
        try:
            validated_hosted = validate_checkout_url(
                hosted_url,
                expected_invoice_id=expected_invoice_id,
            )
        except ValueError as exc:
            raise WebhookPayloadError("hosted_checkout_url failed allowlist validation.") from exc
    if payment_url is not None:
        if not isinstance(payment_url, str):
            raise WebhookPayloadError("payment_url must be a string.")
        try:
            validated_payment = validate_checkout_url(
                payment_url,
                expected_invoice_id=expected_invoice_id,
            )
        except ValueError as exc:
            raise WebhookPayloadError("payment_url failed allowlist validation.") from exc
    return validated_hosted, validated_payment


def sanitize_broadcast_event(
    event: PaymosWebhookEvent,
    *,
    resource_type: str,
    resource_id: str,
    status: str | None,
    is_test: bool | None,
    project_id: str | None = None,
    paid_late_at: int | None = None,
    hosted_checkout_url: str | None = None,
    payment_url: str | None = None,
    secrets: Sequence[str] = (),
) -> dict[str, Any]:
    """Build a strictly allowlisted, secret-free, browser-safe JSON event payload."""
    data = event.data
    safe: dict[str, Any] = {
        "event_id": _sanitize_str(event.event_id, secrets, 256),
        "event_type": event.event_type,
        "version": event.version,
        "occurred_at": event.occurred_at,
        "is_test": is_test,
        "resource_type": resource_type,
        "resource_id": resource_id,
    }
    if project_id is not None:
        safe["project_id"] = project_id
    if status is not None:
        safe["status"] = status
    if paid_late_at is not None:
        safe["paid_late_at"] = paid_late_at
    if isinstance(data.get("is_final"), bool):
        safe["is_final"] = data["is_final"]

    # Checkout URLs are emitted ONLY for invoice events and bound strictly to resource_id.
    if resource_type == "invoice":
        if hosted_checkout_url is not None and is_valid_checkout_url(
            hosted_checkout_url, expected_invoice_id=resource_id
        ):
            safe["hosted_checkout_url"] = hosted_checkout_url
        if payment_url is not None and is_valid_checkout_url(
            payment_url, expected_invoice_id=resource_id
        ):
            safe["payment_url"] = payment_url

    if resource_type == "invoice":
        safe["invoice_id"] = resource_id
    elif resource_type == "withdrawal":
        safe["withdrawal_id"] = resource_id
        raw_inv = data.get("invoice_id")
        if isinstance(raw_inv, str):
            safe["invoice_id"] = _sanitize_str(raw_inv, secrets, 128)
    elif resource_type == "payment_channel":
        safe["channel_id"] = resource_id
        raw_dep_id = data.get("id")
        if isinstance(raw_dep_id, str):
            safe["deposit_id"] = _sanitize_str(raw_dep_id, secrets, 128)

    for key in _SAFE_SCALAR_STR_FIELDS:
        raw_val = data.get(key)
        if isinstance(raw_val, str) and raw_val:
            safe[key] = _sanitize_str(raw_val, secrets, 256)

    for key in _SAFE_SCALAR_INT_FIELDS:
        raw_ts = data.get(key)
        if _is_positive_unix_int(raw_ts):
            safe[key] = raw_ts

    raw_payment = data.get("payment")
    if isinstance(raw_payment, Mapping):
        safe_payment: dict[str, Any] = {}
        for p_key in _SAFE_PAYMENT_STR_FIELDS:
            p_val = raw_payment.get(p_key)
            if isinstance(p_val, str) and p_val:
                safe_payment[p_key] = _sanitize_str(p_val, secrets, 256)
        if safe_payment:
            safe["payment"] = safe_payment

    return safe


def plan_webhook_broadcast(
    event: PaymosWebhookEvent,
    *,
    default_is_test: bool | None = None,
    secrets: Sequence[str] = (),
) -> BroadcastPlan:
    """Validate canonical Paymos domain invariants and compute Channels target groups & sanitized payload.

    Enforces:
    - All 18 canonical Paymos webhook event types.
    - ``invoice.paid_late`` MUST keep terminal ``status`` in ``("expired", "underpaid")``
      with a valid positive Unix timestamp ``paid_late_at``.
    - ``payment_channel.*`` and ``withdrawal.*`` MUST use one of the 11 withdrawal/Payment
      Channel networks (strictly rejecting deposit-only ``NEAR`` and ``SUI``) and exact
      status-to-event matching.
    - ``invoice.*`` top-level ``currency`` (50 supported currencies), top-level ``network``
      and ``payment.network`` (13 deposit networks), and ``payment.currency`` (5 crypto assets).
    - ``hosted_checkout_url`` / ``payment_url`` MUST match the Hosted Checkout allowlist
      AND bind strictly to ``data["invoice_id"]``.
    - ``is_test`` when present MUST be a strict ``bool`` (Live vs Sandbox isolation).
    - Deterministic validated Channels group names (< 100 chars, ASCII ``[A-Za-z0-9._-]``).
    """
    if not is_webhook_event(event.event_type):
        raise WebhookPayloadError("Unsupported Paymos webhook event_type.")

    data = event.data

    # Strict bool validation on is_test when present.
    if "is_test" in data:
        raw_is_test = data["is_test"]
        if not isinstance(raw_is_test, bool):
            raise WebhookPayloadError("Webhook data.is_test must be a boolean.")
        effective_is_test: bool | None = raw_is_test
    else:
        if default_is_test is not None and not isinstance(default_is_test, bool):
            raise ValueError("default_is_test must be a strict bool or None.")
        effective_is_test = default_is_test

    # Optional project_id validation (prj_*).
    project_id: str | None = None
    if data.get("project_id") is not None:
        raw_prj = data["project_id"]
        if not isinstance(raw_prj, str):
            raise WebhookPayloadError("Webhook data.project_id must be a string.")
        try:
            project_id = validate_project_id(raw_prj)
        except ValueError as exc:
            raise WebhookPayloadError("Webhook data.project_id is invalid.") from exc

    groups: list[str] = []
    status: str | None = None
    paid_late_at: int | None = None
    hosted_checkout_url: str | None = None
    payment_url: str | None = None

    if event.event_type.startswith("invoice."):
        resource_type = "invoice"
        raw_inv_id = data.get("invoice_id")
        if not isinstance(raw_inv_id, str):
            raise WebhookPayloadError("Invoice webhook requires string data.invoice_id.")
        try:
            resource_id = validate_prefixed_invoice_id(raw_inv_id)
            primary_group = invoice_group(
                resource_id, is_test=effective_is_test, require_prefix=True
            )
        except ValueError as exc:
            raise WebhookPayloadError("Invoice webhook data.invoice_id is invalid.") from exc

        hosted_checkout_url, payment_url = _validate_and_extract_checkout_urls(
            data,
            expected_invoice_id=resource_id,
        )

        # Validate top-level invoice currency (45 fiats + 5 crypto) and network (13 deposit networks).
        top_cur = data.get("currency")
        if top_cur is not None and not is_supported_currency(top_cur):
            raise WebhookPayloadError("Invoice webhook data.currency is not supported.")
        top_net = data.get("network")
        if top_net is not None and not is_deposit_network(top_net):
            raise WebhookPayloadError("Invoice webhook data.network is not a supported deposit network.")

        if event.event_type == "invoice.paid_late":
            raw_status = data.get("status")
            if not is_late_payment_eligible_status(raw_status):
                raise WebhookPayloadError(
                    "invoice.paid_late must preserve terminal status 'expired' or 'underpaid'."
                )
            raw_late_at = data.get("paid_late_at")
            if not _is_positive_unix_int(raw_late_at):
                raise WebhookPayloadError(
                    "invoice.paid_late requires a valid positive integer data.paid_late_at."
                )
            status = str(raw_status)
            paid_late_at = raw_late_at
        else:
            expected_status = INVOICE_EVENT_TO_STATUS[event.event_type]
            raw_status = data.get("status")
            if raw_status is not None:
                if not isinstance(raw_status, str) or raw_status != expected_status:
                    raise WebhookPayloadError("Invoice webhook status does not match event_type.")
                status = raw_status
            else:
                status = expected_status
            if data.get("paid_late_at") is not None:
                if not _is_positive_unix_int(data["paid_late_at"]):
                    raise WebhookPayloadError(
                        "Webhook data.paid_late_at must be a positive Unix timestamp."
                    )
                paid_late_at = data["paid_late_at"]

        raw_payment = data.get("payment")
        if raw_payment is not None:
            if not isinstance(raw_payment, Mapping):
                raise WebhookPayloadError("Invoice webhook data.payment must be an object.")
            p_net = raw_payment.get("network")
            if p_net is not None and not is_deposit_network(p_net):
                raise WebhookPayloadError("Invoice payment network is not supported.")
            p_cur = raw_payment.get("currency")
            if p_cur is not None and not is_crypto_currency(p_cur):
                raise WebhookPayloadError("Invoice payment currency is not supported.")

        groups.append(primary_group)

    elif event.event_type.startswith("withdrawal."):
        resource_type = "withdrawal"
        raw_wdr_id = data.get("withdrawal_id")
        if not isinstance(raw_wdr_id, str):
            raise WebhookPayloadError("Withdrawal webhook requires string data.withdrawal_id.")
        try:
            resource_id = validate_withdrawal_id(raw_wdr_id)
            primary_group = withdrawal_group(
                resource_id, is_test=effective_is_test, require_prefix=True
            )
        except ValueError as exc:
            raise WebhookPayloadError("Withdrawal webhook data.withdrawal_id is invalid.") from exc

        w_net = data.get("network")
        if w_net is not None and not is_withdrawal_network(w_net):
            raise WebhookPayloadError("Withdrawal network is not supported for payouts.")
        w_cur = data.get("currency")
        if w_cur is not None and not is_crypto_currency(w_cur):
            raise WebhookPayloadError("Withdrawal currency is not supported.")

        allowed_statuses = WITHDRAWAL_EVENT_TO_STATUS[event.event_type]
        raw_status = data.get("status")
        if raw_status is not None:
            if not isinstance(raw_status, str) or raw_status not in allowed_statuses:
                raise WebhookPayloadError("Withdrawal webhook status does not match event_type.")
            status = raw_status
        else:
            status = allowed_statuses[0]

        raw_ref_inv = data.get("invoice_id")
        if raw_ref_inv is not None:
            if not isinstance(raw_ref_inv, str):
                raise WebhookPayloadError("Refund withdrawal invoice_id must be a string.")
            try:
                validate_prefixed_invoice_id(raw_ref_inv)
            except ValueError as exc:
                raise WebhookPayloadError("Refund withdrawal invoice_id is invalid.") from exc

        groups.append(primary_group)

    elif event.event_type.startswith("payment_channel."):
        resource_type = "payment_channel"
        raw_ch_id = (
            data.get("payment_channel_id")
            if data.get("payment_channel_id") is not None
            else (data.get("channel_id") if data.get("channel_id") is not None else data.get("id"))
        )
        if not isinstance(raw_ch_id, str):
            raise WebhookPayloadError(
                "Payment channel webhook requires data.payment_channel_id, data.channel_id, or data.id."
            )
        try:
            resource_id = validate_resource_id(raw_ch_id)
            primary_group = payment_channel_group(resource_id, is_test=effective_is_test)
        except ValueError as exc:
            raise WebhookPayloadError("Payment channel identifier is invalid.") from exc

        # Strictly validate 11 Payment Channel networks ONLY (rejecting deposit-only NEAR and SUI).
        ch_net = data.get("network")
        if ch_net is not None and not is_payment_channel_network(ch_net):
            raise WebhookPayloadError(
                "Payment channel network must be one of the 11 supported Payment Channel networks."
            )
        ch_cur = data.get("currency")
        if ch_cur is not None and not is_crypto_currency(ch_cur):
            raise WebhookPayloadError("Payment channel currency is not supported.")

        expected_ch_status = PAYMENT_CHANNEL_EVENT_TO_STATUS[event.event_type]
        raw_status = data.get("status")
        if raw_status is not None:
            if not isinstance(raw_status, str) or raw_status != expected_ch_status:
                raise WebhookPayloadError(
                    "Payment channel webhook status does not match event_type."
                )
            status = raw_status
        else:
            status = expected_ch_status

        groups.append(primary_group)
    else:
        raise WebhookPayloadError("Unsupported Paymos webhook event family.")

    if project_id is not None and effective_is_test is not None:
        try:
            prj_group = project_group(project_id, is_test=effective_is_test)
        except ValueError as exc:
            raise WebhookPayloadError("Project group name exceeds Django Channels limits.") from exc
        if prj_group not in groups:
            groups.append(prj_group)

    payload = sanitize_broadcast_event(
        event,
        resource_type=resource_type,
        resource_id=resource_id,
        status=status,
        is_test=effective_is_test,
        project_id=project_id,
        paid_late_at=paid_late_at,
        hosted_checkout_url=hosted_checkout_url,
        payment_url=payment_url,
        secrets=secrets,
    )

    part_key = "unpartitioned" if effective_is_test is None else partition_label(effective_is_test)
    dedup_key = f"{part_key}:{event.event_id}"

    return BroadcastPlan(
        resource_type=resource_type,
        resource_id=resource_id,
        project_id=project_id,
        is_test=effective_is_test,
        groups=tuple(groups),
        payload=payload,
        dedup_key=dedup_key,
    )


def _problem_to_asgi_parts(
    problem: ProblemDetails,
    extra_headers: Mapping[str, str] | None = None,
) -> tuple[int, bytes, list[tuple[bytes, bytes]]]:
    headers_dict = problem_response_headers(extra_headers)
    asgi_headers = [
        (k.lower().encode("ascii"), v.encode("latin-1"))
        for k, v in headers_dict.items()
    ]
    return problem.status, problem.to_json().encode("utf-8"), asgi_headers


def _decode_asgi_headers(
    raw_headers: Any,
) -> tuple[list[tuple[str, str]], bool]:
    """Decode ASGI ``scope['headers']`` into ``(pairs, had_decode_error)``."""
    if raw_headers is None:
        return [], False
    if not isinstance(raw_headers, Sequence) or isinstance(raw_headers, (str, bytes, bytearray)):
        return [], True
    pairs: list[tuple[str, str]] = []
    had_err = False
    for entry in raw_headers:
        if not isinstance(entry, (tuple, list)) or len(entry) != 2:
            had_err = True
            continue
        raw_k, raw_v = entry
        try:
            k_str = (
                bytes(raw_k).decode("ascii")
                if isinstance(raw_k, (bytes, bytearray, memoryview))
                else raw_k
            )
            v_str = (
                bytes(raw_v).decode("latin-1")
                if isinstance(raw_v, (bytes, bytearray, memoryview))
                else raw_v
            )
        except UnicodeDecodeError:
            had_err = True
            continue
        if not isinstance(k_str, str) or not isinstance(v_str, str):
            had_err = True
            continue
        pairs.append((k_str, v_str))
    return pairs, had_err


def _decode_asgi_query_string(raw_qs: Any) -> tuple[str, bool]:
    """Decode ASGI ``scope['query_string']`` as strict UTF-8."""
    if raw_qs is None or raw_qs == b"" or raw_qs == "":
        return "", False
    if isinstance(raw_qs, (bytes, bytearray, memoryview)):
        try:
            return bytes(raw_qs).decode("utf-8", errors="strict"), False
        except UnicodeDecodeError:
            return "", True
    if isinstance(raw_qs, str):
        return raw_qs, False
    return "", True


class PaymosWebhookConsumer(AsyncHttpConsumer):
    """ASGI 3.0 HTTP consumer verifying Paymos webhooks and broadcasting sanitized updates over Django Channels.

    Configure via ``PaymosWebhookConsumer.as_asgi(...)``, subclass attributes, or Django
    settings (``PAYMOS_WEBHOOK_SECRET``, ``PAYMOS_SECONDARY_WEBHOOK_SECRET``,
    ``PAYMOS_WEBHOOK_TOLERANCE_SECONDS``, ``PAYMOS_WEBHOOK_MAX_BODY_BYTES``,
    ``PAYMOS_WEBHOOK_DEFAULT_IS_TEST``).
    """

    webhook_secret: str | None = None
    secondary_webhook_secret: str | None = None
    tolerance_seconds: int | None = None
    max_body_bytes: int | None = None
    default_is_test: bool | None = None
    dedup_store: EventDedupStore | None = None
    now_provider: Callable[[], int] | None = None

    @classmethod
    def as_asgi(cls, **initkwargs: Any) -> Any:
        """Mount consumer with a dedicated per-mount ``InMemoryEventDedupStore`` by default."""
        # Validate explicit initkwargs and subclass class defaults eagerly at mount time.
        eff_tol = initkwargs.get("tolerance_seconds", cls.tolerance_seconds)
        if eff_tol is not None:
            _validate_tolerance_seconds(eff_tol)
        eff_max = initkwargs.get("max_body_bytes", cls.max_body_bytes)
        if eff_max is not None:
            _validate_max_body_bytes(eff_max)
        eff_default_test = initkwargs.get("default_is_test", cls.default_is_test)
        if eff_default_test is not None:
            _validate_optional_bool(eff_default_test, "default_is_test")
        if initkwargs.get("dedup_store") is None and cls.dedup_store is None:
            initkwargs = dict(initkwargs)
            initkwargs["dedup_store"] = InMemoryEventDedupStore()
        return super().as_asgi(**initkwargs)

    def __init__(
        self,
        *args: Any,
        webhook_secret: str | None = None,
        secondary_webhook_secret: str | None = None,
        tolerance_seconds: int | None = None,
        max_body_bytes: int | None = None,
        default_is_test: bool | None = None,
        dedup_store: EventDedupStore | None = None,
        now_provider: Callable[[], int] | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        if webhook_secret is not None:
            self.webhook_secret = webhook_secret
        if secondary_webhook_secret is not None:
            self.secondary_webhook_secret = secondary_webhook_secret
        if tolerance_seconds is not None:
            self.tolerance_seconds = _validate_tolerance_seconds(tolerance_seconds)
        elif self.tolerance_seconds is not None:
            self.tolerance_seconds = _validate_tolerance_seconds(self.tolerance_seconds)
        if max_body_bytes is not None:
            self.max_body_bytes = _validate_max_body_bytes(max_body_bytes)
        elif self.max_body_bytes is not None:
            self.max_body_bytes = _validate_max_body_bytes(self.max_body_bytes)
        if default_is_test is not None:
            self.default_is_test = _validate_optional_bool(default_is_test, "default_is_test")
        elif self.default_is_test is not None:
            self.default_is_test = _validate_optional_bool(self.default_is_test, "default_is_test")
        if dedup_store is not None:
            self.dedup_store = dedup_store
        elif self.dedup_store is None:
            self.dedup_store = InMemoryEventDedupStore()
        if now_provider is not None:
            self.now_provider = now_provider

        self._body_buf = bytearray()
        self._body_size = 0
        self._empty_chunks = 0
        self._responded = False
        self._preflight_done = False
        self._header_pairs: list[tuple[str, str]] = []
        self._header_decode_error = False
        self._qs_decode_error = False
        self._query_string = ""

    def _effective_max_body_bytes(self) -> int:
        if self.max_body_bytes is not None:
            return _validate_max_body_bytes(self.max_body_bytes)
        setting_val = _read_django_setting("PAYMOS_WEBHOOK_MAX_BODY_BYTES", None)
        if setting_val is None:
            return DEFAULT_MAX_WEBHOOK_BODY_BYTES
        return _validate_max_body_bytes(setting_val)

    def _effective_tolerance_seconds(self) -> int:
        if self.tolerance_seconds is not None:
            return _validate_tolerance_seconds(self.tolerance_seconds)
        setting_val = _read_django_setting("PAYMOS_WEBHOOK_TOLERANCE_SECONDS", None)
        if setting_val is None:
            return DEFAULT_WEBHOOK_TOLERANCE_SECONDS
        return _validate_tolerance_seconds(setting_val)

    def _effective_default_is_test(self) -> bool | None:
        if self.default_is_test is not None:
            return _validate_optional_bool(self.default_is_test, "default_is_test")
        setting_val = _read_django_setting("PAYMOS_WEBHOOK_DEFAULT_IS_TEST", None)
        return _validate_optional_bool(setting_val, "PAYMOS_WEBHOOK_DEFAULT_IS_TEST")

    def _resolve_secrets(self) -> tuple[str | None, str | None]:
        primary = self.webhook_secret
        if primary is None:
            primary = _read_django_setting("PAYMOS_WEBHOOK_SECRET", None)
        secondary = self.secondary_webhook_secret
        if secondary is None:
            secondary = _read_django_setting("PAYMOS_SECONDARY_WEBHOOK_SECRET", None)
        return primary, secondary

    def _resolve_dedup_store(self) -> EventDedupStore:
        assert self.dedup_store is not None
        return self.dedup_store

    def _resolve_now(self) -> int:
        if self.now_provider is not None:
            return int(self.now_provider())
        return int(time.time())

    async def _send_problem_details(
        self,
        problem: ProblemDetails,
        extra_headers: Mapping[str, str] | None = None,
    ) -> None:
        if self._responded:
            return
        self._responded = True
        status, body_bytes, headers = _problem_to_asgi_parts(problem, extra_headers=extra_headers)
        await self.send_response(status, body_bytes, headers=headers)

    async def _send_webhook_error(self, exc: WebhookError) -> None:
        problem = webhook_error_to_problem(exc)
        extra: dict[str, str] | None = None
        if problem.status == 405:
            extra = {"Allow": "POST"}
        elif problem.status == 401:
            extra = {"WWW-Authenticate": PAYMOS_WWW_AUTHENTICATE}
        await self._send_problem_details(problem, extra_headers=extra)

    async def _send_json_ok(self, payload: Mapping[str, Any]) -> None:
        if self._responded:
            return
        self._responded = True
        body_bytes = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        headers = [
            (b"content-type", b"application/json; charset=utf-8"),
            (b"x-content-type-options", b"nosniff"),
            (b"cache-control", b"no-store"),
        ]
        await self.send_response(200, body_bytes, headers=headers)

    async def http_request(self, message: dict[str, Any]) -> None:
        """Stream ASGI HTTP request chunks enforcing 405 and 413 1 MiB cap BEFORE buffering."""
        if self._responded:
            return

        try:
            max_bytes = self._effective_max_body_bytes()
        except _InvalidConfigurationError:
            problem = build_problem_details(
                500,
                "invalid_configuration",
                "Webhook consumer configuration is invalid.",
            )
            await self._send_problem_details(problem)
            await self.disconnect()
            raise StopConsumer()

        if not self._preflight_done:
            self._preflight_done = True
            method = self.scope.get("method", "")
            if not isinstance(method, str) or method != "POST":
                await self._send_webhook_error(WebhookMethodNotAllowedError())
                await self.disconnect()
                raise StopConsumer()

            qs, qs_invalid = _decode_asgi_query_string(self.scope.get("query_string", b""))
            self._qs_decode_error = qs_invalid
            if not qs_invalid:
                if is_method_override_query_param(qs):
                    await self._send_webhook_error(
                        WebhookMethodNotAllowedError(reason="method_override_query")
                    )
                    await self.disconnect()
                    raise StopConsumer()
                self._query_string = qs

            pairs, had_decode_err = _decode_asgi_headers(self.scope.get("headers", []))
            self._header_pairs = pairs
            self._header_decode_error = had_decode_err

            te_vals: list[str] = []
            cl_vals: list[str] = []
            for name, val in pairs:
                lower = name.lower()
                if lower in _METHOD_OVERRIDE_HEADERS:
                    await self._send_webhook_error(
                        WebhookMethodNotAllowedError(reason="method_override_header")
                    )
                    await self.disconnect()
                    raise StopConsumer()
                if lower == "transfer-encoding":
                    te_vals.append(val)
                elif lower == "content-length":
                    cl_vals.append(val)

            # Fast-path 413 on declared canonical Content-Length > max_bytes BEFORE reading body.
            if (
                not te_vals
                and len(cl_vals) == 1
                and _is_canonical_cl(cl_vals[0])
                and (len(cl_vals[0]) > 18 or int(cl_vals[0]) > max_bytes)
            ):
                await self._send_webhook_error(WebhookPayloadTooLargeError())
                await self.disconnect()
                raise StopConsumer()

        chunk = message.get("body", b"")
        if not isinstance(chunk, (bytes, bytearray, memoryview)):
            self._body_buf.clear()
            await self._send_webhook_error(
                WebhookPayloadError("Webhook ASGI body chunk must be bytes.")
            )
            await self.disconnect()
            raise StopConsumer()

        chunk_len = len(chunk)
        if chunk_len == 0:
            if message.get("more_body", False):
                self._empty_chunks += 1
                if self._empty_chunks > _MAX_EMPTY_ASGI_CHUNKS:
                    self._body_buf.clear()
                    await self._send_webhook_error(
                        WebhookPayloadError("Excessive empty webhook body chunks.")
                    )
                    await self.disconnect()
                    raise StopConsumer()
        else:
            self._empty_chunks = 0
            if self._body_size + chunk_len > max_bytes:
                self._body_buf.clear()
                await self._send_webhook_error(WebhookPayloadTooLargeError())
                await self.disconnect()
                raise StopConsumer()
            self._body_buf.extend(chunk)
            self._body_size += chunk_len

        if not message.get("more_body", False):
            raw_body = bytes(self._body_buf)
            self._body_buf.clear()
            try:
                await self.handle(raw_body)
            finally:
                await self.disconnect()
                raise StopConsumer()

    async def handle(self, body: bytes) -> None:
        """Verify HTTP framing, HMAC signature, strict JSON, idempotency, and broadcast over Channels."""
        if self._responded:
            return

        try:
            max_bytes = self._effective_max_body_bytes()
            tolerance = self._effective_tolerance_seconds()
            effective_default_is_test = self._effective_default_is_test()
        except _InvalidConfigurationError:
            problem = build_problem_details(
                500,
                "invalid_configuration",
                "Webhook consumer configuration is invalid.",
            )
            await self._send_problem_details(problem)
            return

        primary_secret, secondary_secret = self._resolve_secrets()
        configured_secrets = tuple(
            s for s in (primary_secret, secondary_secret) if isinstance(s, str) and s
        )

        try:
            if self._header_decode_error or self._qs_decode_error:
                # 415 Content-Encoding MUST still take precedence over 400 header/query syntax errors.
                ce_vals = [v for k, v in self._header_pairs if k.lower() == "content-encoding"]
                validate_content_encoding_values(ce_vals)
                if self._header_decode_error:
                    raise WebhookHeaderError(
                        "HTTP header failed RFC 9110 decoding.",
                        reason="invalid_header_name",
                        problem_code="invalid_header",
                    )
                raise WebhookHeaderError(
                    "Request query string is not valid UTF-8.",
                    reason="invalid_query_string",
                    problem_code="invalid_header",
                )

            event, _verification = verify_http_webhook_request(
                method=self.scope.get("method", ""),
                headers=self._header_pairs,
                raw_body=body,
                secret=primary_secret,
                secondary_webhook_secret=secondary_secret,
                query_string=self._query_string,
                tolerance_seconds=tolerance,
                now_seconds=self._resolve_now(),
                max_body_bytes=max_bytes,
                require_known_event_type=True,
            )

            plan = plan_webhook_broadcast(
                event,
                default_is_test=effective_default_is_test,
                secrets=configured_secrets,
            )
        except WebhookError as exc:
            await self._send_webhook_error(exc)
            return
        except Exception:
            problem = build_problem_details(
                500,
                "internal_error",
                "An internal error occurred while validating the webhook.",
            )
            await self._send_problem_details(problem)
            return

        if self.channel_layer is None:
            problem = build_problem_details(
                503,
                "channel_layer_unavailable",
                "Django Channels layer is not configured for webhook broadcasting.",
            )
            await self._send_problem_details(problem)
            return

        # Scope dedup key by primary secret fingerprint as defense-in-depth if a shared store is supplied.
        secret_fp = (
            hashlib.sha256(primary_secret.encode("utf-8")).hexdigest()[:16]
            if isinstance(primary_secret, str) and primary_secret
            else "none"
        )
        scoped_dedup_key = f"{secret_fp}:{plan.dedup_key}"

        dedup = self._resolve_dedup_store()
        try:
            is_fresh = await dedup.check_and_mark(scoped_dedup_key)
        except Exception:
            problem = build_problem_details(
                503,
                "dedup_store_unavailable",
                "Webhook deduplication store is temporarily unavailable.",
            )
            await self._send_problem_details(problem)
            return

        if not is_fresh:
            await self._send_json_ok(
                {
                    "received": True,
                    "duplicate": True,
                    "event_id": plan.payload["event_id"],
                    "event_type": plan.payload["event_type"],
                    "broadcast_count": 0,
                }
            )
            return

        try:
            await self.broadcast_event(plan)
        except Exception:
            try:
                await dedup.unmark(scoped_dedup_key)
            except Exception:
                pass
            problem = build_problem_details(
                503,
                "broadcast_failed",
                "Failed to broadcast webhook event to channel layer.",
            )
            await self._send_problem_details(problem)
            return

        await self._send_json_ok(
            {
                "received": True,
                "duplicate": False,
                "event_id": plan.payload["event_id"],
                "event_type": plan.payload["event_type"],
                "broadcast_count": len(plan.groups),
            }
        )

    async def broadcast_event(self, plan: BroadcastPlan) -> None:
        """Broadcast ``plan.payload`` to every validated Channels group in ``plan.groups``."""
        assert self.channel_layer is not None
        for group_name in plan.groups:
            await self.channel_layer.group_send(
                group_name,
                {
                    "type": "paymos.event",
                    "group": group_name,
                    "payload": dict(plan.payload),
                },
            )


@dataclass(frozen=True)
class _Subscription:
    resource_type: str
    resource_id: str
    is_test: bool


def _parse_strict_query_bool(raw: str | None) -> bool | None:
    if raw is None:
        return None
    if raw == "true":
        return True
    if raw == "false":
        return False
    raise ValueError("is_test query parameter must be strictly 'true' or 'false'.")


def _extract_connect_subscription_target(
    scope: Mapping[str, Any],
    default_is_test: bool | None,
) -> tuple[str, str, bool] | None:
    """Extract optional URL-route subscription target ``(resource_type, resource_id, is_test)``."""
    url_route = scope.get("url_route")
    kwargs = url_route.get("kwargs") if isinstance(url_route, Mapping) else None
    if not isinstance(kwargs, Mapping):
        return None

    resource_type: str | None = None
    resource_id: str | None = None
    if "invoice_id" in kwargs:
        resource_type = "invoice"
        resource_id = kwargs["invoice_id"]
    elif "project_id" in kwargs:
        resource_type = "project"
        resource_id = kwargs["project_id"]
    elif "withdrawal_id" in kwargs:
        resource_type = "withdrawal"
        resource_id = kwargs["withdrawal_id"]
    elif "channel_id" in kwargs:
        resource_type = "payment_channel"
        resource_id = kwargs["channel_id"]
    elif "resource_type" in kwargs and "resource_id" in kwargs:
        resource_type = kwargs["resource_type"]
        resource_id = kwargs["resource_id"]
    else:
        return None

    if not isinstance(resource_type, str) or not isinstance(resource_id, str):
        raise ValueError("Subscription route parameters must be strings.")

    is_test: bool | None = None
    if "environment" in kwargs:
        env = kwargs["environment"]
        if env == "live":
            is_test = False
        elif env == "test":
            is_test = True
        else:
            raise ValueError("Route environment must be 'live' or 'test'.")
    elif "is_test" in kwargs:
        raw_val = kwargs["is_test"]
        if isinstance(raw_val, bool):
            is_test = raw_val
        elif isinstance(raw_val, str):
            is_test = _parse_strict_query_bool(raw_val)
        else:
            raise ValueError("Route is_test must be a boolean or 'true'/'false'.")
    else:
        qs_text, qs_err = _decode_asgi_query_string(scope.get("query_string", b""))
        if qs_err:
            raise ValueError("WebSocket query string is not valid UTF-8.")
        if qs_text:
            for k, v in parse_qsl(qs_text, keep_blank_values=True):
                if k == "is_test":
                    if is_test is not None:
                        raise ValueError("Duplicate is_test query parameter.")
                    is_test = _parse_strict_query_bool(v)

    if is_test is None:
        if isinstance(default_is_test, bool):
            is_test = default_is_test
        else:
            is_test = False

    return resource_type, resource_id, is_test


def _sanitize_ws_outbound_dict(obj: Mapping[str, Any]) -> dict[str, Any]:
    """Strictly allowlist and sanitize outbound WebSocket event fields without recursion.

    Drops arbitrary unallowlisted keys and nested structures so forged channel-layer
    messages can never trigger ``RecursionError`` or leak internal metadata to clients.
    """
    clean: dict[str, Any] = {}
    for key, val in obj.items():
        if not isinstance(key, str):
            continue
        if key in _WS_OUTBOUND_SCALAR_STR_KEYS:
            if isinstance(val, str):
                clean[key] = _sanitize_str(val, (), 256)
        elif key in _WS_OUTBOUND_INT_KEYS:
            if isinstance(val, int) and not isinstance(val, bool):
                clean[key] = val
        elif key in _WS_OUTBOUND_BOOL_KEYS:
            if isinstance(val, bool):
                clean[key] = val
        elif key == "payment" and isinstance(val, Mapping):
            safe_payment: dict[str, str] = {}
            for p_key, p_val in val.items():
                if isinstance(p_key, str) and p_key in _SAFE_PAYMENT_FIELD_SET and isinstance(p_val, str):
                    safe_payment[p_key] = _sanitize_str(p_val, (), 256)
            if safe_payment:
                clean["payment"] = safe_payment
    return clean


def _payload_matches_subscription(
    sub: _Subscription,
    event_type: str,
    payload: Mapping[str, Any],
) -> bool:
    """Strictly bind channel-layer event payload to the subscribed resource type and ID."""
    if sub.resource_type == "invoice":
        if not event_type.startswith("invoice."):
            return False
        res_type = payload.get("resource_type")
        if res_type is not None and res_type != "invoice":
            return False
        res_id = payload.get("resource_id")
        inv_id = payload.get("invoice_id")
        if res_id is not None and res_id != sub.resource_id:
            return False
        if inv_id is not None and inv_id != sub.resource_id:
            return False
        return res_id == sub.resource_id or inv_id == sub.resource_id

    if sub.resource_type == "project":
        return payload.get("project_id") == sub.resource_id

    if sub.resource_type == "withdrawal":
        if not event_type.startswith("withdrawal."):
            return False
        res_type = payload.get("resource_type")
        if res_type is not None and res_type != "withdrawal":
            return False
        res_id = payload.get("resource_id")
        wdr_id = payload.get("withdrawal_id")
        if res_id is not None and res_id != sub.resource_id:
            return False
        if wdr_id is not None and wdr_id != sub.resource_id:
            return False
        return res_id == sub.resource_id or wdr_id == sub.resource_id

    if sub.resource_type == "payment_channel":
        if not event_type.startswith("payment_channel."):
            return False
        res_type = payload.get("resource_type")
        if res_type is not None and res_type != "payment_channel":
            return False
        res_id = payload.get("resource_id")
        ch_id = payload.get("channel_id")
        if res_id is not None and res_id != sub.resource_id:
            return False
        if ch_id is not None and ch_id != sub.resource_id:
            return False
        return res_id == sub.resource_id or ch_id == sub.resource_id

    return False


class PaymosInvoiceUpdatesConsumer(AsyncJsonWebsocketConsumer):
    """Fail-closed authenticated Django Channels WebSocket consumer for real-time Paymos updates.

    Security invariants:
    - **Fail-closed authorization:** Requires a user-supplied
      ``authorize_subscription(scope, resource_type, resource_id, is_test)`` async hook
      (either passed to ``as_asgi(authorize_subscription=...)`` or overridden on a subclass).
      Unauthorized clients are rejected with WebSocket close code ``4403``.
    - **Strict Live/Sandbox partition isolation:** Every subscription requires a strict ``bool``
      ``is_test`` partition, joined to ``paymos.{live|test}.<kind>.<id>`` and verified again
      before every outbound ``send_json``.
    - **Strict resource binding & network defense-in-depth:** Drops mismatched resource IDs,
      wrong event families, and deposit-only ``NEAR``/``SUI`` on withdrawal/channel events.
    - **Monotonic invoice status enforcement:** Partition-scoped ``(is_test, invoice_id)``
      tracking never regresses terminal or open invoice states; accepts ``invoice.paid_late``
      ONLY from post-confirm states while preserving terminal ``expired`` / ``underpaid``
      with ``paid_late_at`` set (and never regresses post-``paid_late`` state).
    - **Hosted Checkout URL allowlist:** Strictly validates any ``hosted_checkout_url`` or
      ``payment_url`` ONLY on ``invoice.*`` events AND bound to ``invoice_id``.
    - **Bounded per-connection caps:** Enforces ``max_subscriptions`` (default ``50``),
      bounded incoming JSON frame size, and clean ``group_discard`` on disconnect.
    """

    authorize_subscription_hook: AuthorizationHook | None = None
    authorize_connect_hook: ConnectAuthorizationHook | None = None
    allowed_resource_types: tuple[str, ...] = ("invoice", "project")
    max_subscriptions: int = DEFAULT_MAX_SUBSCRIPTIONS
    max_client_message_bytes: int = DEFAULT_MAX_CLIENT_MESSAGE_BYTES
    default_is_test: bool | None = None

    def __init__(
        self,
        *args: Any,
        authorize_subscription: AuthorizationHook | None = None,
        authorize_connect: ConnectAuthorizationHook | None = None,
        allowed_resource_types: Sequence[str] | None = None,
        max_subscriptions: int | None = None,
        max_client_message_bytes: int | None = None,
        default_is_test: bool | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        if authorize_subscription is not None:
            self.authorize_subscription_hook = authorize_subscription
        if authorize_connect is not None:
            self.authorize_connect_hook = authorize_connect

        # Unconditionally validate effective configuration (catches both kwargs AND subclass class attrs).
        raw_allowed = (
            allowed_resource_types
            if allowed_resource_types is not None
            else self.allowed_resource_types
        )
        if isinstance(raw_allowed, (str, bytes)) or not isinstance(raw_allowed, Sequence):
            raise ValueError(
                f"allowed_resource_types must be a non-empty sequence subset of {RESOURCE_TYPES}."
            )
        types_tuple = tuple(raw_allowed)
        if not types_tuple or any(
            not isinstance(t, str) or t not in RESOURCE_TYPES for t in types_tuple
        ):
            raise ValueError(
                f"allowed_resource_types must be a non-empty subset of {RESOURCE_TYPES}."
            )
        self.allowed_resource_types = types_tuple

        eff_max_subs = max_subscriptions if max_subscriptions is not None else self.max_subscriptions
        if (
            isinstance(eff_max_subs, bool)
            or not isinstance(eff_max_subs, int)
            or not (1 <= eff_max_subs <= MAX_CONFIGURED_SUBSCRIPTIONS)
        ):
            raise ValueError(
                f"max_subscriptions must be an integer between 1 and {MAX_CONFIGURED_SUBSCRIPTIONS}."
            )
        self.max_subscriptions = eff_max_subs

        eff_max_msg = (
            max_client_message_bytes
            if max_client_message_bytes is not None
            else self.max_client_message_bytes
        )
        if (
            isinstance(eff_max_msg, bool)
            or not isinstance(eff_max_msg, int)
            or not (64 <= eff_max_msg <= DEFAULT_MAX_WEBHOOK_BODY_BYTES)
        ):
            raise ValueError("max_client_message_bytes must be between 64 and 1 MiB.")
        self.max_client_message_bytes = eff_max_msg

        eff_default_is_test = (
            default_is_test if default_is_test is not None else self.default_is_test
        )
        if eff_default_is_test is not None and not isinstance(eff_default_is_test, bool):
            raise TypeError("default_is_test must be a strict bool or None.")
        self.default_is_test = eff_default_is_test

        self._subscriptions: dict[str, _Subscription] = {}
        # Keyed by (is_test, invoice_id) -> (status, paid_late_seen) for strict cross-partition isolation.
        self._invoice_states: OrderedDict[tuple[bool, str], tuple[str, bool]] = OrderedDict()

    def _has_authorization_hook(self) -> bool:
        if self.authorize_subscription_hook is not None:
            return True
        return (
            type(self).authorize_subscription
            is not PaymosInvoiceUpdatesConsumer.authorize_subscription
        )

    async def authorize_subscription(
        self,
        scope: Mapping[str, Any],
        resource_type: str,
        resource_id: str,
        is_test: bool,
    ) -> bool:
        """Fail-closed default authorization hook. Override or pass ``authorize_subscription=...``."""
        if self.authorize_subscription_hook is None:
            return False
        result = self.authorize_subscription_hook(scope, resource_type, resource_id, is_test)
        if inspect.isawaitable(result):
            result = await result
        return result is True

    async def _run_authorize_subscription(
        self,
        resource_type: str,
        resource_id: str,
        is_test: bool,
    ) -> bool:
        if not self._has_authorization_hook():
            return False
        try:
            verdict = await self.authorize_subscription(
                self.scope, resource_type, resource_id, is_test
            )
            return verdict is True
        except Exception:
            return False

    async def _run_authorize_connect(self) -> bool:
        if self.authorize_connect_hook is None:
            return True
        try:
            res = self.authorize_connect_hook(self.scope)
            if inspect.isawaitable(res):
                res = await res
            return res is True
        except Exception:
            return False

    def _resolve_subscription_group(
        self,
        resource_type: Any,
        resource_id: Any,
        is_test: Any,
    ) -> tuple[str, str, str, bool]:
        if not isinstance(resource_type, str) or resource_type not in self.allowed_resource_types:
            raise ValueError("Unsupported or disallowed subscription resource_type.")
        partition_label(is_test)
        group_name = PaymosGroupNames.for_resource(resource_type, resource_id, is_test=is_test)
        return group_name, resource_type, resource_id, is_test

    async def connect(self) -> None:
        """Authenticate and optionally subscribe to a URL-routed invoice/project group (fail-closed 4403)."""
        if not self._has_authorization_hook():
            await self.close(code=WS_CLOSE_FORBIDDEN)
            return

        if not await self._run_authorize_connect():
            await self.close(code=WS_CLOSE_FORBIDDEN)
            return

        if self.channel_layer is None:
            await self.close(code=WS_CLOSE_SERVICE_UNAVAILABLE)
            return

        try:
            target = _extract_connect_subscription_target(self.scope, self.default_is_test)
        except (ValueError, TypeError):
            await self.close(code=WS_CLOSE_BAD_REQUEST)
            return

        if target is None:
            await self.accept()
            return

        raw_type, raw_id, is_test = target
        try:
            group_name, res_type, res_id, strict_is_test = self._resolve_subscription_group(
                raw_type, raw_id, is_test
            )
        except (ValueError, TypeError):
            await self.close(code=WS_CLOSE_BAD_REQUEST)
            return

        if not await self._run_authorize_subscription(res_type, res_id, strict_is_test):
            await self.close(code=WS_CLOSE_FORBIDDEN)
            return

        try:
            await self.channel_layer.group_add(group_name, self.channel_name)
        except Exception:
            await self.close(code=WS_CLOSE_SERVICE_UNAVAILABLE)
            return

        self._subscriptions[group_name] = _Subscription(
            resource_type=res_type,
            resource_id=res_id,
            is_test=strict_is_test,
        )
        await self.accept()
        await self.send_json(
            {
                "type": "subscribed",
                "resource_type": res_type,
                "resource_id": res_id,
                "is_test": strict_is_test,
                "group": group_name,
            }
        )

    async def receive(
        self,
        text_data: str | None = None,
        bytes_data: bytes | None = None,
        **kwargs: Any,
    ) -> None:
        """Enforce bounded strict RFC 8259 JSON decoding on client WebSocket frames."""
        if bytes_data is not None or not isinstance(text_data, str):
            await self.send_json(
                {
                    "type": "rejected",
                    "code": "invalid_message",
                    "detail": "WebSocket frame must be a UTF-8 JSON text message.",
                }
            )
            return
        # Fast char-length pre-check BEFORE allocating a UTF-8 encoded copy.
        if (
            len(text_data) > self.max_client_message_bytes
            or len(text_data.encode("utf-8", errors="replace")) > self.max_client_message_bytes
        ):
            await self.send_json(
                {
                    "type": "rejected",
                    "code": "message_too_large",
                    "detail": "WebSocket message exceeds maximum allowed size.",
                }
            )
            return
        try:
            parsed = strict_json_loads(text_data, max_body_bytes=self.max_client_message_bytes)
        except WebhookError:
            await self.send_json(
                {
                    "type": "rejected",
                    "code": "invalid_json",
                    "detail": "WebSocket message is not valid RFC 8259 JSON.",
                }
            )
            return
        await self.receive_json(parsed, **kwargs)

    async def receive_json(self, content: Any, **kwargs: Any) -> None:
        """Handle dynamic ``subscribe``, ``unsubscribe``, and ``ping`` commands with fail-closed auth."""
        if not isinstance(content, dict):
            await self.send_json(
                {
                    "type": "rejected",
                    "code": "invalid_message",
                    "detail": "WebSocket command must be a JSON object.",
                }
            )
            return

        action = content.get("action")
        if action == "ping":
            await self.send_json({"type": "pong"})
            return

        if action == "subscribe":
            if self.channel_layer is None:
                await self.close(code=WS_CLOSE_SERVICE_UNAVAILABLE)
                return
            try:
                group_name, res_type, res_id, strict_is_test = self._resolve_subscription_group(
                    content.get("resource_type"),
                    content.get("resource_id"),
                    content.get("is_test"),
                )
            except (ValueError, TypeError):
                await self.send_json(
                    {
                        "type": "rejected",
                        "code": "invalid_subscription",
                        "detail": "Invalid resource_type, resource_id, or boolean is_test partition.",
                    }
                )
                return

            if group_name in self._subscriptions:
                await self.send_json(
                    {
                        "type": "subscribed",
                        "resource_type": res_type,
                        "resource_id": res_id,
                        "is_test": strict_is_test,
                        "group": group_name,
                    }
                )
                return

            if len(self._subscriptions) >= self.max_subscriptions:
                await self.send_json(
                    {
                        "type": "rejected",
                        "code": "subscription_limit_exceeded",
                        "detail": "Maximum active subscriptions per WebSocket connection reached.",
                    }
                )
                return

            if not await self._run_authorize_subscription(res_type, res_id, strict_is_test):
                await self.close(code=WS_CLOSE_FORBIDDEN)
                return

            try:
                await self.channel_layer.group_add(group_name, self.channel_name)
            except Exception:
                await self.close(code=WS_CLOSE_SERVICE_UNAVAILABLE)
                return

            self._subscriptions[group_name] = _Subscription(
                resource_type=res_type,
                resource_id=res_id,
                is_test=strict_is_test,
            )
            await self.send_json(
                {
                    "type": "subscribed",
                    "resource_type": res_type,
                    "resource_id": res_id,
                    "is_test": strict_is_test,
                    "group": group_name,
                }
            )
            return

        if action == "unsubscribe":
            if self.channel_layer is None:
                return
            try:
                group_name, res_type, res_id, strict_is_test = self._resolve_subscription_group(
                    content.get("resource_type"),
                    content.get("resource_id"),
                    content.get("is_test"),
                )
            except (ValueError, TypeError):
                await self.send_json(
                    {
                        "type": "rejected",
                        "code": "invalid_subscription",
                        "detail": "Invalid unsubscribe target.",
                    }
                )
                return

            removed = self._subscriptions.pop(group_name, None)
            if removed is not None:
                try:
                    await self.channel_layer.group_discard(group_name, self.channel_name)
                except Exception:
                    pass
            await self.send_json(
                {
                    "type": "unsubscribed",
                    "resource_type": res_type,
                    "resource_id": res_id,
                    "is_test": strict_is_test,
                    "group": group_name,
                }
            )
            return

        await self.send_json(
            {
                "type": "rejected",
                "code": "unsupported_action",
                "detail": "Supported actions are 'subscribe', 'unsubscribe', and 'ping'.",
            }
        )

    def _record_invoice_state(
        self,
        is_test: bool,
        invoice_id: str,
        status: str,
        *,
        paid_late_seen: bool,
    ) -> None:
        key = (is_test, invoice_id)
        self._invoice_states[key] = (status, paid_late_seen)
        self._invoice_states.move_to_end(key)
        while len(self._invoice_states) > _MAX_TRACKED_INVOICE_STATES:
            self._invoice_states.popitem(last=False)

    async def paymos_event(self, event: Mapping[str, Any]) -> None:
        """Channels group handler forwarding validated, monotonic, partition-isolated events to the client."""
        if not isinstance(event, Mapping):
            return
        group_name = event.get("group")
        payload = event.get("payload")
        if not isinstance(group_name, str) or not isinstance(payload, Mapping):
            return

        sub = self._subscriptions.get(group_name)
        if sub is None:
            return

        # Defense-in-depth strict Live/Sandbox partition check.
        event_is_test = payload.get("is_test")
        if not isinstance(event_is_test, bool) or event_is_test is not sub.is_test:
            return

        event_type = payload.get("event_type")
        if not isinstance(event_type, str) or not is_webhook_event(event_type):
            return

        # Defense-in-depth strict subscription resource binding.
        if not _payload_matches_subscription(sub, event_type, payload):
            return

        # Defense-in-depth network validation (blocks deposit-only NEAR/SUI on withdrawal/channel events).
        if event_type.startswith("withdrawal."):
            w_net = payload.get("network")
            if w_net is not None and not is_withdrawal_network(w_net):
                return
        elif event_type.startswith("payment_channel."):
            ch_net = payload.get("network")
            if ch_net is not None and not is_payment_channel_network(ch_net):
                return
        elif event_type.startswith("invoice."):
            inv_net = payload.get("network")
            if inv_net is not None and not is_deposit_network(inv_net):
                return
            raw_payment = payload.get("payment")
            if isinstance(raw_payment, Mapping):
                p_net = raw_payment.get("network")
                if p_net is not None and not is_deposit_network(p_net):
                    return

        # Checkout URLs are strictly allowlisted ONLY on invoice.* events and bound to invoice_id.
        if not event_type.startswith("invoice."):
            if payload.get("hosted_checkout_url") is not None or payload.get("payment_url") is not None:
                return
        else:
            raw_res_id = payload.get("resource_id")
            raw_inv_id = payload.get("invoice_id")
            if (
                raw_res_id is not None
                and raw_inv_id is not None
                and raw_res_id != raw_inv_id
            ):
                return
            inv_id = raw_res_id if raw_res_id is not None else raw_inv_id
            status = payload.get("status")
            if not isinstance(inv_id, str) or not is_invoice_status(status):
                return
            assert isinstance(status, str)

            for url_key in ("hosted_checkout_url", "payment_url"):
                raw_url = payload.get(url_key)
                if raw_url is not None:
                    if not isinstance(raw_url, str) or not is_valid_checkout_url(
                        raw_url, expected_invoice_id=inv_id
                    ):
                        return

            # Partition-scoped monotonic invoice status & post-paid_late protection.
            state_key = (sub.is_test, inv_id)
            prev_entry = self._invoice_states.get(state_key)
            prev_status = prev_entry[0] if prev_entry is not None else None
            prev_paid_late = prev_entry[1] if prev_entry is not None else False

            if event_type == "invoice.paid_late":
                if not is_late_payment_eligible_status(status):
                    return
                if not _is_positive_unix_int(payload.get("paid_late_at")):
                    return
                # Reject invoice.paid_late from awaiting_client or contradictory terminal states.
                if prev_status is not None and prev_status not in (
                    "awaiting_payment",
                    "confirming",
                    "underpaid_waiting",
                    status,
                ):
                    return
                self._record_invoice_state(sub.is_test, inv_id, status, paid_late_seen=True)
            else:
                expected_status = INVOICE_EVENT_TO_STATUS.get(event_type)
                if expected_status is None or status != expected_status:
                    return
                has_paid_late_ts = _is_positive_unix_int(payload.get("paid_late_at"))
                if prev_paid_late and not has_paid_late_ts:
                    # Never let a delayed/duplicate terminal event without paid_late_at regress UI state.
                    return
                if prev_status is not None and not can_transition_invoice_status(prev_status, status):
                    return
                self._record_invoice_state(
                    sub.is_test,
                    inv_id,
                    status,
                    paid_late_seen=prev_paid_late or has_paid_late_ts,
                )

        safe_payload = _sanitize_ws_outbound_dict(payload)
        await self.send_json(
            {
                "type": "paymos.event",
                "group": group_name,
                "event": safe_payload,
            }
        )

    async def disconnect(self, close_code: int) -> None:
        """Safely discard all joined Django Channels groups and clear per-connection state."""
        groups_to_leave = list(self._subscriptions.keys())
        self._subscriptions.clear()
        self._invoice_states.clear()
        if self.channel_layer is not None:
            for group_name in groups_to_leave:
                try:
                    await self.channel_layer.group_discard(group_name, self.channel_name)
                except Exception:
                    continue
