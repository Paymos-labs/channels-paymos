"""End-to-end Django Channels 4.x ASGI integration tests (HttpCommunicator + WebsocketCommunicator + InMemoryChannelLayer)."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest
from channels.layers import get_channel_layer
from channels.routing import ProtocolTypeRouter, URLRouter
from channels.testing import HttpCommunicator, WebsocketCommunicator
from django.test import override_settings
from django.urls import path

from channels_paymos import (
    DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    PAYMOS_WWW_AUTHENTICATE,
    PROBLEM_CONTENT_TYPE,
    REDACTED,
    WS_CLOSE_BAD_REQUEST,
    WS_CLOSE_FORBIDDEN,
    WS_CLOSE_SERVICE_UNAVAILABLE,
    InMemoryEventDedupStore,
    PaymosGroupNames,
    PaymosInvoiceUpdatesConsumer,
    PaymosWebhookConsumer,
    build_webhook_signature_header,
    get_http_urlpatterns,
    get_websocket_urlpatterns,
)

PRIMARY_SECRET = "whsec_channels_live_primary"
SECONDARY_SECRET = "whsec_channels_live_secondary"
TS = 1_700_000_000


def _make_webhook_bytes(
    *,
    event_id: str,
    event_type: str,
    data: dict[str, Any],
    version: int = 1,
    occurred_at: int = TS,
) -> bytes:
    return json.dumps(
        {
            "event_id": event_id,
            "event_type": event_type,
            "version": version,
            "occurred_at": occurred_at,
            "data": data,
        },
        separators=(",", ":"),
    ).encode("utf-8")


def _headers_map(response: dict[str, Any]) -> dict[str, str]:
    return {k.decode("ascii").lower(): v.decode("latin-1") for k, v in response["headers"]}


async def _post_webhook(
    app: Any,
    body: bytes,
    *,
    secret: str = PRIMARY_SECRET,
    signature_header: str | None = None,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
    method: str = "POST",
    path: str = "/webhooks/paymos/",
    content_type: bytes | None = b"application/json; charset=utf-8",
    include_content_length: bool = True,
) -> dict[str, Any]:
    sig = signature_header if signature_header is not None else build_webhook_signature_header(secret, TS, body)
    headers: list[tuple[bytes, bytes]] = []
    if content_type is not None:
        headers.append((b"content-type", content_type))
    if include_content_length:
        headers.append((b"content-length", str(len(body)).encode("ascii")))
    if sig != "":
        headers.append((b"x-webhook-signature", sig.encode("ascii")))
    if extra_headers:
        headers.extend(extra_headers)

    comm = HttpCommunicator(app, method, path, body=body, headers=headers)
    return await comm.get_response(timeout=5)


async def test_webhook_consumer_http_framing_and_error_responses() -> None:
    dedup = InMemoryEventDedupStore()
    app = PaymosWebhookConsumer.as_asgi(
        webhook_secret=PRIMARY_SECRET,
        secondary_webhook_secret=SECONDARY_SECRET,
        dedup_store=dedup,
        now_provider=lambda: TS,
    )

    valid_body = _make_webhook_bytes(
        event_id="evt_http_ok_1",
        event_type="invoice.paid",
        data={"invoice_id": "inv_http_1", "status": "paid", "is_test": False},
    )

    # 1. Valid single-secret webhook -> 200
    resp = await _post_webhook(app, valid_body)
    assert resp["status"] == 200
    hdrs = _headers_map(resp)
    assert hdrs["content-type"] == "application/json; charset=utf-8"
    assert hdrs["x-content-type-options"] == "nosniff"
    assert hdrs["cache-control"] == "no-store"
    payload = json.loads(resp["body"].decode("utf-8"))
    assert payload == {
        "received": True,
        "duplicate": False,
        "event_id": "evt_http_ok_1",
        "event_type": "invoice.paid",
        "broadcast_count": 1,
    }

    # 2. Idempotent duplicate delivery -> 200 duplicate=True, broadcast_count=0
    resp_dup = await _post_webhook(app, valid_body)
    assert resp_dup["status"] == 200
    dup_payload = json.loads(resp_dup["body"].decode("utf-8"))
    assert dup_payload["duplicate"] is True
    assert dup_payload["broadcast_count"] == 0

    # 3. Dual-secret rotation (secondary secret) -> 200
    rot_body = _make_webhook_bytes(
        event_id="evt_http_rot_2",
        event_type="invoice.confirming",
        data={"invoice_id": "inv_http_2", "status": "confirming", "is_test": False},
    )
    resp_rot = await _post_webhook(app, rot_body, secret=SECONDARY_SECRET)
    assert resp_rot["status"] == 200

    # 4. Invalid signature -> 401 RFC 9457 ProblemDetails + WWW-Authenticate
    resp_401 = await _post_webhook(app, rot_body, signature_header=f"t={TS},v1={'a' * 64}")
    assert resp_401["status"] == 401
    h401 = _headers_map(resp_401)
    assert h401["content-type"] == PROBLEM_CONTENT_TYPE
    assert h401["www-authenticate"] == PAYMOS_WWW_AUTHENTICATE
    assert h401["x-content-type-options"] == "nosniff"
    assert h401["cache-control"] == "no-store"
    p401 = json.loads(resp_401["body"].decode("utf-8"))
    assert p401["code"] == "invalid_signature"
    assert PRIMARY_SECRET not in resp_401["body"].decode("utf-8")

    # 5. Expired timestamp (replay) -> 401
    stale_sig = build_webhook_signature_header(PRIMARY_SECRET, TS - 301, rot_body)
    resp_replay = await _post_webhook(app, rot_body, signature_header=stale_sig)
    assert resp_replay["status"] == 401

    # 6. Wrong method -> 405 + Allow: POST
    resp_405 = await _post_webhook(app, valid_body, method="GET")
    assert resp_405["status"] == 405
    h405 = _headers_map(resp_405)
    assert h405["allow"] == "POST"
    assert h405["content-type"] == PROBLEM_CONTENT_TYPE

    # Method override header & query -> 405
    resp_ovr_hdr = await _post_webhook(
        app,
        valid_body,
        extra_headers=[(b"x-http-method-override", b"DELETE")],
    )
    assert resp_ovr_hdr["status"] == 405
    resp_ovr_qs = await _post_webhook(app, valid_body, path="/webhooks/paymos/?_method=DELETE")
    assert resp_ovr_qs["status"] == 405

    # 7. Oversized > 1 MiB -> 413 (even with Content-Encoding: gzip -> 413 beats 415!)
    big_body = b"x" * (DEFAULT_MAX_WEBHOOK_BODY_BYTES + 1)
    resp_413 = await _post_webhook(
        app,
        big_body,
        extra_headers=[(b"content-encoding", b"gzip")],
    )
    assert resp_413["status"] == 413
    assert json.loads(resp_413["body"].decode("utf-8"))["code"] == "payload_too_large"

    # 8. Streaming multi-chunk > 1 MiB without Content-Length -> 413 without buffering all chunks
    sent_messages: list[dict[str, Any]] = []
    chunks = [
        {"type": "http.request", "body": b"A" * 600_000, "more_body": True},
        {"type": "http.request", "body": b"B" * 600_000, "more_body": True},
    ]
    chunk_iter = iter(chunks)

    async def fake_receive() -> dict[str, Any]:
        return next(chunk_iter, {"type": "http.disconnect"})

    async def fake_send(msg: dict[str, Any]) -> None:
        sent_messages.append(msg)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "https",
        "path": "/webhooks/paymos/",
        "query_string": b"",
        "headers": [
            (b"content-type", b"application/json"),
            (b"transfer-encoding", b"chunked"),
        ],
    }
    await app(scope, fake_receive, fake_send)
    assert sent_messages[0]["type"] == "http.response.start"
    assert sent_messages[0]["status"] == 413

    # 9. Wrong Content-Encoding -> 415
    resp_ce = await _post_webhook(app, rot_body, extra_headers=[(b"content-encoding", b"gzip")])
    assert resp_ce["status"] == 415

    # 10. Wrong Content-Type -> 415
    resp_ct = await _post_webhook(app, rot_body, content_type=b"text/plain")
    assert resp_ct["status"] == 415

    # 11. Conflicting CL + TE -> 400
    resp_clte = await _post_webhook(
        app,
        rot_body,
        extra_headers=[(b"transfer-encoding", b"chunked")],
        include_content_length=True,
    )
    assert resp_clte["status"] == 400
    assert json.loads(resp_clte["body"].decode("utf-8"))["code"] == "invalid_framing"

    # 12. Forbidden legacy signature alias -> 400
    vendor = "paymos"
    resp_alias = await _post_webhook(
        app,
        rot_body,
        extra_headers=[(f"x-{vendor}-signature".encode("ascii"), b"abc")],
    )
    assert resp_alias["status"] == 400
    assert json.loads(resp_alias["body"].decode("utf-8"))["code"] == "unsupported_signature_header"


async def test_webhook_consumer_domain_validation_paid_late_and_channel_networks() -> None:
    dedup = InMemoryEventDedupStore()
    app = PaymosWebhookConsumer.as_asgi(
        webhook_secret=PRIMARY_SECRET,
        dedup_store=dedup,
        now_provider=lambda: TS,
    )

    # Valid invoice.paid_late (status="underpaid" + paid_late_at) -> 200
    ok_late = _make_webhook_bytes(
        event_id="evt_late_ok",
        event_type="invoice.paid_late",
        data={
            "invoice_id": "inv_late_ok",
            "status": "underpaid",
            "paid_late_at": TS - 5,
            "is_test": False,
        },
    )
    assert (await _post_webhook(app, ok_late))["status"] == 200

    # Invalid invoice.paid_late with status="paid" -> 400
    bad_late = _make_webhook_bytes(
        event_id="evt_late_bad",
        event_type="invoice.paid_late",
        data={
            "invoice_id": "inv_late_bad",
            "status": "paid",
            "paid_late_at": TS - 5,
            "is_test": False,
        },
    )
    assert (await _post_webhook(app, bad_late))["status"] == 400

    # payment_channel.* on TON -> 200; on NEAR or SUI -> 400
    ok_ch = _make_webhook_bytes(
        event_id="evt_ch_ton",
        event_type="payment_channel.deposit.confirmed",
        data={"id": "pcd_ton_1", "network": "TON", "currency": "USDT", "status": "confirmed", "is_test": False},
    )
    assert (await _post_webhook(app, ok_ch))["status"] == 200

    for bad_net in ("NEAR", "SUI"):
        bad_ch = _make_webhook_bytes(
            event_id=f"evt_ch_{bad_net}",
            event_type="payment_channel.deposit.confirmed",
            data={"id": "pcd_bad", "network": bad_net, "currency": "USDT", "status": "confirmed", "is_test": False},
        )
        assert (await _post_webhook(app, bad_ch))["status"] == 400


async def test_webhook_consumer_django_settings_fallback() -> None:
    dedup = InMemoryEventDedupStore()
    app = PaymosWebhookConsumer.as_asgi(dedup_store=dedup, now_provider=lambda: TS)
    body = _make_webhook_bytes(
        event_id="evt_settings_1",
        event_type="withdrawal.completed",
        data={"withdrawal_id": "wdr_set_1", "network": "TRC20", "currency": "USDT", "status": "completed", "is_test": False},
    )
    with override_settings(PAYMOS_WEBHOOK_SECRET=PRIMARY_SECRET):
        resp = await _post_webhook(app, body)
        assert resp["status"] == 200


async def test_websocket_fail_closed_authorization_4403() -> None:
    # 1. No authorize_subscription hook -> fail-closed 4403
    unconfigured = PaymosInvoiceUpdatesConsumer.as_asgi()
    comm = WebsocketCommunicator(unconfigured, "/ws/paymos/invoices/inv_1/")
    connected, close_code = await comm.connect()
    assert connected is False
    assert close_code == WS_CLOSE_FORBIDDEN

    # 2. Hook returns False / non-bool / raises -> fail-closed 4403
    async def deny_hook(scope: Any, rtype: str, rid: str, is_test: bool) -> Any:
        if rid == "inv_truthy":
            return "yes"  # non-bool truthy MUST be rejected!
        if rid == "inv_boom":
            raise RuntimeError("db offline")
        return False

    ws_router = URLRouter(get_websocket_urlpatterns(authorize_subscription=deny_hook))

    for target_path in (
        "/ws/paymos/invoices/inv_denied/?is_test=false",
        "/ws/paymos/invoices/inv_truthy/?is_test=false",
        "/ws/paymos/invoices/inv_boom/?is_test=false",
    ):
        c = WebsocketCommunicator(ws_router, target_path)
        connected, code = await c.connect()
        assert connected is False
        assert code == WS_CLOSE_FORBIDDEN

    # 3. Invalid resource ID or invalid is_test query param -> 4400
    async def allow_all(scope: Any, rtype: str, rid: str, is_test: bool) -> bool:
        return True

    ok_router = URLRouter(get_websocket_urlpatterns(authorize_subscription=allow_all))
    c_bad_id = WebsocketCommunicator(ok_router, "/ws/paymos/invoices/sk_test_bad1/?is_test=false")
    connected, code = await c_bad_id.connect()
    assert connected is False
    assert code == WS_CLOSE_BAD_REQUEST

    c_bad_qs = WebsocketCommunicator(ok_router, "/ws/paymos/invoices/inv_ok1/?is_test=maybe")
    connected, code = await c_bad_qs.connect()
    assert connected is False
    assert code == WS_CLOSE_BAD_REQUEST


async def test_end_to_end_webhook_to_websocket_monotonic_paid_late_and_partition_isolation() -> None:
    dedup = InMemoryEventDedupStore()

    async def authorize(scope: Any, resource_type: str, resource_id: str, is_test: bool) -> bool:
        return resource_id in {"inv_flow_1", "inv_late_2", "inv_shared", "prj_shared"}

    application = ProtocolTypeRouter(
        {
            "http": URLRouter(
                get_http_urlpatterns(
                    webhook_secret=PRIMARY_SECRET,
                    dedup_store=dedup,
                    now_provider=lambda: TS,
                )
            ),
            "websocket": URLRouter(
                get_websocket_urlpatterns(authorize_subscription=authorize)
            ),
        }
    )

    # Connect live checkout client for inv_flow_1
    ws_live = WebsocketCommunicator(application, "/ws/paymos/invoices/inv_flow_1/?is_test=false")
    connected, _ = await ws_live.connect()
    assert connected is True
    sub_ack = await ws_live.receive_json_from()
    assert sub_ack == {
        "type": "subscribed",
        "resource_type": "invoice",
        "resource_id": "inv_flow_1",
        "is_test": False,
        "group": "paymos.live.invoice.inv_flow_1",
    }

    # Drive monotonic lifecycle: awaiting_payment -> confirming -> paid
    for idx, (ev_type, status) in enumerate(
        [
            ("invoice.awaiting_payment", "awaiting_payment"),
            ("invoice.confirming", "confirming"),
            ("invoice.paid", "paid"),
        ],
        start=1,
    ):
        body = _make_webhook_bytes(
            event_id=f"evt_flow_{idx}",
            event_type=ev_type,
            data={
                "invoice_id": "inv_flow_1",
                "status": status,
                "is_test": False,
                "hosted_checkout_url": "https://checkout.paymos.io/invoice/inv_flow_1",
                "external_order_id": f"order-{idx} {PRIMARY_SECRET}",
            },
        )
        resp = await _post_webhook(application, body)
        assert resp["status"] == 200
        frame = await ws_live.receive_json_from()
        assert frame["type"] == "paymos.event"
        assert frame["event"]["event_type"] == ev_type
        assert frame["event"]["status"] == status
        assert frame["event"]["hosted_checkout_url"] == "https://checkout.paymos.io/invoice/inv_flow_1"
        assert PRIMARY_SECRET not in json.dumps(frame)
        assert REDACTED in frame["event"]["external_order_id"]

    # Stale regression (confirming arriving after paid) MUST be dropped by WebSocket consumer!
    stale_body = _make_webhook_bytes(
        event_id="evt_flow_stale_reg",
        event_type="invoice.confirming",
        data={"invoice_id": "inv_flow_1", "status": "confirming", "is_test": False},
    )
    assert (await _post_webhook(application, stale_body))["status"] == 200
    assert await ws_live.receive_nothing(timeout=0.15) is True

    # Forged unallowlisted hosted_checkout_url injected directly onto channel layer MUST be dropped!
    layer = get_channel_layer()
    assert layer is not None
    await layer.group_send(
        "paymos.live.invoice.inv_flow_1",
        {
            "type": "paymos.event",
            "group": "paymos.live.invoice.inv_flow_1",
            "payload": {
                "event_id": "evt_forged_url",
                "event_type": "invoice.paid",
                "version": 1,
                "occurred_at": TS,
                "is_test": False,
                "resource_type": "invoice",
                "resource_id": "inv_flow_1",
                "status": "paid",
                "hosted_checkout_url": "https://evil.example/invoice/inv_flow_1",
            },
        },
    )
    assert await ws_live.receive_nothing(timeout=0.15) is True
    await ws_live.disconnect()

    # Verify invoice.expired -> invoice.paid_late keeps terminal status "expired" + paid_late_at
    ws_late = WebsocketCommunicator(application, "/ws/paymos/invoices/inv_late_2/?is_test=false")
    connected, _ = await ws_late.connect()
    assert connected is True
    await ws_late.receive_json_from()

    exp_body = _make_webhook_bytes(
        event_id="evt_late_exp",
        event_type="invoice.expired",
        data={"invoice_id": "inv_late_2", "status": "expired", "is_test": False},
    )
    late_body = _make_webhook_bytes(
        event_id="evt_late_hit",
        event_type="invoice.paid_late",
        data={
            "invoice_id": "inv_late_2",
            "status": "expired",
            "paid_late_at": TS + 10,
            "is_test": False,
        },
    )
    assert (await _post_webhook(application, exp_body))["status"] == 200
    msg_exp = await ws_late.receive_json_from()
    assert msg_exp["event"]["status"] == "expired"

    assert (await _post_webhook(application, late_body))["status"] == 200
    msg_late = await ws_late.receive_json_from()
    assert msg_late["event"]["event_type"] == "invoice.paid_late"
    assert msg_late["event"]["status"] == "expired"
    assert msg_late["event"]["paid_late_at"] == TS + 10
    await ws_late.disconnect()

    # Cross-partition Live vs Sandbox isolation on SAME invoice_id & project_id!
    ws_prod_prj = WebsocketCommunicator(application, "/ws/paymos/projects/prj_shared/?is_test=false")
    ws_sand_prj = WebsocketCommunicator(application, "/ws/paymos/projects/prj_shared/?is_test=true")
    assert (await ws_prod_prj.connect())[0] is True
    assert (await ws_sand_prj.connect())[0] is True
    ack_prod = await ws_prod_prj.receive_json_from()
    ack_sand = await ws_sand_prj.receive_json_from()
    assert ack_prod["group"] == PaymosGroupNames.project("prj_shared", is_test=False)
    assert ack_sand["group"] == PaymosGroupNames.project("prj_shared", is_test=True)

    # Sandbox webhook arrives ONLY at Sandbox subscriber (NEVER Live!)
    sand_body = _make_webhook_bytes(
        event_id="evt_part_sand",
        event_type="invoice.paid",
        data={
            "invoice_id": "inv_shared",
            "project_id": "prj_shared",
            "status": "paid",
            "is_test": True,
        },
    )
    assert (await _post_webhook(application, sand_body))["status"] == 200
    sand_msg = await ws_sand_prj.receive_json_from()
    assert sand_msg["event"]["is_test"] is True
    assert sand_msg["event"]["event_id"] == "evt_part_sand"
    assert await ws_prod_prj.receive_nothing(timeout=0.15) is True

    # Live webhook arrives ONLY at Live subscriber (NEVER Sandbox!)
    live_body = _make_webhook_bytes(
        event_id="evt_part_live",
        event_type="invoice.paid",
        data={
            "invoice_id": "inv_shared",
            "project_id": "prj_shared",
            "status": "paid",
            "is_test": False,
        },
    )
    assert (await _post_webhook(application, live_body))["status"] == 200
    live_msg = await ws_prod_prj.receive_json_from()
    assert live_msg["event"]["is_test"] is False
    assert live_msg["event"]["event_id"] == "evt_part_live"
    assert await ws_sand_prj.receive_nothing(timeout=0.15) is True

    # Defense-in-depth: even if rogue producer sends is_test=True into paymos.live.project.prj_shared,
    # Live consumer drops it!
    await layer.group_send(
        "paymos.live.project.prj_shared",
        {
            "type": "paymos.event",
            "group": "paymos.live.project.prj_shared",
            "payload": {
                "event_id": "evt_rogue_part",
                "event_type": "invoice.paid",
                "version": 1,
                "occurred_at": TS,
                "is_test": True,
                "resource_type": "invoice",
                "resource_id": "inv_shared",
                "project_id": "prj_shared",
                "status": "paid",
            },
        },
    )
    assert await ws_prod_prj.receive_nothing(timeout=0.15) is True

    await ws_prod_prj.disconnect()
    await ws_sand_prj.disconnect()


async def test_multiplexed_websocket_subscription_cap_unsubscribe_and_cleanup() -> None:
    async def authorize(scope: Any, resource_type: str, resource_id: str, is_test: bool) -> bool:
        return not resource_id.endswith("_denied")

    ws_app = PaymosInvoiceUpdatesConsumer.as_asgi(
        authorize_subscription=authorize,
        max_subscriptions=2,
    )
    comm = WebsocketCommunicator(ws_app, "/ws/paymos/")
    connected, _ = await comm.connect()
    assert connected is True

    await comm.send_json_to({"action": "ping"})
    assert await comm.receive_json_from() == {"type": "pong"}

    # Subscribe to 2 invoices (reaches cap=2)
    for inv in ("inv_cap_1", "inv_cap_2"):
        await comm.send_json_to(
            {"action": "subscribe", "resource_type": "invoice", "resource_id": inv, "is_test": False}
        )
        ack = await comm.receive_json_from()
        assert ack["type"] == "subscribed"
        assert ack["resource_id"] == inv

    # 3rd subscription rejected cleanly by cap
    await comm.send_json_to(
        {"action": "subscribe", "resource_type": "invoice", "resource_id": "inv_cap_3", "is_test": False}
    )
    rej = await comm.receive_json_from()
    assert rej["type"] == "rejected"
    assert rej["code"] == "subscription_limit_exceeded"

    # Non-bool is_test rejected cleanly
    await comm.send_json_to(
        {"action": "subscribe", "resource_type": "invoice", "resource_id": "inv_cap_4", "is_test": 1}
    )
    rej_bool = await comm.receive_json_from()
    assert rej_bool["type"] == "rejected"
    assert rej_bool["code"] == "invalid_subscription"

    # Unsubscribe frees slot; unauthorized subscribe closes with 4403
    await comm.send_json_to(
        {"action": "unsubscribe", "resource_type": "invoice", "resource_id": "inv_cap_1", "is_test": False}
    )
    unsub = await comm.receive_json_from()
    assert unsub["type"] == "unsubscribed"

    await comm.send_json_to(
        {"action": "subscribe", "resource_type": "invoice", "resource_id": "inv_cap_denied", "is_test": False}
    )
    close_msg = await asyncio.wait_for(comm.receive_output(timeout=2), timeout=3)
    assert close_msg["type"] == "websocket.close"
    assert close_msg["code"] == WS_CLOSE_FORBIDDEN
    await comm.disconnect()


async def test_round1_high1_high2_ws_resource_binding_url_network_and_deep_nesting() -> None:
    """Round-1 HIGH-1 & HIGH-2: Defense-in-depth binding, URL/invoice_id lock, NEAR/SUI drop, and zero recursion."""

    async def allow_all(scope: Any, rtype: str, rid: str, is_test: bool) -> bool:
        return True

    ws_app = PaymosInvoiceUpdatesConsumer.as_asgi(
        authorize_subscription=allow_all,
        allowed_resource_types=("invoice", "project", "withdrawal", "payment_channel"),
    )
    comm = WebsocketCommunicator(ws_app, "/ws/paymos/")
    assert (await comm.connect())[0] is True

    for rtype, rid in (
        ("invoice", "inv_bind_1"),
        ("project", "prj_bind_1"),
        ("withdrawal", "wdr_bind_1"),
        ("payment_channel", "pcd_bind_1"),
    ):
        await comm.send_json_to({"action": "subscribe", "resource_type": rtype, "resource_id": rid, "is_test": False})
        ack = await comm.receive_json_from()
        assert ack["type"] == "subscribed"

    layer = get_channel_layer()
    assert layer is not None

    # 1. Mismatched hosted_checkout_url (inv_other on inv_bind_1) MUST be dropped
    await layer.group_send(
        "paymos.live.invoice.inv_bind_1",
        {
            "type": "paymos.event",
            "group": "paymos.live.invoice.inv_bind_1",
            "payload": {
                "event_id": "evt_url_mismatch",
                "event_type": "invoice.awaiting_payment",
                "version": 1,
                "occurred_at": TS,
                "is_test": False,
                "resource_type": "invoice",
                "resource_id": "inv_bind_1",
                "status": "awaiting_payment",
                "hosted_checkout_url": "https://checkout.paymos.io/invoice/inv_other",
            },
        },
    )
    assert await comm.receive_nothing(timeout=0.12) is True

    # 2. Checkout URL on non-invoice event MUST be dropped
    await layer.group_send(
        "paymos.live.withdrawal.wdr_bind_1",
        {
            "type": "paymos.event",
            "group": "paymos.live.withdrawal.wdr_bind_1",
            "payload": {
                "event_id": "evt_wdr_url",
                "event_type": "withdrawal.completed",
                "version": 1,
                "occurred_at": TS,
                "is_test": False,
                "resource_type": "withdrawal",
                "resource_id": "wdr_bind_1",
                "status": "completed",
                "hosted_checkout_url": "https://checkout.paymos.io/invoice/inv_bind_1",
            },
        },
    )
    assert await comm.receive_nothing(timeout=0.12) is True

    # 3. Wrong resource_id / project_id / event family MUST be dropped
    for group_name, forged_payload in (
        (
            "paymos.live.invoice.inv_bind_1",
            {
                "event_id": "evt_wrong_rid",
                "event_type": "invoice.paid",
                "version": 1,
                "occurred_at": TS,
                "is_test": False,
                "resource_type": "invoice",
                "resource_id": "inv_other_99",
                "status": "paid",
            },
        ),
        (
            "paymos.live.invoice.inv_bind_1",
            {
                "event_id": "evt_wrong_family",
                "event_type": "withdrawal.completed",
                "version": 1,
                "occurred_at": TS,
                "is_test": False,
                "resource_type": "withdrawal",
                "resource_id": "inv_bind_1",
                "status": "completed",
            },
        ),
        (
            "paymos.live.project.prj_bind_1",
            {
                "event_id": "evt_wrong_prj",
                "event_type": "invoice.paid",
                "version": 1,
                "occurred_at": TS,
                "is_test": False,
                "resource_type": "invoice",
                "resource_id": "inv_bind_1",
                "project_id": "prj_other_99",
                "status": "paid",
            },
        ),
    ):
        await layer.group_send(
            group_name,
            {"type": "paymos.event", "group": group_name, "payload": forged_payload},
        )
        assert await comm.receive_nothing(timeout=0.12) is True

    # 4. Deposit-only NEAR / SUI injected directly on withdrawal.* or payment_channel.* MUST be dropped
    for group_name, ev_type, rtype, rid in (
        ("paymos.live.withdrawal.wdr_bind_1", "withdrawal.completed", "withdrawal", "wdr_bind_1"),
        ("paymos.live.channel.pcd_bind_1", "payment_channel.deposit.confirmed", "payment_channel", "pcd_bind_1"),
    ):
        for bad_net in ("NEAR", "SUI"):
            await layer.group_send(
                group_name,
                {
                    "type": "paymos.event",
                    "group": group_name,
                    "payload": {
                        "event_id": f"evt_net_{bad_net}",
                        "event_type": ev_type,
                        "version": 1,
                        "occurred_at": TS,
                        "is_test": False,
                        "resource_type": rtype,
                        "resource_id": rid,
                        "network": bad_net,
                        "currency": "USDT",
                    },
                },
            )
            assert await comm.receive_nothing(timeout=0.12) is True

    # 5. Unallowlisted keys stripped via channel layer AND 1500-deep dict directly on paymos_event()
    # (InMemoryChannelLayer itself runs copy.deepcopy, so direct paymos_event() tests Redis/non-deepcopy delivery!)
    nested_20: dict[str, Any] = {"leaf": "secret_data"}
    for _ in range(20):
        nested_20 = {"nest": nested_20}

    await layer.group_send(
        "paymos.live.invoice.inv_bind_1",
        {
            "type": "paymos.event",
            "group": "paymos.live.invoice.inv_bind_1",
            "payload": {
                "event_id": "evt_deep_ok",
                "event_type": "invoice.paid",
                "version": 1,
                "occurred_at": TS,
                "is_test": False,
                "resource_type": "invoice",
                "resource_id": "inv_bind_1",
                "status": "paid",
                "hosted_checkout_url": "https://checkout.paymos.io/invoice/inv_bind_1",
                "internal_debug_blob": nested_20,
                "raw_headers": {"authorization": "sk_test_NEVERLEAK"},
            },
        },
    )
    msg = await comm.receive_json_from()
    assert msg["event"]["event_id"] == "evt_deep_ok"
    assert "internal_debug_blob" not in msg["event"]
    assert "raw_headers" not in msg["event"]
    await comm.disconnect()

    # Direct paymos_event() call with 1500-deep nested dict MUST NOT raise RecursionError!
    deep_1500: dict[str, Any] = {"leaf": "secret_data"}
    for _ in range(1500):
        deep_1500 = {"nest": deep_1500}

    sent_frames: list[dict[str, Any]] = []
    direct_consumer = PaymosInvoiceUpdatesConsumer(authorize_subscription=allow_all)
    direct_group = PaymosGroupNames.invoice("inv_deep_1", is_test=False)
    from channels_paymos.consumers import _Subscription

    direct_consumer._subscriptions[direct_group] = _Subscription("invoice", "inv_deep_1", False)

    async def _capture_send(content: Any, close: bool = False) -> None:
        sent_frames.append(content)

    direct_consumer.send_json = _capture_send  # type: ignore[method-assign]
    await direct_consumer.paymos_event(
        {
            "type": "paymos.event",
            "group": direct_group,
            "payload": {
                "event_id": "evt_deep_1500",
                "event_type": "invoice.paid",
                "version": 1,
                "occurred_at": TS,
                "is_test": False,
                "resource_type": "invoice",
                "resource_id": "inv_deep_1",
                "status": "paid",
                "internal_debug_blob": deep_1500,
            },
        }
    )
    assert len(sent_frames) == 1
    assert sent_frames[0]["event"]["event_id"] == "evt_deep_1500"
    assert "internal_debug_blob" not in sent_frames[0]["event"]


async def test_round1_high3_ws_cross_partition_state_isolation_and_post_paid_late() -> None:
    """Round-1 HIGH-3: Partition-scoped (is_test, inv_id) state + post-paid_late & awaiting_client guards."""

    async def allow_all(scope: Any, rtype: str, rid: str, is_test: bool) -> bool:
        return True

    ws_app = PaymosInvoiceUpdatesConsumer.as_asgi(authorize_subscription=allow_all)
    comm = WebsocketCommunicator(ws_app, "/ws/paymos/")
    assert (await comm.connect())[0] is True

    # Subscribe to BOTH Live and Sandbox for the SAME inv_same on one socket
    for flag in (False, True):
        await comm.send_json_to(
            {"action": "subscribe", "resource_type": "invoice", "resource_id": "inv_same", "is_test": flag}
        )
        assert (await comm.receive_json_from())["type"] == "subscribed"

    await comm.send_json_to(
        {"action": "subscribe", "resource_type": "invoice", "resource_id": "inv_late_guard", "is_test": False}
    )
    assert (await comm.receive_json_from())["type"] == "subscribed"

    await comm.send_json_to(
        {"action": "subscribe", "resource_type": "invoice", "resource_id": "inv_client_only", "is_test": False}
    )
    assert (await comm.receive_json_from())["type"] == "subscribed"

    layer = get_channel_layer()
    assert layer is not None

    # 1. Sandbox invoice.paid MUST NOT pollute Live state for inv_same
    await layer.group_send(
        "paymos.test.invoice.inv_same",
        {
            "type": "paymos.event",
            "group": "paymos.test.invoice.inv_same",
            "payload": {
                "event_id": "evt_same_sand_paid",
                "event_type": "invoice.paid",
                "version": 1,
                "occurred_at": TS,
                "is_test": True,
                "resource_type": "invoice",
                "resource_id": "inv_same",
                "status": "paid",
            },
        },
    )
    assert (await comm.receive_json_from())["event"]["is_test"] is True

    # Live confirming & paid MUST still arrive cleanly!
    for ev_id, ev_type, st in (
        ("evt_same_live_conf", "invoice.confirming", "confirming"),
        ("evt_same_live_paid", "invoice.paid", "paid"),
    ):
        await layer.group_send(
            "paymos.live.invoice.inv_same",
            {
                "type": "paymos.event",
                "group": "paymos.live.invoice.inv_same",
                "payload": {
                    "event_id": ev_id,
                    "event_type": ev_type,
                    "version": 1,
                    "occurred_at": TS,
                    "is_test": False,
                    "resource_type": "invoice",
                    "resource_id": "inv_same",
                    "status": st,
                },
            },
        )
        m = await comm.receive_json_from()
        assert m["event"]["is_test"] is False
        assert m["event"]["status"] == st

    # 2. After invoice.paid_late, a delayed invoice.expired WITHOUT paid_late_at MUST be dropped
    await layer.group_send(
        "paymos.live.invoice.inv_late_guard",
        {
            "type": "paymos.event",
            "group": "paymos.live.invoice.inv_late_guard",
            "payload": {
                "event_id": "evt_lg_late",
                "event_type": "invoice.paid_late",
                "version": 1,
                "occurred_at": TS,
                "is_test": False,
                "resource_type": "invoice",
                "resource_id": "inv_late_guard",
                "status": "expired",
                "paid_late_at": TS + 5,
            },
        },
    )
    assert (await comm.receive_json_from())["event"]["paid_late_at"] == TS + 5

    await layer.group_send(
        "paymos.live.invoice.inv_late_guard",
        {
            "type": "paymos.event",
            "group": "paymos.live.invoice.inv_late_guard",
            "payload": {
                "event_id": "evt_lg_delayed_exp",
                "event_type": "invoice.expired",
                "version": 1,
                "occurred_at": TS,
                "is_test": False,
                "resource_type": "invoice",
                "resource_id": "inv_late_guard",
                "status": "expired",
            },
        },
    )
    assert await comm.receive_nothing(timeout=0.12) is True

    # 3. invoice.paid_late after contradictory terminal state (cancelled) MUST be dropped over WebSocket
    await layer.group_send(
        "paymos.live.invoice.inv_client_only",
        {
            "type": "paymos.event",
            "group": "paymos.live.invoice.inv_client_only",
            "payload": {
                "event_id": "evt_co_cancelled",
                "event_type": "invoice.cancelled",
                "version": 1,
                "occurred_at": TS,
                "is_test": False,
                "resource_type": "invoice",
                "resource_id": "inv_client_only",
                "status": "cancelled",
            },
        },
    )
    assert (await comm.receive_json_from())["event"]["status"] == "cancelled"

    await layer.group_send(
        "paymos.live.invoice.inv_client_only",
        {
            "type": "paymos.event",
            "group": "paymos.live.invoice.inv_client_only",
            "payload": {
                "event_id": "evt_co_bad_late",
                "event_type": "invoice.paid_late",
                "version": 1,
                "occurred_at": TS,
                "is_test": False,
                "resource_type": "invoice",
                "resource_id": "inv_client_only",
                "status": "expired",
                "paid_late_at": TS + 9,
            },
        },
    )
    assert await comm.receive_nothing(timeout=0.12) is True
    await comm.disconnect()

    # 4. invoice.paid_late when prev_status == "awaiting_client" MUST also be dropped!
    from channels_paymos.consumers import _Subscription

    direct_late_sent: list[dict[str, Any]] = []
    direct_consumer = PaymosInvoiceUpdatesConsumer(authorize_subscription=allow_all)
    direct_group = PaymosGroupNames.invoice("inv_await_client", is_test=False)
    direct_consumer._subscriptions[direct_group] = _Subscription("invoice", "inv_await_client", False)
    direct_consumer._record_invoice_state(False, "inv_await_client", "awaiting_client", paid_late_seen=False)

    async def _capture_late(content: Any, close: bool = False) -> None:
        direct_late_sent.append(content)

    direct_consumer.send_json = _capture_late  # type: ignore[method-assign]
    await direct_consumer.paymos_event(
        {
            "type": "paymos.event",
            "group": direct_group,
            "payload": {
                "event_id": "evt_ac_bad_late",
                "event_type": "invoice.paid_late",
                "version": 1,
                "occurred_at": TS,
                "is_test": False,
                "resource_type": "invoice",
                "resource_id": "inv_await_client",
                "status": "expired",
                "paid_late_at": TS + 9,
            },
        }
    )
    assert direct_late_sent == []


def test_round1_high4_webhook_per_mount_dedup_isolation_and_multi_loop() -> None:
    """Round-1 HIGH-4: Distinct as_asgi() mounts get isolated dedup stores & work across sequential event loops."""
    mount_a = PaymosWebhookConsumer.as_asgi(webhook_secret=PRIMARY_SECRET, now_provider=lambda: TS)
    mount_b = PaymosWebhookConsumer.as_asgi(webhook_secret=PRIMARY_SECRET, now_provider=lambda: TS)

    body = _make_webhook_bytes(
        event_id="evt_iso_mount_1",
        event_type="invoice.paid",
        data={"invoice_id": "inv_iso_1", "status": "paid", "is_test": False},
    )

    resp_a1 = asyncio.run(_post_webhook(mount_a, body))
    assert resp_a1["status"] == 200
    assert json.loads(resp_a1["body"].decode("utf-8"))["duplicate"] is False

    # Same event_id on separate mount_b MUST NOT be suppressed by mount_a's default store!
    resp_b1 = asyncio.run(_post_webhook(mount_b, body))
    assert resp_b1["status"] == 200
    assert json.loads(resp_b1["body"].decode("utf-8"))["duplicate"] is False

    # Second event loop hitting mount_a again MUST return 200 duplicate=True (zero Py3.10 503 lock crash!)
    resp_a2 = asyncio.run(_post_webhook(mount_a, body))
    assert resp_a2["status"] == 200
    assert json.loads(resp_a2["body"].decode("utf-8"))["duplicate"] is True


async def test_round1_high5_invalid_utf8_query_string_returns_400_after_405_and_415_ce() -> None:
    """Round-1 HIGH-5: Invalid UTF-8 ASGI query_string returns 400 (NOT 405), respecting 405 & 415 CE precedence."""
    app = PaymosWebhookConsumer.as_asgi(webhook_secret=PRIMARY_SECRET, now_provider=lambda: TS)
    body = _make_webhook_bytes(
        event_id="evt_qs_utf8",
        event_type="invoice.paid",
        data={"invoice_id": "inv_qs_1", "status": "paid", "is_test": False},
    )
    sig = build_webhook_signature_header(PRIMARY_SECRET, TS, body).encode("ascii")

    async def _call_raw(method: str, extra_headers: list[tuple[bytes, bytes]]) -> int:
        sent: list[dict[str, Any]] = []
        done = False

        async def fake_receive() -> dict[str, Any]:
            nonlocal done
            if not done:
                done = True
                return {"type": "http.request", "body": body, "more_body": False}
            return {"type": "http.disconnect"}

        async def fake_send(msg: dict[str, Any]) -> None:
            sent.append(msg)

        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method,
            "scheme": "https",
            "path": "/webhooks/paymos/",
            "query_string": b"\xff\xfe",
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
                (b"x-webhook-signature", sig),
                *extra_headers,
            ],
        }
        await app(scope, fake_receive, fake_send)
        assert sent[0]["type"] == "http.response.start"
        return int(sent[0]["status"])

    # Invalid UTF-8 query string on POST -> 400 (never 405!)
    assert await _call_raw("POST", []) == 400
    # 415 Content-Encoding still beats 400 invalid UTF-8 query string
    assert await _call_raw("POST", [(b"content-encoding", b"gzip")]) == 415
    # 405 wrong method still beats 400 invalid UTF-8 query string
    assert await _call_raw("GET", []) == 405


async def test_round1_high6_medium1_webhook_config_precedence_and_invalid_django_settings() -> None:
    """Round-1 HIGH-6 & MEDIUM-1: Explicit kwargs beat Django settings; invalid settings fail closed with 500."""
    # Explicit as_asgi kwargs (even equal to defaults) MUST NOT be clobbered by Django settings
    explicit_app = PaymosWebhookConsumer.as_asgi(
        webhook_secret=PRIMARY_SECRET,
        tolerance_seconds=300,
        max_body_bytes=DEFAULT_MAX_WEBHOOK_BODY_BYTES,
        default_is_test=False,
        now_provider=lambda: TS + 200,
    )
    body = _make_webhook_bytes(
        event_id="evt_prec_1",
        event_type="invoice.paid",
        data={"invoice_id": "inv_prec_1", "status": "paid"},  # omits is_test -> uses default_is_test=False
    )
    with override_settings(
        PAYMOS_WEBHOOK_TOLERANCE_SECONDS=10,
        PAYMOS_WEBHOOK_MAX_BODY_BYTES=16,
        PAYMOS_WEBHOOK_DEFAULT_IS_TEST=True,
    ):
        resp = await _post_webhook(explicit_app, body)
        assert resp["status"] == 200

    # Valid PAYMOS_WEBHOOK_DEFAULT_IS_TEST=True partitions webhooks omitting is_test into paymos.test.*
    settings_app = PaymosWebhookConsumer.as_asgi(
        webhook_secret=PRIMARY_SECRET,
        now_provider=lambda: TS,
    )

    async def allow_all(scope: Any, rtype: str, rid: str, is_test: bool) -> bool:
        return True

    ws_sand = WebsocketCommunicator(
        URLRouter(get_websocket_urlpatterns(authorize_subscription=allow_all)),
        "/ws/paymos/invoices/inv_def_test/?is_test=true",
    )
    assert (await ws_sand.connect())[0] is True
    await ws_sand.receive_json_from()

    body_no_flag = _make_webhook_bytes(
        event_id="evt_def_test_1",
        event_type="invoice.paid",
        data={"invoice_id": "inv_def_test", "status": "paid"},
    )
    with override_settings(PAYMOS_WEBHOOK_DEFAULT_IS_TEST=True):
        assert (await _post_webhook(settings_app, body_no_flag))["status"] == 200
    sand_msg = await ws_sand.receive_json_from()
    assert sand_msg["event"]["is_test"] is True
    await ws_sand.disconnect()

    # Invalid Django settings MUST fail closed with 500 invalid_configuration (never silently widen!)
    for bad_settings in (
        {"PAYMOS_WEBHOOK_TOLERANCE_SECONDS": -1},
        {"PAYMOS_WEBHOOK_MAX_BODY_BYTES": 99_999_999},
        {"PAYMOS_WEBHOOK_DEFAULT_IS_TEST": "true"},
    ):
        with override_settings(**bad_settings):
            resp_500 = await _post_webhook(settings_app, body_no_flag)
            assert resp_500["status"] == 500
            assert json.loads(resp_500["body"].decode("utf-8"))["code"] == "invalid_configuration"

    # Eager validation of invalid kwargs & subclass class attributes
    with pytest.raises(ValueError):
        PaymosWebhookConsumer.as_asgi(tolerance_seconds=-1)
    with pytest.raises(ValueError):
        PaymosWebhookConsumer.as_asgi(max_body_bytes=99_999_999)
    with pytest.raises(ValueError):
        PaymosWebhookConsumer.as_asgi(default_is_test="true")  # type: ignore[arg-type]

    class BadWebhookSubclass(PaymosWebhookConsumer):
        tolerance_seconds = -5

    with pytest.raises(ValueError):
        BadWebhookSubclass.as_asgi()


async def test_round1_medium3_ws_subclass_validation_oversized_frame_and_group_add_4503() -> None:
    """Round-1 MEDIUM-3: Subclass attr validation, pre-encode frame cap, and 4503 on group_add failure."""

    class BadSubsConsumer(PaymosInvoiceUpdatesConsumer):
        max_subscriptions = 0

    with pytest.raises(ValueError):
        BadSubsConsumer()

    class BadMsgSizeConsumer(PaymosInvoiceUpdatesConsumer):
        max_client_message_bytes = 10

    with pytest.raises(ValueError):
        BadMsgSizeConsumer()

    class BadDefaultFlagConsumer(PaymosInvoiceUpdatesConsumer):
        default_is_test = "false"  # type: ignore[assignment]

    with pytest.raises(TypeError):
        BadDefaultFlagConsumer()

    class BadResourceTypesConsumer(PaymosInvoiceUpdatesConsumer):
        allowed_resource_types = ("bogus",)

    with pytest.raises(ValueError):
        BadResourceTypesConsumer()

    async def allow_all(scope: Any, rtype: str, rid: str, is_test: bool) -> bool:
        return True

    # Oversized text frame (> max_client_message_bytes) rejected cleanly before UTF-8 encode
    ws_small = PaymosInvoiceUpdatesConsumer.as_asgi(
        authorize_subscription=allow_all,
        max_client_message_bytes=128,
    )
    comm_small = WebsocketCommunicator(ws_small, "/ws/paymos/")
    assert (await comm_small.connect())[0] is True
    await comm_small.send_to(text_data="{" + (" " * 500) + "}")
    rej = await comm_small.receive_json_from()
    assert rej["type"] == "rejected"
    assert rej["code"] == "message_too_large"
    await comm_small.disconnect()

    # Failing channel_layer.group_add() MUST close cleanly with 4503 (WS_CLOSE_SERVICE_UNAVAILABLE)
    class BrokenLayerConsumer(PaymosInvoiceUpdatesConsumer):
        async def authorize_subscription(self, scope: Any, resource_type: str, resource_id: str, is_test: bool) -> bool:
            return True

        async def connect(self) -> None:
            class _BrokenLayer:
                async def group_add(self, group: str, channel: str) -> None:
                    raise RuntimeError("redis unreachable")

                async def group_discard(self, group: str, channel: str) -> None:
                    return None

            self.channel_layer = _BrokenLayer()
            await super().connect()

    broken_router = URLRouter(
        [
            path(
                "ws/paymos/invoices/<str:invoice_id>/",
                BrokenLayerConsumer.as_asgi(),
            ),
            path(
                "ws/paymos/",
                BrokenLayerConsumer.as_asgi(),
            ),
        ]
    )
    comm_broken = WebsocketCommunicator(broken_router, "/ws/paymos/invoices/inv_broken_1/?is_test=false")
    connected, close_code = await comm_broken.connect()
    assert connected is False
    assert close_code == WS_CLOSE_SERVICE_UNAVAILABLE

    # Also verify dynamic subscribe failure on group_add() closes cleanly with 4503
    comm_broken_dyn = WebsocketCommunicator(broken_router, "/ws/paymos/")
    assert (await comm_broken_dyn.connect())[0] is True
    await comm_broken_dyn.send_json_to(
        {"action": "subscribe", "resource_type": "invoice", "resource_id": "inv_broken_2", "is_test": False}
    )
    close_dyn = await asyncio.wait_for(comm_broken_dyn.receive_output(timeout=2), timeout=3)
    assert close_dyn["type"] == "websocket.close"
    assert close_dyn["code"] == WS_CLOSE_SERVICE_UNAVAILABLE
    await comm_broken_dyn.disconnect()
