"""Tests for PaymosGroupNames, bounded EventDedupStore, and broadcast planning/sanitization."""

from __future__ import annotations

import asyncio

import pytest

from channels_paymos import (
    MAX_CHANNELS_GROUP_NAME_LENGTH,
    REDACTED,
    InMemoryEventDedupStore,
    PaymosGroupNames,
    PaymosWebhookEvent,
    WebhookPayloadError,
    invoice_group,
    is_valid_group_name,
    payment_channel_group,
    plan_webhook_broadcast,
    project_group,
    validate_group_name,
    withdrawal_group,
)


def test_group_name_builders_and_channels_100_char_limit() -> None:
    assert invoice_group("inv_orders_live_1") == "paymos.invoice.inv_orders_live_1"
    assert invoice_group("inv_orders_live_1", is_test=False) == "paymos.live.invoice.inv_orders_live_1"
    assert invoice_group("inv_orders_live_1", is_test=True) == "paymos.test.invoice.inv_orders_live_1"

    assert withdrawal_group("wdr_1") == "paymos.withdrawal.wdr_1"
    assert withdrawal_group("wdr_1", is_test=False) == "paymos.live.withdrawal.wdr_1"
    assert withdrawal_group("wdr_1", is_test=True) == "paymos.test.withdrawal.wdr_1"

    assert payment_channel_group("pc_1") == "paymos.channel.pc_1"
    assert payment_channel_group("pcd_1", is_test=False) == "paymos.live.channel.pcd_1"
    assert payment_channel_group("pcd_1", is_test=True) == "paymos.test.channel.pcd_1"

    assert project_group("prj_task_live_1", is_test=False) == "paymos.live.project.prj_task_live_1"
    assert project_group("prj_task_live_1", is_test=True) == "paymos.test.project.prj_task_live_1"
    assert PaymosGroupNames.for_resource("project", "prj_1", is_test=False) == "paymos.live.project.prj_1"
    assert PaymosGroupNames.for_resource("invoice", "inv_1", is_test=True) == "paymos.test.invoice.inv_1"

    # Strict length cap: 99 chars passes, 100 chars fails
    max_inv = "inv_" + ("a" * (MAX_CHANNELS_GROUP_NAME_LENGTH - len("paymos.live.invoice.inv_")))
    g99 = invoice_group(max_inv, is_test=False)
    assert len(g99) == 99
    assert validate_group_name(g99) == g99

    too_long_inv = max_inv + "b"
    with pytest.raises(ValueError):
        invoice_group(too_long_inv, is_test=False)


def test_group_names_reject_traversal_non_ascii_non_bool_and_secrets() -> None:
    # Strict bool required on project_group and for_resource
    for bad_bool in (None, 0, 1, "false", "true"):
        with pytest.raises(TypeError):
            project_group("prj_1", is_test=bad_bool)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            PaymosGroupNames.for_resource("invoice", "inv_1", is_test=bad_bool)  # type: ignore[arg-type]

    # Prefix enforcement
    with pytest.raises(ValueError):
        invoice_group("not_an_invoice", is_test=False)
    with pytest.raises(ValueError):
        project_group("inv_wrong_prefix", is_test=False)
    with pytest.raises(ValueError):
        withdrawal_group("inv_wrong", is_test=False)

    # Traversal, spaces, non-ASCII, and embedded secrets rejected
    for bad_group in (
        "",
        "paymos..invoice.inv_1",
        "paymos.invoice.inv_1.",
        "paymos.invoice.inv 1",
        "paymos.invoice.inv/1",
        "paymos.invoice.café",
        "paymos.invoice.sk_test_secret1",
        "paymos.invoice.pk_live_key1",
        "paymos.invoice.whsec_secret1",
        "a" * 100,
    ):
        assert is_valid_group_name(bad_group) is False


def test_plan_webhook_broadcast_enforces_domain_rules_and_redaction() -> None:
    # invoice.paid_late keeps terminal status expired/underpaid + paid_late_at
    late_ev = PaymosWebhookEvent(
        event_id="evt_late_1",
        event_type="invoice.paid_late",
        version=1,
        occurred_at=1700000500,
        data={
            "invoice_id": "inv_late_1",
            "project_id": "prj_shop_1",
            "status": "expired",
            "paid_late_at": 1700000490,
            "is_test": False,
            "external_order_id": "ord-1 sk_test_LEAKED99",
            "hosted_checkout_url": "https://checkout.paymos.io/invoice/inv_late_1",
        },
    )
    plan = plan_webhook_broadcast(late_ev, secrets=("whsec_cfg_secret",))
    assert plan.groups == ("paymos.live.invoice.inv_late_1", "paymos.live.project.prj_shop_1")
    assert plan.payload["status"] == "expired"
    assert plan.payload["paid_late_at"] == 1700000490
    assert plan.payload["hosted_checkout_url"] == "https://checkout.paymos.io/invoice/inv_late_1"
    assert "LEAKED99" not in plan.payload["external_order_id"]
    assert REDACTED in plan.payload["external_order_id"]

    # invoice.paid_late with status="paid" or missing paid_late_at MUST fail closed
    for bad_data in (
        {"invoice_id": "inv_1", "status": "paid", "paid_late_at": 1700000490, "is_test": False},
        {"invoice_id": "inv_1", "status": "expired", "is_test": False},
        {"invoice_id": "inv_1", "status": "underpaid", "paid_late_at": True, "is_test": False},
    ):
        bad_ev = PaymosWebhookEvent(
            event_id="evt_bad_late",
            event_type="invoice.paid_late",
            version=1,
            occurred_at=1700000500,
            data=bad_data,
        )
        with pytest.raises(WebhookPayloadError):
            plan_webhook_broadcast(bad_ev)

    # payment_channel.* rejects deposit-only NEAR and SUI
    for bad_net in ("NEAR", "SUI"):
        ch_ev = PaymosWebhookEvent(
            event_id=f"evt_ch_{bad_net}",
            event_type="payment_channel.deposit.confirmed",
            version=1,
            occurred_at=1700000500,
            data={"id": "pcd_1", "network": bad_net, "currency": "USDT", "is_test": False},
        )
        with pytest.raises(WebhookPayloadError):
            plan_webhook_broadcast(ch_ev)

    # invoice.* allows deposit-only NEAR and SUI
    for ok_net in ("NEAR", "SUI"):
        inv_ev = PaymosWebhookEvent(
            event_id=f"evt_inv_{ok_net}",
            event_type="invoice.paid",
            version=1,
            occurred_at=1700000500,
            data={
                "invoice_id": "inv_dep1",
                "status": "paid",
                "is_test": False,
                "payment": {"network": ok_net, "currency": "USDT", "expected": "10.00"},
            },
        )
        inv_plan = plan_webhook_broadcast(inv_ev)
        assert inv_plan.groups == ("paymos.live.invoice.inv_dep1",)
        assert inv_plan.payload["payment"]["network"] == ok_net


async def test_in_memory_dedup_store_lru_ttl_and_rollback() -> None:
    now = [1000.0]
    store = InMemoryEventDedupStore(max_entries=2, ttl_seconds=60, clock=lambda: now[0])

    assert await store.check_and_mark("live:evt_1") is True
    assert await store.check_and_mark("live:evt_1") is False
    assert await store.is_seen("live:evt_1") is True

    # Rollback via unmark lets retry succeed
    await store.unmark("live:evt_1")
    assert await store.check_and_mark("live:evt_1") is True

    # Bounded LRU eviction at max_entries=2
    assert await store.check_and_mark("live:evt_2") is True
    assert await store.check_and_mark("live:evt_3") is True
    assert store.size == 2
    assert await store.is_seen("live:evt_1") is False

    # TTL expiration
    now[0] += 61.0
    assert await store.is_seen("live:evt_2") is False
    assert await store.check_and_mark("live:evt_2") is True


def test_round1_low2_group_require_prefix_strict_bool() -> None:
    """Round-1 LOW-2: invoice_group and withdrawal_group enforce strict bool for require_prefix."""
    for bad_flag in (1, 0, "true", None):
        with pytest.raises(TypeError):
            invoice_group("inv_1", require_prefix=bad_flag)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            withdrawal_group("wdr_1", require_prefix=bad_flag)  # type: ignore[arg-type]


def test_round1_high1_high6_medium2_broadcast_plan_validation_and_truncation() -> None:
    """Round-1 HIGH-1, HIGH-6, MEDIUM-2: URL/ID binding, currency/network/status validation, safe truncation."""
    # HIGH-1: Mismatched hosted_checkout_url or payment_url invoice_id MUST raise WebhookPayloadError
    for url_field, bad_url in (
        ("hosted_checkout_url", "https://checkout.paymos.io/invoice/inv_other"),
        ("payment_url", "https://pay.paymos.io/i/inv_other"),
    ):
        ev = PaymosWebhookEvent(
            event_id="evt_bad_url_bind",
            event_type="invoice.awaiting_payment",
            version=1,
            occurred_at=1700000500,
            data={
                "invoice_id": "inv_target",
                "status": "awaiting_payment",
                "is_test": False,
                url_field: bad_url,
            },
        )
        with pytest.raises(WebhookPayloadError):
            plan_webhook_broadcast(ev)

    # HIGH-6: Top-level invoice currency/network validation (supports NEAR/SUI deposits, rejects BTC/DOGE)
    ok_inv = PaymosWebhookEvent(
        event_id="evt_inv_top_ok",
        event_type="invoice.paid",
        version=1,
        occurred_at=1700000500,
        data={
            "invoice_id": "inv_top_1",
            "status": "paid",
            "currency": "USDT",
            "network": "NEAR",
            "is_test": False,
        },
    )
    assert plan_webhook_broadcast(ok_inv).payload["network"] == "NEAR"

    for bad_field, bad_val in (("currency", "BTC"), ("network", "DOGE")):
        bad_inv = PaymosWebhookEvent(
            event_id="evt_inv_top_bad",
            event_type="invoice.paid",
            version=1,
            occurred_at=1700000500,
            data={
                "invoice_id": "inv_top_2",
                "status": "paid",
                bad_field: bad_val,
                "is_test": False,
            },
        )
        with pytest.raises(WebhookPayloadError):
            plan_webhook_broadcast(bad_inv)

    # HIGH-6: Withdrawal & payment_channel exact status-to-event matching
    bad_wdr = PaymosWebhookEvent(
        event_id="evt_wdr_mismatch",
        event_type="withdrawal.completed",
        version=1,
        occurred_at=1700000500,
        data={"withdrawal_id": "wdr_1", "network": "TON", "currency": "USDT", "status": "failed", "is_test": False},
    )
    with pytest.raises(WebhookPayloadError):
        plan_webhook_broadcast(bad_wdr)

    # withdrawal.completion_rewound accepts non-completed statuses, rejects "completed"
    for rewound_status in ("processing", "failed", "cancelled"):
        rew_ev = PaymosWebhookEvent(
            event_id=f"evt_rew_{rewound_status}",
            event_type="withdrawal.completion_rewound",
            version=1,
            occurred_at=1700000500,
            data={
                "withdrawal_id": "wdr_rew_1",
                "network": "TON",
                "currency": "USDT",
                "status": rewound_status,
                "is_test": False,
            },
        )
        assert plan_webhook_broadcast(rew_ev).payload["status"] == rewound_status

    bad_rew = PaymosWebhookEvent(
        event_id="evt_rew_completed",
        event_type="withdrawal.completion_rewound",
        version=1,
        occurred_at=1700000500,
        data={"withdrawal_id": "wdr_rew_2", "network": "TON", "status": "completed", "is_test": False},
    )
    with pytest.raises(WebhookPayloadError):
        plan_webhook_broadcast(bad_rew)

    bad_ch = PaymosWebhookEvent(
        event_id="evt_ch_mismatch",
        event_type="payment_channel.deposit.confirmed",
        version=1,
        occurred_at=1700000500,
        data={"id": "pcd_1", "network": "TON", "currency": "USDT", "status": "reorged", "is_test": False},
    )
    with pytest.raises(WebhookPayloadError):
        plan_webhook_broadcast(bad_ch)

    # MEDIUM-2: Secret placed right at 256-char boundary MUST NEVER truncate [REDACTED] mid-marker
    boundary_order = ("x" * 251) + "sk_test_BOUNDARY99"
    trunc_ev = PaymosWebhookEvent(
        event_id="evt_trunc_boundary",
        event_type="invoice.paid",
        version=1,
        occurred_at=1700000500,
        data={
            "invoice_id": "inv_trunc_1",
            "status": "paid",
            "is_test": False,
            "external_order_id": boundary_order,
        },
    )
    out_order = plan_webhook_broadcast(trunc_ev).payload["external_order_id"]
    assert len(out_order) <= 256
    assert "BOUNDARY99" not in out_order
    assert "[REDA" not in out_order or REDACTED in out_order
    assert not out_order.endswith("[")
    assert "[REDAC" not in out_order


def test_round1_high4_dedup_store_fifo_ttl_and_cross_event_loop() -> None:
    """Round-1 HIGH-4: Duplicate hit preserves FIFO TTL order, exact TTL boundary, and multi-loop safety (Py3.10)."""
    now = [1000.0]
    store = InMemoryEventDedupStore(max_entries=10, ttl_seconds=60, clock=lambda: now[0])

    async def _step1() -> None:
        assert await store.check_and_mark("k1") is True
        now[0] = 1040.0
        assert await store.check_and_mark("k2") is True
        # Duplicate hit on older k1 at t=1050 MUST NOT move k1 past newer k2!
        now[0] = 1050.0
        assert await store.check_and_mark("k1") is False

    async def _step2() -> None:
        # At exact TTL boundary for k1 (1060 - 1000 == 60): k1 expired, k2 (age 20s) MUST stay live!
        now[0] = 1060.0
        assert await store.is_seen("k1") is False
        assert await store.is_seen("k2") is True
        assert await store.check_and_mark("k1") is True
        assert await store.check_and_mark("k2") is False

    # Running across two independent event loops verifies zero loop-bound asyncio.Lock crash on Python 3.10!
    asyncio.run(_step1())
    asyncio.run(_step2())
