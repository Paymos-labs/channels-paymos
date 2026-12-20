"""Tests for canonical Paymos catalog, format_minor_amount, origin lock, Hosted Checkout allowlist, and signer."""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from channels_paymos import (
    API_BASE_URL,
    CRYPTO_CURRENCIES,
    DEPOSIT_NETWORKS,
    DEPOSIT_ONLY_NETWORKS,
    FIAT_CURRENCIES,
    FIAT_MINOR_UNITS,
    GOLD_BACKED_ASSETS,
    INVOICE_STATUSES,
    PAYMENT_CHANNEL_NETWORKS,
    REDACTED,
    STABLECOINS,
    SUPPORTED_CURRENCIES,
    WEBHOOK_EVENTS,
    WITHDRAWAL_NETWORKS,
    KeyEnvironment,
    KeyRole,
    PaymosSigningClient,
    asset_kind,
    build_hosted_checkout_url,
    can_transition_invoice_status,
    format_minor_amount,
    is_deposit_network,
    is_deposit_only_network,
    is_gold_backed_asset,
    is_late_payment_eligible_status,
    is_payment_channel_network,
    is_stablecoin,
    is_unsigned_route,
    is_valid_hosted_checkout_url,
    is_withdrawal_network,
    sign_paymos_request,
    validate_api_base_url,
    validate_api_secret,
    validate_checkout_url,
    validate_credential_pair,
    validate_prefixed_invoice_id,
    validate_project_id,
)


def test_clean_import_without_django_settings() -> None:
    """Core modules and top-level package must import cleanly without DJANGO_SETTINGS_MODULE."""
    env = {k: v for k, v in os.environ.items() if k != "DJANGO_SETTINGS_MODULE"}
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import channels_paymos; "
                "from channels_paymos import catalog, signer, webhook, redactor, problem, groups, idempotency; "
                "from channels_paymos import PaymosWebhookConsumer, PaymosInvoiceUpdatesConsumer, PaymosGroupNames; "
                "assert catalog.API_BASE_URL == 'https://api.paymos.io'"
            ),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_catalog_canonical_counts_and_strict_separations() -> None:
    assert STABLECOINS == ("USDT", "USDC", "USD1", "DAI")
    assert GOLD_BACKED_ASSETS == ("XAUT",)
    assert len(CRYPTO_CURRENCIES) == 5
    assert is_stablecoin("USDT") is True
    gold_asset = next(iter(GOLD_BACKED_ASSETS))
    assert is_stablecoin(gold_asset) is False
    assert is_gold_backed_asset(gold_asset) is True
    assert asset_kind("USDT") == "stablecoin"
    assert asset_kind(gold_asset) == "gold_backed"
    assert asset_kind("USD") == "fiat"

    assert len(FIAT_CURRENCIES) == 45
    assert len(SUPPORTED_CURRENCIES) == 50
    assert {c for c, dp in FIAT_MINOR_UNITS.items() if dp == 0} == {"JPY", "KRW", "VND", "CLP"}
    assert {c for c, dp in FIAT_MINOR_UNITS.items() if dp == 3} == {"BHD", "KWD"}
    assert sum(1 for dp in FIAT_MINOR_UNITS.values() if dp == 2) == 39

    assert len(DEPOSIT_NETWORKS) == 13
    assert len(WITHDRAWAL_NETWORKS) == 11
    assert PAYMENT_CHANNEL_NETWORKS == WITHDRAWAL_NETWORKS
    assert DEPOSIT_ONLY_NETWORKS == ("NEAR", "SUI")
    for net in ("NEAR", "SUI"):
        assert is_deposit_network(net) is True
        assert is_deposit_only_network(net) is True
        assert is_withdrawal_network(net) is False
        assert is_payment_channel_network(net) is False

    assert len(INVOICE_STATUSES) == 9
    assert len(WEBHOOK_EVENTS) == 18
    assert is_late_payment_eligible_status("expired") is True
    assert is_late_payment_eligible_status("underpaid") is True
    assert is_late_payment_eligible_status("paid") is False
    assert is_late_payment_eligible_status("confirming") is False


def test_format_minor_amount_exact_precision() -> None:
    assert format_minor_amount(0, "USD") == "0.00"
    assert format_minor_amount(1050, "USD") == "10.50"
    assert format_minor_amount(1050, "USDT") == "10.50"
    assert format_minor_amount(1500, "JPY") == "1500"
    assert format_minor_amount(1250, "KWD") == "1.250"
    assert format_minor_amount(5, "BHD") == "0.005"
    assert format_minor_amount(50_000, "XAUT") == "0.050000"
    assert format_minor_amount(10**35 + 7, "XAUT") == f"{'1' + '0' * 29}.000007"

    with pytest.raises(TypeError):
        format_minor_amount(True, "USD")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        format_minor_amount(-1, "USD")
    with pytest.raises(ValueError):
        format_minor_amount(100, "BTC")


def test_invoice_status_monotonic_transitions() -> None:
    assert can_transition_invoice_status("awaiting_client", "awaiting_payment") is True
    assert can_transition_invoice_status("awaiting_payment", "confirming") is True
    assert can_transition_invoice_status("confirming", "paid") is True
    assert can_transition_invoice_status("confirming", "paid_over") is True
    assert can_transition_invoice_status("paid", "paid") is True

    # Regressions must be rejected
    assert can_transition_invoice_status("paid", "confirming") is False
    assert can_transition_invoice_status("paid", "awaiting_payment") is False
    assert can_transition_invoice_status("expired", "paid") is False
    assert can_transition_invoice_status("cancelled", "confirming") is False
    assert can_transition_invoice_status("confirming", "awaiting_payment") is False


def test_api_secret_prefixes_strictly_sk_only() -> None:
    assert validate_api_secret("sk_live_k1") == KeyEnvironment.LIVE
    assert validate_api_secret("sk_test_k1") == KeyEnvironment.SANDBOX

    # Payout keys (rk_*) also pair with sk_* secrets ONLY — rs_* is strictly rejected
    payout_meta = validate_credential_pair("rk_live_p1", "sk_live_s1")
    assert payout_meta.role == KeyRole.PAYOUT
    assert payout_meta.environment == KeyEnvironment.LIVE

    for bad_secret in ("rs_live_s1", "rs_test_s1", "pk_test_k1", "whsec_s1", "SK_TEST_s1", ""):
        with pytest.raises(ValueError):
            validate_api_secret(bad_secret)

    # Environment mismatch rejected
    with pytest.raises(ValueError):
        validate_credential_pair("pk_live_p1", "sk_test_s1")
    with pytest.raises(ValueError):
        validate_credential_pair("rk_test_p1", "sk_live_s1")
    with pytest.raises(ValueError):
        validate_credential_pair("wgt_pub1", "sk_test_s1")


def test_api_base_url_origin_lock_and_strict_bool_loopback() -> None:
    assert validate_api_base_url() == API_BASE_URL
    assert validate_api_base_url("https://api.paymos.io/") == API_BASE_URL
    assert validate_api_base_url("http://localhost:8080", allow_loopback_http=True) == "http://localhost:8080"
    assert validate_api_base_url("http://127.0.0.1:9000", allow_loopback_http=True) == "http://127.0.0.1:9000"
    assert validate_api_base_url("http://[::1]:8000", allow_loopback_http=True) == "http://[::1]:8000"

    # Strict bool check: int 1 or string "true" must NOT enable loopback HTTP
    for non_bool in (1, 0, "true", None):
        with pytest.raises(ValueError):
            validate_api_base_url("http://127.0.0.1:8000", allow_loopback_http=non_bool)  # type: ignore[arg-type]

    # Loopback disabled by default and untrusted / malformed hosts always rejected
    for bad in (
        "http://127.0.0.1:8000",
        "http://api.paymos.io",
        "https://api.paymos.io:8443",
        "https://api.paymos.io/v1",
        "https://evil.example",
        "https://api.paymos.io.evil.example",
    ):
        with pytest.raises(ValueError):
            validate_api_base_url(bad)

    for bad_loopback in (
        "http://0177.0.0.1:8000",
        "http://127.1:8000",
        "http://[::ffff:127.0.0.1]:8000",
        "http://169.254.169.254",
    ):
        with pytest.raises(ValueError):
            validate_api_base_url(bad_loopback, allow_loopback_http=True)


def test_hosted_checkout_url_allowlist_and_prefixed_ids() -> None:
    assert validate_prefixed_invoice_id("inv_orders_live_1") == "inv_orders_live_1"
    assert validate_project_id("prj_task_live_1") == "prj_task_live_1"

    url_full = build_hosted_checkout_url("inv_orders_live_1")
    url_short = build_hosted_checkout_url("inv_orders_live_1", short=True)
    assert url_full == "https://checkout.paymos.io/invoice/inv_orders_live_1"
    assert url_short == "https://pay.paymos.io/i/inv_orders_live_1"
    assert validate_checkout_url(url_full) == url_full
    assert is_valid_hosted_checkout_url(url_short) is True

    root_host = "paymos.io"
    for bad_url in (
        f"https://{root_host}/pay/inv_1",
        f"https://{root_host}/i/inv_1",
        "https://evil.example/invoice/inv_1",
        "http://checkout.paymos.io/invoice/inv_1",
        "https://checkout.paymos.io/invoice/inv_1?next=https://evil.example",
        "https://checkout.paymos.io/invoice/inv_1#frag",
        "https://checkout.paymos.io/invoice/sk_test_secret1",
        "https://checkout.paymos.io/invoice/..",
    ):
        assert is_valid_hosted_checkout_url(bad_url) is False


def test_signing_client_role_route_enforcement_and_redacted_repr() -> None:
    assert is_unsigned_route("/v1/time") is True
    assert is_unsigned_route("/v1/%74ime") is True

    pay_client = PaymosSigningClient("pk_test_k1", "sk_test_s1")
    assert pay_client.role == KeyRole.PAYMENT
    assert pay_client.is_test is True
    assert "sk_test_s1" not in repr(pay_client)
    assert REDACTED in repr(pay_client)

    headers = pay_client.build_headers("GET", "/v1/invoices", timestamp=1700000000)
    assert headers["Authorization"].startswith("HMAC-SHA256 pk_test_k1:")
    assert headers["X-Request-Timestamp"] == "1700000000"
    assert headers["User-Agent"].startswith("paymos-channels/")

    # Unsigned /v1/time must never be signed
    with pytest.raises(ValueError):
        pay_client.sign("GET", "/v1/time", timestamp=1700000000)
    # Payment key cannot sign Payout route
    with pytest.raises(ValueError):
        pay_client.sign("GET", "/v1/balances", timestamp=1700000000)
    with pytest.raises(ValueError):
        pay_client.sign("POST", "/v1/withdrawals", timestamp=1700000000)

    # Payout key can sign balances/withdrawals, NOT invoices
    payout_client = PaymosSigningClient("rk_test_k1", "sk_test_s1")
    signed_bal = payout_client.sign("GET", "/v1/balances", timestamp=1700000000)
    assert REDACTED in repr(signed_bal)
    assert "sk_test_s1" not in repr(signed_bal)
    with pytest.raises(ValueError):
        payout_client.sign("GET", "/v1/invoices", timestamp=1700000000)

    # Live key cannot sign /v1/sandbox/...
    with pytest.raises(ValueError):
        sign_paymos_request("pk_live_k1", "sk_live_s1", 1700000000, "POST", "/v1/sandbox/invoices/inv_1/simulate-payment")


def test_round1_high1_checkout_url_expected_invoice_id_binding_and_low2_strict_bool() -> None:
    """Round-1 HIGH-1 & LOW-2: Bind Hosted Checkout URLs to expected_invoice_id and require strict bool short."""
    url_full = "https://checkout.paymos.io/invoice/inv_target_1"
    url_short = "https://pay.paymos.io/i/inv_target_1"

    assert validate_checkout_url(url_full, expected_invoice_id="inv_target_1") == url_full
    assert validate_checkout_url(url_short, expected_invoice_id="inv_target_1") == url_short
    assert is_valid_hosted_checkout_url(url_full, expected_invoice_id="inv_target_1") is True
    assert is_valid_hosted_checkout_url(url_short, expected_invoice_id="inv_target_1") is True

    # Mismatched invoice ID MUST be rejected
    assert is_valid_hosted_checkout_url(url_full, expected_invoice_id="inv_other_2") is False
    assert is_valid_hosted_checkout_url(url_short, expected_invoice_id="inv_other_2") is False
    with pytest.raises(ValueError):
        validate_checkout_url(url_full, expected_invoice_id="inv_other_2")
    with pytest.raises(ValueError):
        validate_checkout_url(url_short, expected_invoice_id="inv_other_2")

    # Non-bool short in build_hosted_checkout_url MUST raise TypeError (LOW-2)
    for bad_short in (1, 0, "true", None):
        with pytest.raises(TypeError):
            build_hosted_checkout_url("inv_target_1", short=bad_short)  # type: ignore[arg-type]
