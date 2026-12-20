"""Tests for RFC 9457 ProblemDetails, dual-secret constant-time webhook verification, and HTTP framing."""

from __future__ import annotations

import json

import pytest

from channels_paymos import (
    DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    PAYMOS_WWW_AUTHENTICATE,
    REDACTED,
    FieldError,
    WebhookHeaderError,
    WebhookMethodNotAllowedError,
    WebhookPayloadError,
    WebhookPayloadTooLargeError,
    WebhookUnsupportedMediaTypeError,
    WebhookVerificationError,
    build_problem_details,
    build_webhook_signature_header,
    is_safe_problem_code,
    parse_problem_details,
    parse_problem_details_or_fallback,
    problem_response_headers,
    strict_json_loads,
    validate_problem_type_uri,
    verify_http_webhook_request,
    verify_webhook_signature,
    verify_webhook_signature_detailed,
)

PRIMARY_SECRET = "whsec_primary_channel_test"
SECONDARY_SECRET = "whsec_secondary_channel_test"
TS = 1_700_000_000


def _sample_body() -> bytes:
    return json.dumps(
        {
            "event_id": "evt_prob_1",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": TS,
            "data": {"invoice_id": "inv_prob_1", "status": "paid", "is_test": False, "note": None},
        },
        separators=(",", ":"),
    ).encode("utf-8")


def test_problem_details_headers_and_strict_validation() -> None:
    p = build_problem_details(
        400,
        "validation_failed",
        "Rejected sk_test_SECRET99 in request",
        field="amount",
        errors=(FieldError(code="invalid_amount", message="Must be positive", field="amount"),),
    )
    assert "SECRET99" not in p.detail
    assert REDACTED in p.detail
    assert p.type == "https://paymos.io/docs/errors/codes#validation_failed"

    headers = problem_response_headers(
        {
            "Allow": "POST",
            "allow": "GET",  # case-insensitive duplicate ignored
            "Content-Type": "text/html",  # protected header cannot be overridden
            "X-Content-Type-Options": "none",  # protected
            "Cache-Control": "public",  # protected
            "Authorization": "HMAC-SHA256 pk_test_1:sig",  # sensitive header stripped
            "WWW-Authenticate": PAYMOS_WWW_AUTHENTICATE,
        }
    )
    assert headers["Content-Type"] == "application/problem+json; charset=utf-8"
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Cache-Control"] == "no-store"
    assert headers["Allow"] == "POST"
    assert "allow" not in headers
    assert "Authorization" not in headers
    assert headers["WWW-Authenticate"] == PAYMOS_WWW_AUTHENTICATE

    assert is_safe_problem_code("invalid_signature") is True
    assert is_safe_problem_code("sk_test_bad") is False
    assert validate_problem_type_uri("about:blank") is True
    assert validate_problem_type_uri("https://paymos.io/docs/errors/codes#conflict") is True
    assert validate_problem_type_uri("https://user@paymos.io/docs/errors/codes") is False
    assert validate_problem_type_uri("javascript:alert(1)") is False

    fallback = parse_problem_details_or_fallback(502, "<html>raw upstream stack trace</html>")
    assert fallback.status == 502
    assert "stack trace" not in fallback.detail
    assert parse_problem_details('{"status":400,"status":400}', expected_status=400) is None


def test_dual_secret_rotation_and_primary_required_fail_closed() -> None:
    body = _sample_body()
    sig_primary = build_webhook_signature_header(PRIMARY_SECRET, TS, body)
    sig_secondary = build_webhook_signature_header(SECONDARY_SECRET, TS, body)

    assert verify_webhook_signature(body, sig_primary, PRIMARY_SECRET, now_seconds=TS) is True
    res_sec = verify_webhook_signature_detailed(
        body,
        sig_secondary,
        PRIMARY_SECRET,
        secondary_webhook_secret=SECONDARY_SECRET,
        now_seconds=TS,
    )
    assert res_sec.valid is True
    assert res_sec.matched_secret_slot == "previous"

    # Primary secret missing/invalid MUST fail closed EVEN IF secondary_webhook_secret is valid!
    res_no_primary = verify_webhook_signature_detailed(
        body,
        sig_secondary,
        None,
        secondary_webhook_secret=SECONDARY_SECRET,
        now_seconds=TS,
    )
    assert res_no_primary.valid is False

    res_bad_primary = verify_webhook_signature_detailed(
        body,
        sig_secondary,
        "not_a_whsec_key",
        secondary_webhook_secret=SECONDARY_SECRET,
        now_seconds=TS,
    )
    assert res_bad_primary.valid is False

    # Replay window boundaries (0s and +/-300s)
    assert verify_webhook_signature(body, sig_primary, PRIMARY_SECRET, now_seconds=TS + 300, tolerance_seconds=300) is True
    assert verify_webhook_signature(body, sig_primary, PRIMARY_SECRET, now_seconds=TS + 301, tolerance_seconds=300) is False
    assert verify_webhook_signature(body, sig_primary, PRIMARY_SECRET, now_seconds=TS - 301, tolerance_seconds=300) is False
    assert verify_webhook_signature(body, sig_primary, PRIMARY_SECRET, now_seconds=TS, tolerance_seconds=0) is True
    assert verify_webhook_signature(body, sig_primary, PRIMARY_SECRET, now_seconds=TS + 1, tolerance_seconds=0) is False


def test_http_framing_precedence_and_strict_rfc8259_json() -> None:
    body = _sample_body()
    sig = build_webhook_signature_header(PRIMARY_SECRET, TS, body)
    valid_headers = [
        ("Content-Type", "application/json; charset=utf-8"),
        ("Content-Length", str(len(body))),
        ("X-Webhook-Signature", sig),
    ]

    # Valid UTF-8 query parameter must NOT false-positive 405
    ev, vr = verify_http_webhook_request(
        method="POST",
        headers=valid_headers,
        raw_body=body,
        secret=PRIMARY_SECRET,
        query_string="café%201=1",
        now_seconds=TS,
    )
    assert vr.valid is True
    assert ev.data["note"] is None  # JSON null preserved

    # 405 beats 413
    with pytest.raises(WebhookMethodNotAllowedError):
        verify_http_webhook_request(
            method="GET",
            headers=valid_headers,
            raw_body=b"x" * (DEFAULT_MAX_WEBHOOK_BODY_BYTES + 1),
            secret=PRIMARY_SECRET,
            now_seconds=TS,
        )

    # Encoded _method override -> 405
    with pytest.raises(WebhookMethodNotAllowedError):
        verify_http_webhook_request(
            method="POST",
            headers=valid_headers,
            raw_body=body,
            secret=PRIMARY_SECRET,
            query_string="%255Fmethod=DELETE",
            now_seconds=TS,
        )

    # 413 beats 415 Content-Encoding
    with pytest.raises(WebhookPayloadTooLargeError):
        verify_http_webhook_request(
            method="POST",
            headers=[("Content-Encoding", "gzip"), ("Content-Type", "text/plain")],
            raw_body=b"x" * (DEFAULT_MAX_WEBHOOK_BODY_BYTES + 1),
            secret=PRIMARY_SECRET,
            now_seconds=TS,
        )

    # 415 Content-Encoding beats 400 CL+TE
    with pytest.raises(WebhookUnsupportedMediaTypeError):
        verify_http_webhook_request(
            method="POST",
            headers=[
                ("Content-Encoding", "gzip"),
                ("Content-Length", str(len(body))),
                ("Transfer-Encoding", "chunked"),
            ],
            raw_body=body,
            secret=PRIMARY_SECRET,
            now_seconds=TS,
        )

    # 400 CL+TE conflict
    with pytest.raises(WebhookHeaderError):
        verify_http_webhook_request(
            method="POST",
            headers=[
                ("Content-Length", str(len(body))),
                ("Transfer-Encoding", "chunked"),
                ("Content-Type", "application/json"),
                ("X-Webhook-Signature", sig),
            ],
            raw_body=body,
            secret=PRIMARY_SECRET,
            now_seconds=TS,
        )

    # 400 comma-joined duplicate signature header
    with pytest.raises(WebhookHeaderError):
        verify_http_webhook_request(
            method="POST",
            headers=[
                ("Content-Type", "application/json"),
                ("X-Webhook-Signature", f"{sig},{sig}"),
            ],
            raw_body=body,
            secret=PRIMARY_SECRET,
            now_seconds=TS,
        )

    # 415 Content-Type
    with pytest.raises(WebhookUnsupportedMediaTypeError):
        verify_http_webhook_request(
            method="POST",
            headers=[("Content-Type", "text/plain"), ("X-Webhook-Signature", sig)],
            raw_body=body,
            secret=PRIMARY_SECRET,
            now_seconds=TS,
        )

    # 401 bad signature
    with pytest.raises(WebhookVerificationError):
        verify_http_webhook_request(
            method="POST",
            headers=[("Content-Type", "application/json"), ("X-Webhook-Signature", f"t={TS},v1={'0' * 64}")],
            raw_body=body,
            secret=PRIMARY_SECRET,
            now_seconds=TS,
        )

    # Strict RFC 8259 JSON rejections
    for bad_json in (
        b'\xef\xbb\xbf{"a":1}',
        b'{"a":1,"a":2}',
        b'{"a":1,"\\u0061":2}',
        b'{"x":NaN}',
        b'{"x":9e308}',
        b'{"s":"\\ud800"}',
        ("[" * 33 + "1" + "]" * 33).encode("ascii"),
    ):
        with pytest.raises(WebhookPayloadError):
            strict_json_loads(bad_json)
