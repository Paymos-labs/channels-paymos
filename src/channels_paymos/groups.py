"""Deterministic, validated Django Channels group-name builders for Paymos events.

Security and Django Channels invariants:
- Every group name satisfies Django Channels' strict contract:
  ``1 <= len(name) < 100`` (max 99 chars) and printable ASCII matching
  ``^[A-Za-z0-9][A-Za-z0-9._-]*$`` with zero ``..`` traversal or trailing dots.
- Strict Live/Sandbox partition separation (``live`` vs ``test``) via strict ``bool``
  ``is_test`` validation (never coerces ``0``/``1``/strings to ``bool``):
  - ``paymos.live.project.<prj_id>`` vs ``paymos.test.project.<prj_id>``
  - ``paymos.live.invoice.<inv_id>`` vs ``paymos.test.invoice.<inv_id>`` (or unpartitioned ``paymos.invoice.<inv_id>``)
  - ``paymos.live.withdrawal.<wdr_id>`` vs ``paymos.test.withdrawal.<wdr_id>`` (or unpartitioned ``paymos.withdrawal.<wdr_id>``)
  - ``paymos.live.channel.<ch_id>`` vs ``paymos.test.channel.<ch_id>`` (or unpartitioned ``paymos.channel.<ch_id>``)
- Rejects credential prefixes (``pk_``, ``rk_``, ``sk_``, ``rs_``, ``whsec_``, ``wgt_``)
  and embedded secrets while preserving benign IDs such as ``inv_orders_live_1`` and
  ``prj_task_live_1``.
"""

from __future__ import annotations

import re
from typing import Any

from .catalog import (
    validate_prefixed_invoice_id,
    validate_project_id,
    validate_resource_id,
    validate_withdrawal_id,
)
from .redactor import (
    contains_anchored_secret_prefix,
    contains_control_char,
    contains_lone_surrogate,
    redact_secrets,
)

__all__ = (
    "CHANNELS_GROUP_NAME_RE",
    "MAX_CHANNELS_GROUP_NAME_LENGTH",
    "RESOURCE_TYPES",
    "PaymosGroupNames",
    "invoice_group",
    "is_valid_group_name",
    "partition_label",
    "payment_channel_group",
    "project_group",
    "validate_group_name",
    "withdrawal_group",
)

# Django Channels enforces len(name) < 100 and ^[a-zA-Z0-9\-_.]+$ (ASCII).
MAX_CHANNELS_GROUP_NAME_LENGTH = 99
CHANNELS_GROUP_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,98}\Z", re.ASCII)

RESOURCE_TYPES: tuple[str, ...] = ("invoice", "withdrawal", "payment_channel", "project")
_RESOURCE_TYPE_SET = frozenset(RESOURCE_TYPES)


def partition_label(is_test: bool) -> str:
    """Return ``'test'`` or ``'live'`` from a strict ``bool`` (rejects non-bool truthy/falsy values)."""
    if is_test is True:
        return "test"
    if is_test is False:
        return "live"
    raise TypeError("is_test must be a strict bool (True for Sandbox, False for Production).")


def validate_group_name(group_name: Any) -> str:
    """Validate that ``group_name`` conforms strictly to Django Channels' <100-char ASCII rule and contains no secrets."""
    if not isinstance(group_name, str) or not group_name:
        raise ValueError("Channels group name must be a non-empty ASCII string.")
    if len(group_name) > MAX_CHANNELS_GROUP_NAME_LENGTH:
        raise ValueError(
            f"Channels group name exceeds maximum length of {MAX_CHANNELS_GROUP_NAME_LENGTH} characters."
        )
    if (
        not group_name.isascii()
        or contains_control_char(group_name)
        or contains_lone_surrogate(group_name)
        or not CHANNELS_GROUP_NAME_RE.fullmatch(group_name)
        or ".." in group_name
        or group_name.endswith(".")
    ):
        raise ValueError(
            "Channels group name must contain only ASCII [A-Za-z0-9._-] without '..' or trailing '.'."
        )
    if contains_anchored_secret_prefix(group_name) or redact_secrets(group_name) != group_name:
        raise ValueError("Channels group name must never contain Paymos API or webhook secrets.")
    return group_name


def is_valid_group_name(group_name: Any) -> bool:
    """Return ``True`` iff ``group_name`` passes :func:`validate_group_name`."""
    try:
        validate_group_name(group_name)
        return True
    except ValueError:
        return False


def _ensure_optional_bool(is_test: bool | None) -> str | None:
    if is_test is None:
        return None
    return partition_label(is_test)


def invoice_group(
    invoice_id: str,
    *,
    is_test: bool | None = None,
    require_prefix: bool = True,
) -> str:
    """Build deterministic Channels group name for a Paymos invoice.

    - ``is_test=False`` -> ``paymos.live.invoice.<invoice_id>``
    - ``is_test=True``  -> ``paymos.test.invoice.<invoice_id>``
    - ``is_test=None``  -> ``paymos.invoice.<invoice_id>``
    """
    if not isinstance(require_prefix, bool):
        raise TypeError("require_prefix must be a strict bool (True or False).")
    clean_id = (
        validate_prefixed_invoice_id(invoice_id)
        if require_prefix
        else validate_resource_id(invoice_id)
    )
    part = _ensure_optional_bool(is_test)
    name = f"paymos.{part}.invoice.{clean_id}" if part is not None else f"paymos.invoice.{clean_id}"
    return validate_group_name(name)


def withdrawal_group(
    withdrawal_id: str,
    *,
    is_test: bool | None = None,
    require_prefix: bool = True,
) -> str:
    """Build deterministic Channels group name for a Paymos withdrawal (or server-calculated refund).

    - ``is_test=False`` -> ``paymos.live.withdrawal.<withdrawal_id>``
    - ``is_test=True``  -> ``paymos.test.withdrawal.<withdrawal_id>``
    - ``is_test=None``  -> ``paymos.withdrawal.<withdrawal_id>``
    """
    if not isinstance(require_prefix, bool):
        raise TypeError("require_prefix must be a strict bool (True or False).")
    clean_id = (
        validate_withdrawal_id(withdrawal_id)
        if require_prefix
        else validate_resource_id(withdrawal_id)
    )
    part = _ensure_optional_bool(is_test)
    name = (
        f"paymos.{part}.withdrawal.{clean_id}"
        if part is not None
        else f"paymos.withdrawal.{clean_id}"
    )
    return validate_group_name(name)


def payment_channel_group(
    channel_id: str,
    *,
    is_test: bool | None = None,
) -> str:
    """Build deterministic Channels group name for a Paymos Payment Channel (or channel deposit ID).

    - ``is_test=False`` -> ``paymos.live.channel.<channel_id>``
    - ``is_test=True``  -> ``paymos.test.channel.<channel_id>``
    - ``is_test=None``  -> ``paymos.channel.<channel_id>``
    """
    clean_id = validate_resource_id(channel_id)
    part = _ensure_optional_bool(is_test)
    name = f"paymos.{part}.channel.{clean_id}" if part is not None else f"paymos.channel.{clean_id}"
    return validate_group_name(name)


def project_group(
    project_id: str,
    *,
    is_test: bool,
) -> str:
    """Build strictly partitioned Channels group name for a Paymos ``prj_*`` project.

    Requires strict ``bool`` ``is_test`` so Production (``paymos.live.project.<prj>``) and
    Sandbox (``paymos.test.project.<prj>``) broadcasts NEVER cross-contaminate.
    """
    clean_id = validate_project_id(project_id)
    part = partition_label(is_test)
    return validate_group_name(f"paymos.{part}.project.{clean_id}")


class PaymosGroupNames:
    """Namespace of deterministic, validated Django Channels group-name builders for Paymos."""

    MAX_LENGTH = MAX_CHANNELS_GROUP_NAME_LENGTH
    RESOURCE_TYPES = RESOURCE_TYPES

    invoice = staticmethod(invoice_group)
    withdrawal = staticmethod(withdrawal_group)
    payment_channel = staticmethod(payment_channel_group)
    project = staticmethod(project_group)
    validate = staticmethod(validate_group_name)
    is_valid = staticmethod(is_valid_group_name)
    partition_label = staticmethod(partition_label)

    @classmethod
    def for_resource(
        cls,
        resource_type: str,
        resource_id: str,
        *,
        is_test: bool,
    ) -> str:
        """Build a strictly partitioned group name for ``invoice``, ``withdrawal``, ``payment_channel``, or ``project``."""
        if not isinstance(resource_type, str) or resource_type not in _RESOURCE_TYPE_SET:
            raise ValueError(
                f"resource_type must be one of {', '.join(RESOURCE_TYPES)}."
            )
        # Enforce strict bool on every WebSocket subscription partition.
        partition_label(is_test)
        if resource_type == "invoice":
            return invoice_group(resource_id, is_test=is_test, require_prefix=True)
        if resource_type == "withdrawal":
            return withdrawal_group(resource_id, is_test=is_test, require_prefix=True)
        if resource_type == "payment_channel":
            return payment_channel_group(resource_id, is_test=is_test)
        return project_group(resource_id, is_test=is_test)
