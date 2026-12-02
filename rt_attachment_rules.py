#!/usr/bin/env python3
"""Shared rules for system-generated RT attachment records."""

from __future__ import annotations

from typing import Any


IGNORED_ATTACHMENT_MD5S = frozenset({
    "4adaa64111b14cdc04cfe515ac7ce9b7",
    "50a29513223c0678884f6b2fda0bad94",
    "d17d7648674ad441fb86d5ded91a49a3",
})
FILE_ATTACHMENT_TRANSACTION_TYPES = frozenset({
    "create",
    "addattachment",
    "correspond",
    "comment",
})
USER_MESSAGE_TRANSACTION_TYPES = frozenset({"correspond", "comment"})
SYSTEM_CREATOR_NAMES = frozenset({
    "rt system",
    "rt_system",
    "rtsystem",
    "system",
    "the rt system itself",
})


def is_ignored_attachment_md5(value: Any) -> bool:
    """Check whether an attachment checksum belongs to a known RT system message.

    Args:
        value: MD5 digest to test.

    Returns:
        ``True`` when the normalized digest is in the ignore set.
    """
    return str(value or "").strip().casefold() in IGNORED_ATTACHMENT_MD5S


def is_system_creator(value: Any) -> bool:
    """Determine whether a creator value identifies RT's system user.

    Args:
        value: Creator name or RT creator object containing identifying fields.

    Returns:
        ``True`` when any available creator identifier is a known system name.
    """
    values = (value.get("id"), value.get("name"), value.get("Name")) if isinstance(value, dict) else (value,)
    return any(str(item or "").strip().casefold() in SYSTEM_CREATOR_NAMES for item in values)


def is_user_creator(value: Any) -> bool:
    """Determine whether a creator is present and is not a known system user.

    Args:
        value: Creator name or RT creator object.

    Returns:
        ``True`` for a non-empty, non-system creator value.
    """
    if isinstance(value, dict):
        values = (value.get("id"), value.get("name"), value.get("Name"))
    else:
        values = (value,)
    return any(str(item or "").strip() for item in values) and not is_system_creator(value)


def is_user_message_transaction(transaction_type: Any, creator: Any) -> bool:
    """Check whether a transaction is user-authored correspondence or a comment.

    Args:
        transaction_type: RT transaction type.
        creator: RT creator name or object.

    Returns:
        ``True`` for user-authored Correspond or Comment transactions.
    """
    transaction_type = str(transaction_type or "").strip().casefold()
    return transaction_type in USER_MESSAGE_TRANSACTION_TYPES and is_user_creator(creator)


def is_file_upload_attachment(transaction_type: Any, creator: Any, filename: Any) -> bool:
    """Check whether a named attachment belongs to an eligible file transaction.

    Args:
        transaction_type: Parent RT transaction type.
        creator: Parent transaction creator (retained for call compatibility).
        filename: Attachment filename; empty names identify MIME wrapper/body parts.

    Returns:
        ``True`` when the transaction type is eligible and the filename is non-empty.
    """
    transaction_type = str(transaction_type or "").strip().casefold()
    if transaction_type not in FILE_ATTACHMENT_TRANSACTION_TYPES:
        return False
    return bool(str(filename or "").strip())
