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
    return str(value or "").strip().casefold() in IGNORED_ATTACHMENT_MD5S


def is_system_creator(value: Any) -> bool:
    values = (value.get("id"), value.get("name"), value.get("Name")) if isinstance(value, dict) else (value,)
    return any(str(item or "").strip().casefold() in SYSTEM_CREATOR_NAMES for item in values)


def is_user_creator(value: Any) -> bool:
    if isinstance(value, dict):
        values = (value.get("id"), value.get("name"), value.get("Name"))
    else:
        values = (value,)
    return any(str(item or "").strip() for item in values) and not is_system_creator(value)


def is_user_message_transaction(transaction_type: Any, creator: Any) -> bool:
    transaction_type = str(transaction_type or "").strip().casefold()
    return transaction_type in USER_MESSAGE_TRANSACTION_TYPES and is_user_creator(creator)


def is_file_upload_attachment(transaction_type: Any, creator: Any, filename: Any) -> bool:
    transaction_type = str(transaction_type or "").strip().casefold()
    if transaction_type not in FILE_ATTACHMENT_TRANSACTION_TYPES:
        return False
    if not is_user_creator(creator):
        return False
    return bool(str(filename or "").strip())
