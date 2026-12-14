#!/usr/bin/env python3
"""Shared rules for system-generated RT attachment records."""

from __future__ import annotations

import re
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


def normalize_message_content(content: bytes) -> bytes:
    """Normalize line endings and strip trailing blank lines from message bodies.

    RT 4.4.3 REST 1.0 responses normalize line breaks and may append extra
    trailing blank lines after ``Content:``; applying the same normalization on
    both RT 4.4.3 and RT 5.0.10 ensures matching message checksums.

    Args:
        content: Raw message body bytes.

    Returns:
        Normalized message body bytes with LF endings and no trailing blank lines.
    """
    normalized = content.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    normalized = re.sub(rb"(?:\n[ \t]*)+$", b"", normalized)
    return normalized.rstrip(b"\n")


def select_message_body_content(
    parts: list[tuple[Any, Any, bytes | None]],
) -> bytes | None:
    """Select and normalize the primary message body from transaction attachments.

    Args:
        parts: Sequence of ``(filename, content_type, body_bytes)`` tuples.

    Returns:
        Normalized body bytes for the highest-priority inline part, or ``None``.
    """
    candidates: list[tuple[str, bytes]] = []
    for filename, content_type, body in parts:
        if str(filename or "").strip():
            continue
        mime_type = str(content_type or "").split(";", 1)[0].strip().casefold()
        if mime_type.startswith("multipart/"):
            continue
        if body is None:
            continue
        candidates.append((mime_type, normalize_message_content(body)))

    if not candidates:
        return None

    for selector in (
        lambda mime, body: bool(body) and mime == "text/plain",
        lambda mime, body: bool(body) and mime == "text/html",
        lambda mime, body: bool(body) and mime.startswith("text/"),
        lambda mime, body: bool(body),
        lambda mime, body: True,
    ):
        for mime_type, body in candidates:
            if selector(mime_type, body):
                return body
    return None
