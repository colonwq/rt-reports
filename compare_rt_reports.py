#!/usr/bin/env python3
"""Compare JSON reports produced by the RT 4.4 and RT 5 queue audit scripts."""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from rt_attachment_rules import IGNORED_ATTACHMENT_MD5S, is_ignored_attachment_md5


def load_report(path: Path) -> dict[str, Any]:
    """Read and validate one generated RT queue audit JSON report.

    Args:
        path: Path to the JSON report.

    Returns:
        Parsed report dictionary containing a tickets list.

    Raises:
        ValueError: If the file cannot be decoded or has an invalid report shape.
    """
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Could not read JSON report {path}: {exc}") from None
    if not isinstance(data, dict) or not isinstance(data.get("tickets"), list):
        raise ValueError(f"{path} is not an RT audit report (expected a tickets array)")
    for index, ticket in enumerate(data["tickets"]):
        if not isinstance(ticket, dict) or ticket.get("id") is None:
            raise ValueError(f"{path}: ticket entry {index + 1} has no id")
    return data


def normalized(value: Any) -> str:
    """Convert a value to stripped, case-folded text for matching.

    Args:
        value: Value to normalize.

    Returns:
        Empty text for false-like values, otherwise normalized string text.
    """
    return str(value or "").strip().casefold()


def second_sunday(year: int, month: int) -> int:
    """Return the calendar day number of a month's second Sunday.

    Args:
        year: Four-digit calendar year.
        month: Calendar month number from 1 to 12.

    Returns:
        Day of month on which the second Sunday falls.
    """
    first_day = datetime(year, month, 1).weekday()
    first_sunday = 1 + (6 - first_day) % 7
    return first_sunday + 7


def first_sunday(year: int, month: int) -> int:
    """Return the calendar day number of a month's first Sunday.

    Args:
        year: Four-digit calendar year.
        month: Calendar month number from 1 to 12.

    Returns:
        Day of month on which the first Sunday falls.
    """
    first_day = datetime(year, month, 1).weekday()
    return 1 + (6 - first_day) % 7


def parse_creation_timestamp(value: Any, naive_tz: str = "America/Chicago") -> datetime | None:
    """Parse an RT timestamp and normalize it to UTC.

    Args:
        value: Timestamp string from an RT report.
        naive_tz: Timezone assumed when ``value`` has no explicit UTC offset
            (``"America/Chicago"`` for RT 4.4.3 ticket timestamps, or
            ``"UTC"`` for RT 4.4.3 attachment and transaction timestamps).

    Returns:
        UTC-aware datetime, or ``None`` when the value is absent or invalid.
    """
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith("Z") else text)
    except ValueError:
        return None

    if parsed.tzinfo is None:
        if naive_tz.upper() == "UTC":
            return parsed.replace(tzinfo=timezone.utc)
        try:
            parsed = parsed.replace(tzinfo=ZoneInfo(naive_tz))
        except ZoneInfoNotFoundError:
            # Windows may not have an IANA timezone database installed.
            year = parsed.year
            dst_start = datetime(year, 3, second_sunday(year, 3), 2)
            dst_end = datetime(year, 11, first_sunday(year, 11), 2)
            offset_hours = -5 if dst_start <= parsed < dst_end else -6
            parsed = parsed.replace(tzinfo=timezone(timedelta(hours=offset_hours)))
    return parsed.astimezone(timezone.utc)


def creation_timestamp_key(value: Any, naive_tz: str = "America/Chicago") -> str:
    """Build a stable comparison key for a creation timestamp.

    Args:
        value: Timestamp string from an RT report.
        naive_tz: Timezone assumed when ``value`` has no explicit offset.

    Returns:
        UTC ISO timestamp when parseable, otherwise normalized source text.
    """
    parsed = parse_creation_timestamp(value, naive_tz=naive_tz)
    return parsed.isoformat() if parsed else normalized(value)


def change_is_after_cutoff(change: dict[str, Any], cutoff: Any) -> bool:
    """Check whether a timestamped change occurred after an RT cutoff.

    Attachment and transaction ``created`` values in RT 4.4.3 are already UTC
    without a ``Z`` suffix, while ticket ``last_updated`` values are local
    ``America/Chicago`` time when naive.

    Args:
        change: Attachment or transaction record containing ``created``.
        cutoff: Other system's ticket last-updated timestamp.

    Returns:
        ``True`` only when both timestamps parse and change is later.
    """
    change_time = parse_creation_timestamp(change.get("created"), naive_tz="UTC")
    cutoff_time = parse_creation_timestamp(cutoff, naive_tz="America/Chicago")
    return change_time is not None and cutoff_time is not None and change_time > cutoff_time


def filter_ticket_changes(
    left_ticket: dict[str, Any],
    right_ticket: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Copy tickets while excluding changes made after the opposite-side cutoff.

    Args:
        left_ticket: Ticket record from the left report.
        right_ticket: Ticket record from the right report.

    Returns:
        Filtered ticket copies with recalculated attachment counts.
    """
    left_cutoff = right_ticket.get("last_updated")
    right_cutoff = left_ticket.get("last_updated")
    left_filtered = dict(left_ticket)
    right_filtered = dict(right_ticket)

    left_attachments = ticket_attachment_items(left_ticket)
    right_attachments = ticket_attachment_items(right_ticket)
    left_filtered["attachments"] = [
        item for item in left_attachments if not change_is_after_cutoff(item, left_cutoff)
    ]
    right_filtered["attachments"] = [
        item for item in right_attachments if not change_is_after_cutoff(item, right_cutoff)
    ]
    left_filtered["attachment_count"] = len(left_filtered["attachments"])
    right_filtered["attachment_count"] = len(right_filtered["attachments"])
    left_filtered["reply_comment_updates"] = [
        item for item in left_ticket.get("reply_comment_updates", [])
        if isinstance(item, dict) and not change_is_after_cutoff(item, left_cutoff)
    ]
    right_filtered["reply_comment_updates"] = [
        item for item in right_ticket.get("reply_comment_updates", [])
        if isinstance(item, dict) and not change_is_after_cutoff(item, right_cutoff)
    ]
    return left_filtered, right_filtered


def ticket_fallback_key(ticket: dict[str, Any]) -> tuple[str, str] | None:
    """Build subject/creation-time key for cross-system fallback ticket matching.

    Args:
        ticket: Ticket report record.

    Returns:
        Normalized subject and UTC creation key, or ``None`` if either is absent.
    """
    subject = normalized(ticket.get("subject"))
    created = creation_timestamp_key(ticket.get("created"))
    if not subject or not created:
        return None
    return subject, created


def pair_tickets(
    left_tickets: list[dict[str, Any]],
    right_tickets: list[dict[str, Any]],
) -> tuple[list[tuple[dict[str, Any], dict[str, Any]]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Pair tickets by ID, then by a unique subject and creation-time key.

    Args:
        left_tickets: Ticket records from the first report.
        right_tickets: Ticket records from the second report.

    Returns:
        Matched pairs, left-only tickets, and right-only tickets.
    """
    right_by_id = {str(ticket["id"]): ticket for ticket in right_tickets}
    unmatched_left = list(left_tickets)
    unmatched_right = list(right_tickets)
    pairs: list[tuple[dict[str, Any], dict[str, Any]]] = []

    right_ids = {str(ticket["id"]): ticket for ticket in unmatched_right}
    remaining_left: list[dict[str, Any]] = []
    used_right_ids: set[str] = set()
    for ticket in unmatched_left:
        match = right_by_id.get(str(ticket["id"]))
        if match is not None:
            pairs.append((ticket, match))
            used_right_ids.add(str(match["id"]))
        else:
            remaining_left.append(ticket)

    unmatched_right = [ticket for ticket in unmatched_right if str(ticket["id"]) not in used_right_ids]
    right_by_fallback: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    left_fallback_counts: dict[tuple[str, str], int] = defaultdict(int)
    for ticket in unmatched_right:
        key = ticket_fallback_key(ticket)
        if key:
            right_by_fallback[key].append(ticket)
    for ticket in remaining_left:
        key = ticket_fallback_key(ticket)
        if key:
            left_fallback_counts[key] += 1

    matched_left_ids: set[str] = set()
    matched_right_ids: set[str] = set()
    for ticket in remaining_left:
        key = ticket_fallback_key(ticket)
        candidates = right_by_fallback.get(key, []) if key else []
        if key and left_fallback_counts[key] == 1 and len(candidates) == 1:
            match = candidates[0]
            pairs.append((ticket, match))
            matched_left_ids.add(str(ticket["id"]))
            matched_right_ids.add(str(match["id"]))

    missing_left = [ticket for ticket in remaining_left if str(ticket["id"]) not in matched_left_ids]
    missing_right = [ticket for ticket in unmatched_right if str(ticket["id"]) not in matched_right_ids]
    pairs.sort(key=lambda pair: str(pair[0]["id"]))
    return pairs, missing_left, missing_right


def attachment_identity(attachment: dict[str, Any]) -> tuple[str, ...]:
    """Build the strongest available identity key for an attachment.

    Args:
        attachment: Attachment metadata record.

    Returns:
        MD5-based, filename/size-based, ID-based, or unknown identity tuple.
    """
    checksum = normalized(attachment.get("md5"))
    if checksum:
        return ("md5", checksum)
    filename = normalized(attachment.get("filename"))
    size = attachment.get("size_bytes")
    if filename or size is not None:
        return ("file", filename, str(size) if size is not None else "")
    attachment_id = attachment.get("id")
    return ("id", str(attachment_id)) if attachment_id is not None else ("unknown",)


def attachment_fallback_key(attachment: dict[str, Any]) -> tuple[str, str] | None:
    """Build the filename/size fallback key used to pair changed attachments.

    Args:
        attachment: Attachment metadata record.

    Returns:
        Normalized filename and size key, or ``None`` when both are unavailable.
    """
    filename = normalized(attachment.get("filename"))
    size = attachment.get("size_bytes")
    if not filename and size is None:
        return None
    return filename, str(size) if size is not None else ""


def attachment_content_unavailable(attachment: dict[str, Any]) -> bool:
    """Check whether RT explicitly reported unavailable attachment content.

    Args:
        attachment: Attachment metadata record.

    Returns:
        ``True`` when its error indicates content was unavailable.
    """
    return normalized(attachment.get("error")) == "attachment content was not available"

def chicago_to_utc_iso(timestamp_str: str, fmt: str = "%Y-%m-%d %H:%M:%S") -> str:
    """Convert a Chicago local timestamp string to a UTC ISO-8601 string ('Z')."""
    if timestamp_str.endswith("Z"):
        return timestamp_str
    
    chicago_tz = ZoneInfo("America/Chicago")
    naive_dt = datetime.strptime(timestamp_str, fmt)
    aware_chicago = naive_dt.replace(tzinfo=chicago_tz)
    utc_dt = aware_chicago.astimezone(timezone.utc)
    return utc_dt.strftime("%Y-%m-%d %H:%M:%SZ")

def format_iso_z(value: Any) -> str | None:
    """Normalize a UTC timestamp (possibly naive) to ISO-8601 'Z' format."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    parsed = parse_creation_timestamp(text, naive_tz="UTC")
    if parsed is not None:
        return parsed.strftime("%Y-%m-%dT%H:%M:%SZ")
    if text.endswith("Z"):
        return text
    return f"{text.replace(' ', 'T', 1)}Z"

def attachment_report_fields(attachment: dict[str, Any]) -> dict[str, Any]:
    """Select comparable and displayable fields from an attachment record.

    Args:
        attachment: Raw attachment metadata record.

    Returns:
        Normalized report fields for ID, type, name, created, size, and MD5.
    """
    return {
        "id": attachment.get("id"),
        "type": attachment.get("content_type", attachment.get("type")),
        "name": attachment.get("filename", attachment.get("FileName")),
        "created": format_iso_z(attachment.get("created")),
        #"created": chicago_to_utc_iso(attachment.get("created")),
        #"created": attachment.get("created"),
        #left_created_utc = parse_creation_timestamp(left_created)
        "size_bytes": attachment.get("size_bytes"),
        "md5": attachment.get("md5"),
    }


def pair_attachments(
    left_items: list[dict[str, Any]],
    right_items: list[dict[str, Any]],
) -> tuple[list[tuple[dict[str, Any], dict[str, Any]]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Pair attachments by ID, then by filename and type/name.

    Args:
        left_items: Attachment records from the left ticket.
        right_items: Attachment records from the right ticket.

    Returns:
        Matched pairs, left-only attachments, and right-only attachments.
    """
    remaining_right = set(range(len(right_items)))
    pairs: list[tuple[dict[str, Any], dict[str, Any]]] = []
    missing_right: list[dict[str, Any]] = []

    for left_item in left_items:
        left_id = left_item.get("id")
        left_name = normalized(left_item.get("filename", left_item.get("FileName")))
        left_type = normalized(left_item.get("content_type", left_item.get("type")))
        candidates = [
            index for index in sorted(remaining_right)
            if left_id is not None and str(right_items[index].get("id")) == str(left_id)
        ]
        if not candidates and left_name:
            candidates = [
                index for index in sorted(remaining_right)
                if normalized(right_items[index].get("filename", right_items[index].get("FileName"))) == left_name
                and normalized(right_items[index].get("content_type", right_items[index].get("type"))) == left_type
            ]
            if not candidates:
                candidates = [
                    index for index in sorted(remaining_right)
                    if normalized(right_items[index].get("filename", right_items[index].get("FileName"))) == left_name
                ]
        if candidates:
            index = candidates[0]
            remaining_right.remove(index)
            pairs.append((left_item, right_items[index]))
        else:
            missing_right.append(left_item)

    missing_left = [right_items[index] for index in sorted(remaining_right)]
    return pairs, missing_right, missing_left


def ticket_attachment_items(ticket: dict[str, Any]) -> list[dict[str, Any]]:
    """Return valid, non-ignored attachment records from a ticket.

    Args:
        ticket: Ticket report record.

    Returns:
        Dictionary attachment records excluding known system-message hashes.
    """
    return [
        item for item in ticket.get("attachments", [])
        if isinstance(item, dict)
        and not is_ignored_attachment_md5(item.get("md5"))
    ]


def ticket_attachment_count(ticket: dict[str, Any]) -> int:
    """Calculate an effective attachment count excluding ignored MD5s.

    Args:
        ticket: Ticket report record.

    Returns:
        Count of eligible attachment records, or stored count if details are absent.
    """
    attachments = ticket.get("attachments")
    if isinstance(attachments, list):
        return len(ticket_attachment_items(ticket))
    count = ticket.get("attachment_count")
    return count if isinstance(count, int) else 0


def compare_ticket_metadata(
    left_ticket: dict[str, Any],
    right_ticket: dict[str, Any],
) -> dict[str, Any] | None:
    """Compare ticket ID, title, creation instant, and effective attachment count.

    Args:
        left_ticket: Ticket record from the first report.
        right_ticket: Ticket record from the second report.

    Returns:
        Structured metadata differences, or ``None`` if all fields agree.
    """
    left_created = left_ticket.get("created")
    right_created = right_ticket.get("created")
    left_created_utc = parse_creation_timestamp(left_created)
    right_created_utc = parse_creation_timestamp(right_created)
    created_matches = (
        left_created_utc == right_created_utc
        if left_created_utc is not None and right_created_utc is not None
        else left_created == right_created
    )
    values = {
        "id": (str(left_ticket["id"]), str(right_ticket["id"])),
        "title": (left_ticket.get("subject"), right_ticket.get("subject")),
        "attachment_count": (ticket_attachment_count(left_ticket), ticket_attachment_count(right_ticket)),
    }
    differences = {
        field: {"left": left_value, "right": right_value}
        for field, (left_value, right_value) in values.items()
        if left_value != right_value
    }
    if not created_matches:
        differences["creation_date"] = {"left": left_created, "right": right_created}
    if not differences:
        return None
    return {
        "ticket_id": str(left_ticket["id"]),
        "ticket_id_left": str(left_ticket["id"]),
        "ticket_id_right": str(right_ticket["id"]),
        "transaction_id": None,
        "transaction_url": None,
        "differences": differences,
    }


def compare_attachment_reports(
    left_ticket: dict[str, Any],
    right_ticket: dict[str, Any],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Compare attachment identity fields separately from size/checksum fields.

    Args:
        left_ticket: Filtered ticket record from the first report.
        right_ticket: Filtered ticket record from the second report.

    Returns:
        Attachment metadata report and attachment content report, each optional.
    """
    pairs, missing_right, missing_left = pair_attachments(
        ticket_attachment_items(left_ticket),
        ticket_attachment_items(right_ticket),
    )
    ticket_context = {
        "ticket_id": str(left_ticket["id"]),
        "ticket_id_left": str(left_ticket["id"]),
        "ticket_id_right": str(right_ticket["id"]),
        "transaction_id": None,
        "transaction_url": None,
    }
    metadata_items: list[dict[str, Any]] = []
    content_items: list[dict[str, Any]] = []

    for left_item, right_item in pairs:
        left_fields = attachment_report_fields(left_item)
        right_fields = attachment_report_fields(right_item)
        differences = {
            field: {"left": left_fields[field], "right": right_fields[field]}
            for field in ("id", "type", "name")
            if left_fields[field] != right_fields[field]
        }
        if differences:
            metadata_items.append({
                **ticket_context,
                "status": "different",
                "differences": differences,
                "left": left_fields,
                "right": right_fields,
            })

        content_differences = {
            field: {"left": left_fields[field], "right": right_fields[field]}
            for field in ("size_bytes", "md5")
            if left_fields[field] is not None
            and right_fields[field] is not None
            and left_fields[field] != right_fields[field]
        }
        if content_differences:
            content_items.append({
                **ticket_context,
                "differences": content_differences,
                "left": left_fields,
                "right": right_fields,
            })

    for direction, items in (("missing_from_right", missing_right), ("missing_from_left", missing_left)):
        for item in items:
            metadata_items.append({
                **ticket_context,
                "status": direction,
                "differences": {},
                "left": attachment_report_fields(item) if direction == "missing_from_left" else None,
                "right": attachment_report_fields(item) if direction == "missing_from_right" else None,
            })

    metadata_report = {**ticket_context, "attachments": metadata_items} if metadata_items else None
    content_report = {**ticket_context, "attachments": content_items} if content_items else None
    return metadata_report, content_report


def compare_attachments(
    left_ticket: dict[str, Any],
    right_ticket: dict[str, Any],
) -> dict[str, Any] | None:
    """Compare eligible attachment presence and checksums for two tickets.

    Args:
        left_ticket: Filtered ticket record from the first report.
        right_ticket: Filtered ticket record from the second report.

    Returns:
        Detailed difference record, or ``None`` when attachments match.
    """
    left_items = [
        item for item in ticket_attachment_items(left_ticket)
        if not attachment_content_unavailable(item)
    ]
    right_items = [
        item for item in ticket_attachment_items(right_ticket)
        if not attachment_content_unavailable(item)
    ]
    remaining_right = set(range(len(right_items)))
    remaining_left: list[dict[str, Any]] = []
    changed_content: list[dict[str, Any]] = []
    missing_right: list[dict[str, Any]] = []
    for item in left_items:
        candidates = [
            index for index in remaining_right
            if attachment_identity(right_items[index]) == attachment_identity(item)
        ]
        if candidates:
            remaining_right.remove(candidates[0])
        else:
            remaining_left.append(item)

    for item in remaining_left:
        fallback_key = attachment_fallback_key(item)
        candidates = [
            index for index in remaining_right
            if fallback_key is not None and attachment_fallback_key(right_items[index]) == fallback_key
        ]
        if candidates:
            index = candidates[0]
            remaining_right.remove(index)
            right_item = right_items[index]
            if item.get("md5") and right_item.get("md5") and item["md5"] != right_item["md5"]:
                changed_content.append({
                    "filename": item.get("filename") or right_item.get("filename"),
                    "left": {"md5": item.get("md5"), "size_bytes": item.get("size_bytes")},
                    "right": {"md5": right_item.get("md5"), "size_bytes": right_item.get("size_bytes")},
                })
        else:
            missing_right.append(item)

    missing_left = [right_items[index] for index in sorted(remaining_right)]
    if not changed_content and not missing_left and not missing_right:
        return None
    return {
        "ticket_id_left": str(left_ticket["id"]),
        "ticket_id_right": str(right_ticket["id"]),
        "changed_content": changed_content,
        "missing_from_right": missing_right,
        "missing_from_left": missing_left,
    }


def message_base_key(message: dict[str, Any]) -> tuple[str, str]:
    """Build a message pairing key from type and normalized creation time.

    Reply/comment transaction timestamps from RT 4.4.3 are already UTC without
    a timezone suffix.

    Args:
        message: Reply/comment transaction record.

    Returns:
        Normalized message type and UTC timestamp key.
    """
    return normalized(message.get("type")), creation_timestamp_key(message.get("created"), naive_tz="UTC")


def compare_messages(
    left_ticket: dict[str, Any],
    right_ticket: dict[str, Any],
) -> dict[str, Any] | None:
    """Compare reply/comment transaction presence and content MD5s.

    Args:
        left_ticket: Filtered ticket record from the first report.
        right_ticket: Filtered ticket record from the second report.

    Returns:
        Message differences, or ``None`` when the selected messages match.
    """
    left_messages = [item for item in left_ticket.get("reply_comment_updates", []) if isinstance(item, dict)]
    right_messages = [item for item in right_ticket.get("reply_comment_updates", []) if isinstance(item, dict)]
    unused_right = set(range(len(right_messages)))
    differing: list[dict[str, Any]] = []
    missing_right: list[dict[str, Any]] = []

    for left_message in left_messages:
        candidates = [
            index for index in unused_right
            if message_base_key(right_messages[index]) == message_base_key(left_message)
        ]
        left_id = left_message.get("id")
        same_id = [index for index in candidates if str(right_messages[index].get("id")) == str(left_id)]
        if same_id:
            match_index = same_id[0]
        elif candidates:
            match_index = candidates[0]
        else:
            missing_right.append(left_message)
            continue

        unused_right.remove(match_index)
        right_message = right_messages[match_index]
        left_hash = left_message.get("content_md5")
        right_hash = right_message.get("content_md5")
        if left_hash and right_hash and left_hash != right_hash:
            differing.append({
                "type": left_message.get("type"),
                "created": left_message.get("created"),
                "left": {"id": left_message.get("id"), "content_md5": left_hash},
                "right": {"id": right_message.get("id"), "content_md5": right_hash},
            })

    missing_left = [right_messages[index] for index in sorted(unused_right)]
    if not differing and not missing_left and not missing_right:
        return None
    return {
        "ticket_id_left": str(left_ticket["id"]),
        "ticket_id_right": str(right_ticket["id"]),
        "differing_content": differing,
        "missing_from_right": missing_right,
        "missing_from_left": missing_left,
    }


def compare_reports(
    left: dict[str, Any],
    right: dict[str, Any],
    forced_pairs: list[tuple[dict[str, Any], dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    """Compare two RT reports and assemble summary plus detailed differences.

    Args:
        left: First parsed RT audit report.
        right: Second parsed RT audit report.
        forced_pairs: Optional ticket pairs to compare regardless of matching keys.

    Returns:
        Aggregate comparison dictionary containing summaries and difference lists.
    """
    if forced_pairs is None:
        pairs, missing_left, missing_right = pair_tickets(left["tickets"], right["tickets"])
    else:
        pairs, missing_left, missing_right = forced_pairs, [], []
    differing_attachments: list[dict[str, Any]] = []
    attachment_comparison_details: list[dict[str, Any]] = []
    differing_attachment_content: list[dict[str, Any]] = []
    differing_ticket_metadata: list[dict[str, Any]] = []
    differing_messages: list[dict[str, Any]] = []
    left_server = str(left.get("server") or "").rstrip("/").casefold()
    right_server = str(right.get("server") or "").rstrip("/").casefold()
    rt4_rt5_comparison = (
        left_server.endswith("/rest/1.0") and right_server.endswith("/rest/2.0")
    ) or (
        left_server.endswith("/rest/2.0") and right_server.endswith("/rest/1.0")
    )

    for left_ticket, right_ticket in pairs:
        left_ticket, right_ticket = filter_ticket_changes(left_ticket, right_ticket)
        metadata_diff = compare_ticket_metadata(left_ticket, right_ticket)
        if metadata_diff and rt4_rt5_comparison:
            differences = metadata_diff["differences"]
            attachment_counts = differences.get("attachment_count")
            if attachment_counts:
                left_count = attachment_counts["left"]
                right_count = attachment_counts["right"]
                left_is_rt4 = left_server.endswith("/rest/1.0")
                rt4_count, rt5_count = (
                    (left_count, right_count) if left_is_rt4 else (right_count, left_count)
                )
                if rt5_count - rt4_count == 1:
                    del differences["attachment_count"]
            if not differences:
                metadata_diff = None
        if metadata_diff:
            differing_ticket_metadata.append(metadata_diff)
        attachment_report, content_report = compare_attachment_reports(left_ticket, right_ticket)
        if attachment_report:
            differing_attachments.append(attachment_report)
        if content_report:
            differing_attachment_content.append(content_report)
        attachment_diff = compare_attachments(left_ticket, right_ticket)
        if attachment_diff:
            attachment_comparison_details.append(attachment_diff)
        message_diff = compare_messages(left_ticket, right_ticket)
        if message_diff:
            differing_messages.append(message_diff)

    left_queue = left.get("queue", {})
    right_queue = right.get("queue", {})
    return {
        "left_report": {"server": left.get("server"), "queue": left_queue},
        "right_report": {"server": right.get("server"), "queue": right_queue},
        "summary": {
            "tickets_matched": len(pairs),
            "tickets_missing_from_right": len(missing_left),
            "tickets_missing_from_left": len(missing_right),
            "tickets_with_metadata_differences": len(differing_ticket_metadata),
            "tickets_with_attachment_differences": len(attachment_comparison_details),
            "tickets_with_attachment_metadata_differences": len(differing_attachments),
            "tickets_with_attachment_content_differences": len(differing_attachment_content),
            "tickets_with_message_differences": len(differing_messages),
        },
        "missing_tickets": {
            "from_right": missing_left,
            "from_left": missing_right,
        },
        "ticket_metadata_differences": differing_ticket_metadata,
        "attachment_differences": attachment_comparison_details,
        "attachment_metadata_differences": differing_attachments,
        "attachment_content_differences": differing_attachment_content,
        "message_differences": differing_messages,
        "comparison_notes": {
            "ticket_matching": "Ticket IDs are matched first. If IDs differ, a unique normalized subject plus creation timestamp is used as fallback.",
            "creation_time_matching": "Creation timestamps with an explicit timezone are compared as instants; timezone-naive ticket timestamps are interpreted as America/Chicago local time, while timezone-naive attachment and reply/comment timestamps are interpreted as UTC.",
            "change_cutoff": "Per-ticket attachments and reply/comment updates later than the other report's last_updated time are excluded from comparison.",
            "attachment_count_tolerance": "For RT 4.4 (REST 1.0) versus RT 5 (REST 2.0), RT4 having exactly one fewer attachment is treated as an expected count difference.",
            "ignored_attachment_md5s": sorted(IGNORED_ATTACHMENT_MD5S),
            "attachment_matching": "Attachments are matched by MD5 first, then normalized filename and size to identify changed content, then by ID when hashes and metadata are unavailable.",
            "message_matching": "Reply/comment messages are paired by type and creation timestamp; matching content MD5s are compared. RT 4.4 attachment byte encoding may cause checksum differences.",
            "direction": "from_right means present only in the left input report; from_left means present only in the right input report.",
        },
    }


def parse_args() -> argparse.Namespace:
    """Parse the input report paths and optional JSON output path.

    Returns:
        Parsed command-line arguments.
    """
    parser = argparse.ArgumentParser(
        description="Compare two RT audit JSON reports for missing tickets, attachments, and differing messages."
    )
    parser.add_argument("left", type=Path, help="first audit JSON report (for example RT 4.4)")
    parser.add_argument("right", type=Path, help="second audit JSON report (for example RT 5)")
    parser.add_argument("--output", type=Path, help="write comparison JSON here instead of standard output")
    return parser.parse_args()


def companion_report_paths(output: Path) -> dict[str, Path]:
    """Derive the four focused report paths beside the aggregate output.

    Args:
        output: Aggregate comparison output path.

    Returns:
        Mapping of report category names to output paths.
    """
    reports = (
        "missing_tickets",
        "ticket_metadata_differences",
        "attachment_differences",
        "attachment_content_differences",
    )
    return {name: output.with_name(f"{output.stem}_{name}.json") for name in reports}


def missing_ticket_report(result: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten directional missing-ticket groups into report entries.

    Args:
        result: Aggregate comparison result.

    Returns:
        Entries identifying each missing ticket and the side containing it.
    """
    entries: list[dict[str, Any]] = []
    for direction, tickets in result["missing_tickets"].items():
        present_in = "left" if direction == "from_right" else "right"
        for ticket in tickets:
            ticket_id = str(ticket["id"])
            entries.append({
                "ticket_id": ticket_id,
                "ticket_id_left": ticket_id if present_in == "left" else None,
                "ticket_id_right": ticket_id if present_in == "right" else None,
                "present_in": present_in,
                "transaction_id": None,
                "transaction_url": None,
                "ticket": ticket,
            })
    return entries


def write_companion_reports(output: Path, result: dict[str, Any]) -> None:
    """Write categorized missing-ticket and difference JSON files.

    Args:
        output: Aggregate comparison output path used to derive companion names.
        result: Aggregate comparison result dictionary.
    """
    report_items = {
        "missing_tickets": missing_ticket_report(result),
        "ticket_metadata_differences": result["ticket_metadata_differences"],
        "attachment_differences": result["attachment_metadata_differences"],
        "attachment_content_differences": result["attachment_content_differences"],
    }
    for name, path in companion_report_paths(output).items():
        document = {"report": name, "count": len(report_items[name]), "items": report_items[name]}
        path.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main() -> int:
    """Load two audit reports, compare them, and write configured outputs.

    Returns:
        Process exit status: zero on success, two on handled input/output errors.
    """
    args = parse_args()
    try:
        left = load_report(args.left)
        right = load_report(args.right)
        result = compare_reports(left, right)
        rendered = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
        if args.output:
            args.output.write_text(rendered, encoding="utf-8")
            write_companion_reports(args.output, result)
            print(f"Comparison written to {args.output}", file=sys.stderr)
            for path in companion_report_paths(args.output).values():
                print(f"Report written to {path}", file=sys.stderr)
        else:
            sys.stdout.write(rendered)
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
