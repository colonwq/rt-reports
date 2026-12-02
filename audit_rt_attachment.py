#!/usr/bin/env python3
"""Download one attachment from RT4 and RT5 for byte-level comparison."""

from __future__ import annotations

import argparse
import base64
import hashlib
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import quote

import rt_queue_audit as rt5
import rt_queue_audit_rt44 as rt4
from audit_rt_ticket_attachments import write_ticket_attachments
from rt_auth import load_auth
from rt_attachment_rules import is_file_upload_attachment, is_ignored_attachment_md5


def safe_filename(value: Any, fallback_name: str) -> str:
    """Sanitize an RT filename and substitute a fallback when it is empty.

    Args:
        value: Filename or path-like value returned by RT.
        fallback_name: Safe filename to use if no basename is available.

    Returns:
        A safe single-component filename.
    """
    name = str(value or "").replace("\\", "/").rsplit("/", 1)[-1]
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name).strip(" .")
    if not name or name in {".", ".."}:
        name = fallback_name
    if re.match(r"(?i)^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)", name):
        name = "_" + name
    return name


def fetch_rt5(client: rt5.RTClient, attachment_id: str) -> tuple[str, bytes] | None:
    """Fetch one eligible named upload from RT5 by attachment ID.

    Args:
        client: Authenticated RT REST2 client.
        attachment_id: RT5 attachment ID.

    Returns:
        Filename and raw content bytes, or ``None`` if it is not an eligible upload.
    """
    response = client.get_json("attachment/" + quote(attachment_id, safe=""))
    if not isinstance(response, dict):
        raise rt5.RTError(f"Unexpected RT5 attachment response for ID {attachment_id}")
    raw_filename = response.get("Filename", response.get("FileName"))
    transaction_id = rt5.value_id(response.get("TransactionId"))
    if transaction_id is None:
        return None
    transaction = client.get_json("transaction/" + quote(transaction_id, safe=""))
    if not isinstance(transaction, dict) or not is_file_upload_attachment(
        transaction.get("Type"), transaction.get("Creator"), raw_filename
    ):
        return None
    filename = safe_filename(raw_filename, f"file_{attachment_id}")
    encoded_content = response.get("Content")
    if not isinstance(encoded_content, str):
        raise rt5.RTError(f"RT5 did not return content for attachment {attachment_id}")
    try:
        content = base64.b64decode("".join(encoded_content.split()), validate=True)
    except (ValueError, TypeError) as exc:
        raise rt5.RTError(f"RT5 returned invalid base64 for attachment {attachment_id}: {exc}") from None
    return filename, content


def fetch_rt4(
    client: rt4.RTClient,
    attachment_id: str,
    ticket_id: str | None,
) -> tuple[str, bytes] | None:
    """Fetch one named RT4 attachment, trying direct and ticket-scoped URLs.

    Args:
        client: Authenticated RT REST1.0 client.
        attachment_id: RT4 attachment ID.
        ticket_id: Optional parent ticket ID for ticket-scoped API fallback.

    Returns:
        Filename and extracted content bytes, or ``None`` for an ineligible attachment.

    Raises:
        rt4.RTError: If lookup fails and no supported fallback succeeds.
    """
    encoded_id = quote(attachment_id, safe="")
    direct_error: rt4.RTError | None = None
    try:
        detail = rt4.parse_fields(client.get_text("attachment/" + encoded_id))
        transaction_id = detail.get("TransactionId")
        filename_value = detail.get("Filename")
        if not str(filename_value or "").strip():
            return None
        filename = safe_filename(filename_value, f"file_{attachment_id}")
        response = client.request_bytes("attachment/" + encoded_id + "/content")
        content = rt4.extract_attachment_bytes(response)
        return filename, rt4.remove_last_attachment_line(content)
    except rt4.RTError as exc:
        direct_error = exc

    if ticket_id:
        encoded_ticket_id = quote(ticket_id, safe="")
        attachment_path = f"ticket/{encoded_ticket_id}/attachments/{encoded_id}"
        detail = rt4.parse_fields(client.get_text(attachment_path))
        transaction_id = detail.get("TransactionId")
        filename_value = detail.get("Filename")
        if not str(filename_value or "").strip():
            return None
        filename = safe_filename(filename_value, f"file_{attachment_id}")
        response = client.request_bytes(attachment_path + "/content")
        content = rt4.extract_attachment_bytes(response)
        return filename, rt4.remove_last_attachment_line(content)

    raise rt4.RTError(
        f"Could not fetch RT4 attachment {attachment_id} directly ({direct_error}); "
        "if this RT4 server requires ticket-scoped attachment URLs, retry with --rt4-ticket-id"
    )


def ignored_system_message_sides(content4: bytes, content5: bytes) -> list[str]:
    """Return systems whose attachment bytes match a known ignored MD5.

    Args:
        content4: Extracted RT4 attachment content.
        content5: Decoded RT5 attachment content.

    Returns:
        Side labels (``RT4`` and/or ``RT5``) with ignored checksums.
    """
    checksums = {
        "RT4": hashlib.md5(content4).hexdigest(),
        "RT5": hashlib.md5(content5).hexdigest(),
    }
    return [side for side, checksum in checksums.items() if is_ignored_attachment_md5(checksum)]


def parse_args() -> argparse.Namespace:
    """Parse single-attachment or ticket-wide download options.

    Returns:
        Parsed attachment/ticket IDs, authentication, and output options.
    """
    parser = argparse.ArgumentParser(
        description="Download one attachment or all attachments for a ticket from RT4 and RT5."
    )
    parser.add_argument("attachment_id", nargs="?", help="attachment ID to retrieve from both RT systems")
    parser.add_argument("--ticket-id", help="download all eligible attachments for this ticket when attachment_id is omitted")
    parser.add_argument(
        "--auth-file",
        type=Path,
        default=Path("example-auth.json"),
        help="JSON credentials file (default: example-auth.json)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("attachment-audit"),
        help="output directory (default: attachment-audit)",
    )
    parser.add_argument(
        "--rt4-ticket-id",
        help="RT4 ticket ID override; in attachment mode also enables ticket-scoped attachment lookup",
    )
    parser.add_argument("--rt5-ticket-id", help="RT5 ticket ID override for ticket mode")
    parser.add_argument("--timeout", type=int, default=300, help="HTTP timeout in seconds (default: 300)")
    parser.add_argument("-k", "--insecure", action="store_true", help="accept invalid HTTPS certificates")
    parser.add_argument("--debug", action="store_true", help="log request paths and output details")
    return parser.parse_args()


def main() -> int:
    """Download one attachment or all eligible attachments for a ticket.

    Returns:
        Process exit status: zero on success, nonzero on validation or RT errors.
    """
    args = parse_args()
    if args.attachment_id is None and args.ticket_id is None:
        print("Error: provide an attachment ID or --ticket-id", file=sys.stderr)
        return 2
    rt4_ticket_id = args.rt4_ticket_id or args.ticket_id
    rt5_ticket_id = args.rt5_ticket_id or args.ticket_id
    if args.attachment_id is None and (
        not args.ticket_id.isdigit()
        or not rt4_ticket_id.isdigit()
        or not rt5_ticket_id.isdigit()
    ):
        print("Error: ticket IDs must be numeric", file=sys.stderr)
        return 2
    try:
        auth4 = load_auth(args.auth_file, "rt4")
        auth5 = load_auth(args.auth_file, "rt5")
        client4 = rt4.RTClient(
            auth4["url"], auth4["name"], auth4["password"], args.timeout, args.insecure, args.debug
        )
        client5 = rt5.RTClient(auth5["url"], auth5["token"], args.timeout, args.insecure, args.debug)

        if args.debug:
            print(f"DEBUG output directory: {args.output}", file=sys.stderr)

        if args.attachment_id is None:
            if not rt4_ticket_id or not rt5_ticket_id:
                raise ValueError("ticket mode requires --ticket-id")
            rt4_contents: dict[str, bytes] = {}
            rt5_contents: dict[str, bytes] = {}
            attachments4 = rt4.ticket_attachments(client4, rt4_ticket_id, rt4_contents)
            attachments5 = rt5.ticket_attachments(client5, rt5_ticket_id, rt5_contents)
            ticket_dir = args.output / safe_filename(args.ticket_id, f"ticket_{args.ticket_id}")
            files4, unavailable4 = write_ticket_attachments(
                attachments4, rt4_contents, ticket_dir / "left_content"
            )
            files5, unavailable5 = write_ticket_attachments(
                attachments5, rt5_contents, ticket_dir / "right_content"
            )
            print(f"RT4: wrote {len(files4)} attachment(s) to {ticket_dir / 'left_content'}")
            print(f"RT5: wrote {len(files5)} attachment(s) to {ticket_dir / 'right_content'}")
            for side, unavailable in (("RT4", unavailable4), ("RT5", unavailable5)):
                if unavailable:
                    print(
                        f"Warning: {side} content unavailable for attachment ID(s): {', '.join(unavailable)}",
                        file=sys.stderr,
                    )
            if args.debug:
                print(f"DEBUG RT4 ticket={rt4_ticket_id}, selected={len(attachments4)}, retrieved={len(rt4_contents)}", file=sys.stderr)
                print(f"DEBUG RT5 ticket={rt5_ticket_id}, selected={len(attachments5)}, retrieved={len(rt5_contents)}", file=sys.stderr)
            return 0

        if not args.attachment_id.isdigit():
            raise ValueError("attachment ID must be numeric")
        if args.debug:
            print(f"DEBUG attachment ID: {args.attachment_id}", file=sys.stderr)

        rt4_result = fetch_rt4(client4, args.attachment_id, rt4_ticket_id)
        rt5_result = fetch_rt5(client5, args.attachment_id)
        if rt4_result is None or rt5_result is None:
            print(f"Attachment {args.attachment_id} is not a named upload on an allowed user transaction; no files written.")
            return 0
        filename4, content4 = rt4_result
        filename5, content5 = rt5_result
        ignored_sides = ignored_system_message_sides(content4, content5)
        if ignored_sides:
            print(
                f"Attachment {args.attachment_id} matches a standard system-message MD5 on "
                f"{', '.join(ignored_sides)}; no files written."
            )
            if args.debug:
                print(f"DEBUG ignored system-message attachment on: {', '.join(ignored_sides)}", file=sys.stderr)
            return 0

        attachment_dir = args.output / safe_filename(args.attachment_id)
        left_path = attachment_dir / "left_content" / filename4
        right_path = attachment_dir / "right_content" / filename5
        left_path.parent.mkdir(parents=True, exist_ok=True)
        right_path.parent.mkdir(parents=True, exist_ok=True)
        left_path.write_bytes(content4)
        right_path.write_bytes(content5)

        print(f"RT4: {left_path} ({len(content4)} bytes)")
        print(f"RT5: {right_path} ({len(content5)} bytes)")
        if args.debug:
            print(f"DEBUG RT4 filename={filename4!r}, size_bytes={len(content4)}", file=sys.stderr)
            print(f"DEBUG RT5 filename={filename5!r}, size_bytes={len(content5)}", file=sys.stderr)
    except (OSError, ValueError, rt4.RTError, rt5.RTError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
